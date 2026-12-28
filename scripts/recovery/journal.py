"""Write-before-sign journal that keeps `sign-update` from signing two different updates at one update nonce.

A classical update is chain-neutral: its `GlauxConfig` digest binds `(account, update_nonce, op, index, subject,
new_salt)` and no chain id, so one signed update is valid on every chain the account lives on. Two different updates
signed at the same `(account, update_nonce)` would let each chain take a different branch of the configuration
history. The journal therefore keys its entries by `(account, update_nonce)`, which covers every chain id at once.

Before any key signs, `record_intent` loads the journal and:

- records the intent and writes the journal durably (temporary file, `fsync`, `os.replace`) when the slot is free;
- accepts the intent without writing when the slot holds the identical intent (idempotent re-signing);
- raises `EquivocationError` and leaves the journal untouched when the slot holds a different intent.

Because the entry is on disk before the first signature, a signing failure part way through still leaves the slot
taken: a retry with different parameters is refused rather than producing a conflicting signature.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final, TypedDict

from . import crypto, signers

JOURNAL_SCHEMA: Final = "glaux-recovery-sign-journal/v1"
SDK_SCHEMA: Final = "glaux-file-journal/v1"
_IDENTITY_DOMAIN: Final = b"glaux-recovery-sign-journal/update-identity/v1"
_RECORD_FIELDS: Final = (
    "account",
    "update_nonce",
    "op",
    "index",
    "subject",
    "new_salt",
    "base_commitment",
    "pq_root",
    "old_salt",
    "config_digest",
    "update_identity",
)

STATUS_RECORDED: Final = "recorded"
STATUS_ALREADY_RECORDED: Final = "already-recorded"


class JournalError(ValueError):
    """Raised when the journal cannot be read, is malformed, or cannot be written."""


class EquivocationError(JournalError):
    """Raised when a different update was already journaled at the same `(account, update_nonce)`."""


def update_identity(intent: signers.UpdateIntent) -> bytes:
    """Return the 32-byte fingerprint of every field of `intent`, the operation digest included."""
    return crypto.keccak(
        _IDENTITY_DOMAIN
        + crypto.require_bytes("account", intent.account, crypto.ADDRESS_LEN)
        + intent.update_nonce.to_bytes(32, "big")
        + intent.op.to_bytes(1, "big")
        + intent.index.to_bytes(1, "big")
        + crypto.require_bytes("subject", intent.subject, crypto.WORD_LEN)
        + crypto.require_bytes("new_salt", intent.new_salt, crypto.WORD_LEN)
        + crypto.require_bytes("base_commitment", intent.base_commitment, crypto.WORD_LEN)
        + crypto.require_bytes("pq_root", intent.pq_root, crypto.WORD_LEN)
        + crypto.require_bytes("old_salt", intent.old_salt, crypto.WORD_LEN)
        + crypto.require_bytes("config_digest", intent.config_digest, crypto.WORD_LEN)
    )


def intent_record(intent: signers.UpdateIntent) -> dict[str, object]:
    """Return the journal entry of `intent`."""
    return {
        "account": "0x" + intent.account.hex(),
        "update_nonce": intent.update_nonce,
        "op": crypto.OP_NAMES[intent.op],
        "index": intent.index,
        "subject": "0x" + intent.subject.hex(),
        "new_salt": "0x" + intent.new_salt.hex(),
        "base_commitment": "0x" + intent.base_commitment.hex(),
        "pq_root": "0x" + intent.pq_root.hex(),
        "old_salt": "0x" + intent.old_salt.hex(),
        "config_digest": "0x" + intent.config_digest.hex(),
        "update_identity": "0x" + update_identity(intent).hex(),
    }


def _slot_key(record: dict[str, object]) -> tuple[str, int]:
    account = record["account"]
    nonce = record["update_nonce"]
    assert isinstance(account, str) and isinstance(nonce, int)
    return account.lower(), nonce


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise JournalError(f"sign journal has duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _record_uint(value: object, label: str, bits: int) -> int:
    if type(value) is not int or not 0 <= value < (1 << bits):
        raise JournalError(f"{label} must be an unsigned {bits}-bit integer")
    return value


def _record_hex(value: object, label: str, length: int) -> bytes:
    if type(value) is not str or len(value) != 2 + 2 * length or re.fullmatch(r"0x[0-9a-fA-F]+", value) is None:
        raise JournalError(f"{label} must be a {length}-byte 0x-prefixed hex string")
    return bytes.fromhex(value[2:])


def _check_record(raw: object, position: int) -> dict[str, object]:
    label = f"sign journal entries[{position}]"
    if type(raw) is not dict:
        raise JournalError(f"{label} must be an object")
    if set(raw) != set(_RECORD_FIELDS):
        raise JournalError(f"{label} must have exactly the fields {list(_RECORD_FIELDS)}")
    op = raw["op"]
    if type(op) is not str or op not in crypto.NAME_TO_OP:
        raise JournalError(f"{label}.op must be one of {list(crypto.NAME_TO_OP)}")
    intent = signers.UpdateIntent(
        account=_record_hex(raw["account"], f"{label}.account", crypto.ADDRESS_LEN),
        update_nonce=_record_uint(raw["update_nonce"], f"{label}.update_nonce", 256),
        op=crypto.NAME_TO_OP[op],
        index=_record_uint(raw["index"], f"{label}.index", 8),
        subject=_record_hex(raw["subject"], f"{label}.subject", crypto.WORD_LEN),
        new_salt=_record_hex(raw["new_salt"], f"{label}.new_salt", crypto.WORD_LEN),
        base_commitment=_record_hex(raw["base_commitment"], f"{label}.base_commitment", crypto.WORD_LEN),
        pq_root=_record_hex(raw["pq_root"], f"{label}.pq_root", crypto.WORD_LEN),
        old_salt=_record_hex(raw["old_salt"], f"{label}.old_salt", crypto.WORD_LEN),
        config_digest=_record_hex(raw["config_digest"], f"{label}.config_digest", crypto.WORD_LEN),
    )
    saved_identity = _record_hex(raw["update_identity"], f"{label}.update_identity", crypto.WORD_LEN)
    record = intent_record(intent)
    if record["update_identity"] != "0x" + saved_identity.hex():
        raise JournalError(f"{label}.update_identity does not match the recorded update")
    return record


def _check_journal_path(path: Path) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise JournalError(f"sign journal {path} must be a regular file with a single link")


def _read_document(path: Path, *, recovery: bool = False) -> dict[str, object]:
    try:
        _check_journal_path(path)
        doc = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except JournalError:
        raise
    except OSError as exc:
        if recovery and isinstance(exc, FileNotFoundError) and not path.is_symlink():
            return {"schema": JOURNAL_SCHEMA, "entries": []}
        raise JournalError(f"failed reading sign journal {path}: {exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise JournalError(f"sign journal {path} is not valid JSON: {exc}") from exc
    if type(doc) is not dict:
        raise JournalError(f"sign journal {path} must be an object")
    if recovery and doc.get("schema") == SDK_SCHEMA:
        raise JournalError(f"{path} is an SDK journal. Use --sdk-journal {path} and a separate recovery journal")
    return doc


def load_journal(path: Path) -> list[dict[str, object]]:
    """Return validated entries. Only a missing recovery journal can start empty."""
    doc = _read_document(path, recovery=True)
    if set(doc) != {"schema", "entries"}:
        raise JournalError(f"sign journal {path} must be an object with exactly 'schema' and 'entries'")
    if doc["schema"] != JOURNAL_SCHEMA:
        raise JournalError(f"sign journal {path} has schema {doc['schema']!r}, expected {JOURNAL_SCHEMA!r}")
    entries = doc["entries"]
    if type(entries) is not list:
        raise JournalError(f"sign journal {path}: 'entries' must be a list")
    records = [_check_record(raw, pos) for pos, raw in enumerate(entries)]
    seen: set[tuple[str, int]] = set()
    for record in records:
        key = _slot_key(record)
        if key in seen:
            raise JournalError(f"sign journal {path} lists account {key[0]} update_nonce {key[1]} twice")
        seen.add(key)
    return records


_SDK_FIELDS: Final = {
    "update": {"updateNonce", "payloadHash"},
    "pqCert": {"oldPqRoot", "payloadHash"},
    "migra": {"pqRoot", "payloadHash"},
    "pqSetModule": {"pqRoot", "moduleEpoch", "payloadHash"},
    "upgrade": {"n", "currentEpoch", "target", "codeHash", "validUntil", "pqRoot"},
}
_UPGRADE_TYPEHASH: Final = crypto.keccak(
    b"GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,uint40 validUntil,bytes32 pqRoot,bytes32 curveConfig)"
)


def _sdk_counter(value: object, label: str, bits: int) -> int:
    number = _record_uint(value, label, bits)
    if not number:
        raise JournalError(f"{label} must be positive")
    return number


class _UpgradeCheckpoint(TypedDict):
    n: int
    validUntil: int
    payloadHash: str


def _sdk_upgrade(
    entry: dict[str, object], account: bytes, root: bytes, checkpoints: dict[str, _UpgradeCheckpoint]
) -> None:
    """Replay the SDK's next-epoch and same-release renewal rules to verify latestUpgrades."""
    n = _sdk_counter(entry["n"], "n", 32)
    current = _record_uint(entry["currentEpoch"], "currentEpoch", 32)
    expiry = _sdk_counter(entry["validUntil"], "validUntil", 40)
    target = _record_hex(entry["target"], "target", 20)
    code_hash = _record_hex(entry["codeHash"], "codeHash", 32)
    valid_target = target != crypto.ZERO_ADDRESS and crypto.valid_module_pair(target, code_hash)
    if not valid_target or not current < n <= current + 65536:
        raise JournalError("invalid SDK upgrade target, code hash or epoch")

    def digest(until: int) -> str:
        data = (
            _UPGRADE_TYPEHASH + target.rjust(32, b"\0") + code_hash + n.to_bytes(32, "big")
            + until.to_bytes(32, "big") + root + crypto.ZERO_WORD
        )
        return "0x" + crypto.wrap_eip191(account, crypto.keccak(data)).hex()

    key = "0x" + account.hex()
    previous = checkpoints.get(key)
    if previous and n == previous["n"]:
        old_expiry = previous["validUntil"]
        if expiry <= old_expiry or digest(old_expiry) != previous["payloadHash"]:
            raise JournalError("invalid SDK upgrade renewal")
    elif n != max(current, previous["n"] if previous else 0) + 1:
        raise JournalError("invalid SDK upgrade sequence")
    checkpoints[key] = {"n": n, "validUntil": expiry, "payloadHash": digest(expiry)}


def check_cross_journal_conflicts(sdk_journal_path: Path, intent: signers.UpdateIntent) -> None:
    """Check an existing SDK snapshot without writing it. A v1 update stores just one payload hash."""
    doc = _read_document(sdk_journal_path)
    if doc.get("schema") != SDK_SCHEMA or set(doc) - {"schema", "entries", "latestUpgrades", "checksum"}:
        raise JournalError(f"expected an SDK {SDK_SCHEMA} journal at {sdk_journal_path}")
    entries = doc.get("entries")
    if type(entries) is not list:
        raise JournalError("SDK journal entries must be a list")
    # Snapshot.encode hashes compact JSON in insertion order, excluding the checksum itself.
    data = {k: v for k, v in doc.items() if k != "checksum"}
    raw = json.dumps(data, separators=(",", ":")).encode()
    if doc.get("checksum") != hashlib.sha256(raw).hexdigest():
        raise JournalError(f"missing or invalid SDK journal checksum at {sdk_journal_path}")

    seen: set[tuple[object, ...]] = set()
    checkpoints: dict[str, _UpgradeCheckpoint] = {}
    for pos, entry in enumerate(entries):
        label = f"SDK journal entries[{pos}]"
        if type(entry) is not dict or type(kind := entry.get("kind")) is not str or kind not in _SDK_FIELDS:
            raise JournalError(f"{label} has an invalid kind")
        if set(entry) != {"account", "kind"} | _SDK_FIELDS[kind]:
            raise JournalError(f"{label} has invalid fields for {kind}")
        account = _record_hex(entry["account"], f"{label}.account", 20)
        if kind == "update":
            nonce = _sdk_counter(entry["updateNonce"], f"{label}.updateNonce", 16)
            key = (kind, account, nonce)
        else:
            field = "oldPqRoot" if kind == "pqCert" else "pqRoot"
            root = _record_hex(entry[field], f"{label}.{field}", 32)
            if root == crypto.ZERO_WORD:
                raise JournalError(f"{label}.{field} must be nonzero")
            if kind == "upgrade":
                _sdk_upgrade(entry, account, root, checkpoints)
                continue
            epoch = _sdk_counter(entry["moduleEpoch"], "moduleEpoch", 32) if kind == "pqSetModule" else None
            key = (kind, account, root, epoch)
        if key in seen:
            raise JournalError(f"{label} duplicates a journal position")
        seen.add(key)
        payload = _record_hex(entry["payloadHash"], f"{label}.payloadHash", 32)
        if key == ("update", intent.account, intent.update_nonce) and payload not in (
            intent.config_digest, update_identity(intent)
        ):
            raise EquivocationError(
                f"refusing to sign: SDK journal {sdk_journal_path} holds a different update "
                f"for account 0x{account.hex()} at update_nonce {intent.update_nonce}"
            )
    # Compare JSON types too: Python considers True and 1 equal.
    if json.dumps(doc.get("latestUpgrades", {}), sort_keys=True) != json.dumps(checkpoints, sort_keys=True):
        raise JournalError("invalid SDK journal upgrade checkpoints")


def write_journal_atomic(path: Path, records: list[dict[str, object]]) -> None:
    """Write `records` to `path` durably: temporary file in the same directory, `fsync`, then `os.replace`."""
    doc = {"schema": JOURNAL_SCHEMA, "entries": sorted(records, key=_slot_key)}
    data = json.dumps(doc, indent=2) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _check_journal_path(path)
        os.replace(tmp_path, path)
        tmp_path = None
    except OSError as exc:
        raise JournalError(f"failed writing sign journal {path}: {exc}") from exc
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    fsync_directory(path.parent, label="sign journal directory")


def fsync_directory(path: Path, *, label: str = "directory") -> None:
    """Persist the directory entry changed by `os.replace` if directory sync is supported."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EBADF):
            raise JournalError(f"failed syncing {label} {path}: {exc}") from exc


@contextmanager
def _locked(path: Path) -> Iterator[None]:
    """Hold an exclusive POSIX advisory lock on `<journal>.lock` across load, check and write."""
    try:
        import fcntl
    except ImportError as exc:
        raise JournalError("sign journal locking requires POSIX fcntl") from exc
    lock_path = path.with_name(path.name + ".lock")
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError as exc:
        raise JournalError(f"failed opening sign journal lock {lock_path}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise JournalError(f"sign journal lock {lock_path} must be a regular file")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def record_intent(path: Path, intent: signers.UpdateIntent) -> str:
    """Journal `intent` before it is signed; return `STATUS_RECORDED` or `STATUS_ALREADY_RECORDED`.

    Raises `EquivocationError`, without writing, when another intent holds the same `(account, update_nonce)`.
    """
    record = intent_record(intent)
    key = _slot_key(record)
    # The SDK treats the mere presence of its .lock file as a busy writer. Detect a mistaken
    # --journal before creating our persistent flock file, then reload under lock as usual.
    _read_document(path, recovery=True)
    with _locked(path):
        records = load_journal(path)
        for existing in records:
            if _slot_key(existing) != key:
                continue
            if existing == record:
                # A previous replace can be visible even when syncing the directory failed.
                fsync_directory(path.parent, label="sign journal directory")
                return STATUS_ALREADY_RECORDED
            differing = [name for name in _RECORD_FIELDS if existing[name] != record[name]]
            raise EquivocationError(
                f"refusing to sign: sign journal {path} already holds a different update for account {key[0]} at "
                f"update_nonce {key[1]} (differs in {differing}; journaled update_identity "
                f"{existing['update_identity']}, requested {record['update_identity']}). Signing it would equivocate: "
                "a signed update is valid on every chain of the account."
            )
        write_journal_atomic(path, [*records, record])
    return STATUS_RECORDED
