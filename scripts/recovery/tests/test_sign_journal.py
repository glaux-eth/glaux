"""Regression tests for the write-before-sign anti-equivocation journal of `sign-update`."""

from __future__ import annotations

import dataclasses
import errno
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from scripts.recovery import chain, cli, codec, crypto, descriptor, journal, signers
from scripts.recovery.tests.test_chain import FakeRpcClient, _deployment, _pack_state_word

P256_SK_A = int.from_bytes(bytes.fromhex("11" * 32), "big")
P256_SK_B = int.from_bytes(bytes.fromhex("22" * 32), "big")
SECP_SK_C = bytes.fromhex("33" * 32)
SECP_SK_D = bytes.fromhex("44" * 32)
P256_SK_F = int.from_bytes(bytes.fromhex("66" * 32), "big")
P256_SK_G = int.from_bytes(bytes.fromhex("77" * 32), "big")

SALT_1 = bytes.fromhex("a1" * 32)
SALT_2 = bytes.fromhex("b2" * 32)

ENV_V0 = "GLAUX_JOURNAL_TEST_V0"
ENV_V1 = "GLAUX_JOURNAL_TEST_V1"
ENV_F = "GLAUX_JOURNAL_TEST_F"
ENV_G = "GLAUX_JOURNAL_TEST_G"


@pytest.fixture
def birth_descriptor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, bytes]:
    """Write a birth-only descriptor (update nonce 0) and export the signing keys to the environment."""
    dep = _deployment()
    seats = (
        signers.LocalP256Signer(P256_SK_A),
        signers.LocalWebAuthnP256Signer(P256_SK_B, rp_id="glaux.example"),
        signers.LocalSecp256k1Signer(SECP_SK_C, kind=crypto.KIND_SECP256K1_RAW),
        signers.LocalSecp256k1Signer(SECP_SK_D, kind=crypto.KIND_SECP256K1_EIP712),
    )
    account, c0, birth_seg = signers.build_birth_segment(seats, deployment=dep)
    desc = descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version=descriptor.DEFAULT_PROTOCOL_VERSION,
        account=account,
        deployment=dep,
        birth=descriptor.BirthRecord(commitment=c0, segment_bytes=codec.encode_birth_segment(birth_seg), anchor=None),
        updates=(),
        snapshots=(),
    )
    desc_path = tmp_path / "desc.json"
    desc_path.write_text(descriptor.dump_descriptor_json(desc), encoding="utf-8")
    monkeypatch.setenv(ENV_V0, SECP_SK_C.hex())
    monkeypatch.setenv(ENV_V1, SECP_SK_D.hex())
    monkeypatch.setenv(ENV_F, P256_SK_F.to_bytes(32, "big").hex())
    monkeypatch.setenv(ENV_G, P256_SK_G.to_bytes(32, "big").hex())
    return desc_path, account


def _sign(
    desc_path: Path,
    out_path: Path,
    *,
    index: int = 1,
    salt: bytes = SALT_1,
    new_env: str = ENV_F,
    journal_path: Path | None = None,
    sdk_path: Path | None = None,
    rpc: FakeRpcClient | None = None,
    module: crypto.ModuleConfig | None = None,
) -> int:
    argv = [
        "sign-update",
        "--descriptor",
        str(desc_path),
        "--out",
        str(out_path),
        "--op",
        "REPLACE" if module is None else "SET_MODULE",
        "--index",
        str(index),
        "--new-salt",
        "0x" + salt.hex(),
        "--voter0-index",
        "2",
        "--voter0-kind",
        "3",
        "--voter0-env",
        ENV_V0,
        "--voter1-index",
        "3",
        "--voter1-kind",
        "4",
        "--voter1-env",
        ENV_V1,
    ]
    if module is None:
        argv += ["--new-kind", "1", "--new-key-env", new_env]
    else:
        argv += [
            "--module", "0x" + module.module.hex(),
            "--module-code-hash", "0x" + module.module_code_hash.hex(),
            "--init-policy-hash", "0x" + module.init_policy_hash.hex(),
        ]
    if sdk_path is not None:
        argv += ["--sdk-journal", str(sdk_path)]
    if rpc is not None:
        argv += ["--rpc", "mock"]
    if journal_path is not None:
        argv += ["--journal", str(journal_path)]
    return cli.main(argv, rpc_factory=lambda _: rpc) if rpc is not None else cli.main(argv)


def _default_journal(desc_path: Path) -> Path:
    account = json.loads(desc_path.read_text())["account"]
    return desc_path.parent / "state" / "glaux" / "sign-journals" / f"{account}.json"


def _entries(path: Path) -> list[dict[str, object]]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["schema"] == journal.JOURNAL_SCHEMA
    return doc["entries"]


def _count_signatures(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Count every classical signature produced from here on; return the live counter."""
    calls: list[int] = []
    for cls in (signers.LocalSecp256k1Signer, signers.LocalP256Signer):
        original = cls.sign_digest

        def counting(self: object, account: bytes, digest: bytes, _original: object = original) -> codec.CurveSig:
            calls.append(1)
            return _original(self, account, digest)  # type: ignore[operator]

        monkeypatch.setattr(cls, "sign_digest", counting)
    return calls


def test_fresh_sign_writes_journal_entry_before_the_first_signature(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    desc_path, account = birth_descriptor
    journal_path = _default_journal(desc_path)
    out_path = tmp_path / "out.json"

    seen_at_sign: list[list[dict[str, object]]] = []
    original = signers.LocalSecp256k1Signer.sign_digest

    def observing(self: signers.LocalSecp256k1Signer, acct: bytes, digest: bytes) -> codec.CurveSig:
        # Every signature must find the entry already durable on disk.
        seen_at_sign.append(_entries(journal_path))
        return original(self, acct, digest)

    monkeypatch.setattr(signers.LocalSecp256k1Signer, "sign_digest", observing)

    assert _sign(desc_path, out_path) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["journal"] == str(journal_path)
    assert result["journal_scope"] == "account"
    assert result["journal_entry"] == journal.STATUS_RECORDED
    assert out_path.exists()

    assert len(seen_at_sign) == 2  # both secp256k1 voters signed, each after the journal write
    f_slot = signers.LocalP256Signer(P256_SK_F).slot_hash
    expected_digest = crypto.config_digest(account, 1, crypto.OP_REPLACE, 1, f_slot, SALT_1)
    for snapshot in seen_at_sign:
        assert len(snapshot) == 1
        assert snapshot[0]["config_digest"] == "0x" + expected_digest.hex()

    (entry,) = _entries(journal_path)
    assert entry["account"] == "0x" + account.hex()
    assert entry["update_nonce"] == 1
    assert entry["op"] == "REPLACE"
    assert entry["index"] == 1
    assert entry["subject"] == "0x" + f_slot.hex()
    assert entry["new_salt"] == "0x" + SALT_1.hex()
    assert entry["config_digest"] == "0x" + expected_digest.hex()
    # The journaled update is the one the descriptor now carries.
    signed = descriptor.load_descriptor_json(out_path.read_text(encoding="utf-8"))
    block, _ = codec.parse_update_block(signed.updates[-1].block_bytes, 0)
    assert (block.op, block.index, block.new_salt) == (crypto.OP_REPLACE, 1, SALT_1)
    # No temporary file of the atomic write is left behind.
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]


@pytest.mark.parametrize("alias", ["same", "relative", "symlink", "hardlink"])
def test_descriptor_output_cannot_alias_the_sign_journal(
    birth_descriptor: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, alias: str
) -> None:
    desc_path, _ = birth_descriptor
    journal_path = _default_journal(desc_path)
    assert _sign(desc_path, tmp_path / "signed.json") == 0
    before = journal_path.read_bytes()
    signatures = _count_signatures(monkeypatch)
    out = journal_path
    if alias == "relative":
        monkeypatch.chdir(journal_path.parent)
        out = Path(journal_path.name)
    elif alias == "symlink":
        out = tmp_path / "alias"
        out.symlink_to(journal_path)
    elif alias == "hardlink":
        out = tmp_path / "alias"
        out.hardlink_to(journal_path)
    assert _sign(desc_path, out) == 2
    assert signatures == []
    assert journal_path.read_bytes() == before


def test_failed_in_place_descriptor_replace_preserves_descriptor_and_journal(
    birth_descriptor: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    desc_path, _ = birth_descriptor
    before = desc_path.read_bytes()
    real_replace = os.replace

    def fail_descriptor_replace(src: Path, dst: Path) -> None:
        if dst == desc_path:
            raise OSError("descriptor write interrupted")
        real_replace(src, dst)

    with monkeypatch.context() as patch:
        patch.setattr(cli.os, "replace", fail_descriptor_replace)
        assert _sign(desc_path, desc_path) == 2
    assert "descriptor write interrupted" in capsys.readouterr().err
    assert desc_path.read_bytes() == before
    assert len(_entries(_default_journal(desc_path))) == 1
    assert not list(desc_path.parent.glob("*.tmp"))
    assert _sign(desc_path, desc_path) == 0
    assert json.loads(capsys.readouterr().out)["journal_entry"] == journal.STATUS_ALREADY_RECORDED
    assert len(descriptor.load_descriptor_json(desc_path.read_text(encoding="utf-8")).updates) == 1


def test_identical_re_sign_is_idempotent_and_leaves_journal_unchanged(
    birth_descriptor: tuple[Path, bytes], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    desc_path, _ = birth_descriptor
    journal_path = _default_journal(desc_path)

    assert _sign(desc_path, tmp_path / "first.json") == 0
    assert json.loads(capsys.readouterr().out)["journal_entry"] == journal.STATUS_RECORDED
    before = journal_path.read_bytes()

    # Another output path, same descriptor and same update: allowed, nothing new journaled.
    assert _sign(desc_path, tmp_path / "second.json") == 0
    assert json.loads(capsys.readouterr().out)["journal_entry"] == journal.STATUS_ALREADY_RECORDED
    assert journal_path.read_bytes() == before

    first = descriptor.load_descriptor_json((tmp_path / "first.json").read_text(encoding="utf-8"))
    second = descriptor.load_descriptor_json((tmp_path / "second.json").read_text(encoding="utf-8"))
    assert descriptor.validate_descriptor(first).commitment == descriptor.validate_descriptor(second).commitment


@pytest.mark.parametrize(
    ("index", "salt", "new_env", "differs_in"),
    [
        (1, SALT_2, ENV_F, "new_salt"),
        (0, SALT_1, ENV_F, "index"),
        (1, SALT_1, ENV_G, "subject"),
    ],
)
def test_conflicting_update_at_same_nonce_is_refused_before_signing_and_without_writing(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    index: int,
    salt: bytes,
    new_env: str,
    differs_in: str,
) -> None:
    desc_path, account = birth_descriptor
    journal_path = _default_journal(desc_path)
    assert _sign(desc_path, tmp_path / "first.json") == 0
    capsys.readouterr()
    before = journal_path.read_bytes()

    signatures = _count_signatures(monkeypatch)
    conflict_out = tmp_path / "conflict.json"
    assert _sign(desc_path, conflict_out, index=index, salt=salt, new_env=new_env) == 2
    err = capsys.readouterr().err
    assert "refusing to sign" in err
    assert "update_nonce 1" in err
    assert "0x" + account.hex() in err
    assert differs_in in err
    assert signatures == []
    assert not conflict_out.exists()
    assert journal_path.read_bytes() == before


def test_conflict_is_caught_through_a_shared_explicit_journal(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    desc_path, _ = birth_descriptor
    shared = tmp_path / "shared" / "account.journal.json"
    shared.parent.mkdir()
    copy_dir = tmp_path / "copy"
    copy_dir.mkdir()
    copy_path = copy_dir / "desc.json"
    copy_path.write_bytes(desc_path.read_bytes())

    assert _sign(desc_path, tmp_path / "a.json", journal_path=shared) == 0
    capsys.readouterr()
    before = shared.read_bytes()
    signatures = _count_signatures(monkeypatch)
    assert _sign(copy_path, tmp_path / "b.json", salt=SALT_2, journal_path=shared) == 2
    assert "refusing to sign" in capsys.readouterr().err
    assert signatures == []
    assert shared.read_bytes() == before
    assert not _default_journal(desc_path).exists()
    assert not (copy_dir / "desc.sign-journal.json").exists()


def test_signing_failure_after_journal_write_still_blocks_a_conflicting_retry(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    desc_path, _ = birth_descriptor
    journal_path = _default_journal(desc_path)

    def failing(self: signers.LocalSecp256k1Signer, acct: bytes, digest: bytes) -> codec.CurveSig:
        raise signers.SignerError("signing device disconnected")

    with monkeypatch.context() as patch:
        patch.setattr(signers.LocalSecp256k1Signer, "sign_digest", failing)
        assert _sign(desc_path, tmp_path / "failed.json") == 2
    assert "signing device disconnected" in capsys.readouterr().err
    assert not (tmp_path / "failed.json").exists()
    # The intent was persisted before the signer ran.
    (entry,) = _entries(journal_path)
    assert entry["update_nonce"] == 1
    assert entry["new_salt"] == "0x" + SALT_1.hex()
    before = journal_path.read_bytes()

    # A retry with different parameters at the same nonce is an equivocation attempt: refused.
    assert _sign(desc_path, tmp_path / "other.json", salt=SALT_2) == 2
    assert "refusing to sign" in capsys.readouterr().err
    assert journal_path.read_bytes() == before

    # A retry of the identical update goes through.
    assert _sign(desc_path, tmp_path / "retry.json") == 0
    assert json.loads(capsys.readouterr().out)["journal_entry"] == journal.STATUS_ALREADY_RECORDED
    assert journal_path.read_bytes() == before


def test_unreadable_or_malformed_journal_fails_closed(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    desc_path, _ = birth_descriptor
    journal_path = _default_journal(desc_path)
    signatures = _count_signatures(monkeypatch)
    journal_path.parent.mkdir(parents=True)
    for text in (
        "not json",
        "[]",
        json.dumps({"schema": "other", "entries": []}),
        json.dumps({"schema": journal.JOURNAL_SCHEMA, "entries": [{"account": "0x00"}]}),
        '{"schema": "' + journal.JOURNAL_SCHEMA + '", "entries": [], "entries": []}',
    ):
        journal_path.write_text(text, encoding="utf-8")
        assert _sign(desc_path, tmp_path / "out.json") == 2
        assert "sign journal" in capsys.readouterr().err
        assert journal_path.read_text(encoding="utf-8") == text
    assert signatures == []
    assert not (tmp_path / "out.json").exists()

    assert cli.main(
        [
            "sign-update",
            "--descriptor",
            str(desc_path),
            "--out",
            str(tmp_path / "out.json"),
            "--journal",
            " ",
            "--op",
            "REPLACE",
            "--index",
            "1",
            "--new-salt",
            "0x" + SALT_1.hex(),
            "--voter0-index",
            "2",
            "--voter0-kind",
            "3",
            "--voter0-env",
            ENV_V0,
            "--voter1-index",
            "3",
            "--voter1-kind",
            "4",
            "--voter1-env",
            ENV_V1,
            "--new-kind",
            "1",
            "--new-key-env",
            ENV_F,
        ]
    ) == 2
    assert "--journal was given an empty path" in capsys.readouterr().err


def test_missing_fcntl_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "fcntl", None)
    with pytest.raises(journal.JournalError, match="sign journal locking requires POSIX fcntl"):
        with journal._locked(tmp_path / "journal.json"):
            pytest.fail("the journal was opened without a lock")


def test_symlinked_journal_lock_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "existing.lock"
    target.touch()
    (tmp_path / "journal.json.lock").symlink_to(target)

    with pytest.raises(journal.JournalError, match="sign journal lock"):
        with journal._locked(tmp_path / "journal.json"):
            pytest.fail("the symlinked lock was opened")


@pytest.mark.parametrize("operation", ["open", "fsync"])
@pytest.mark.parametrize("error_number", [errno.EINVAL, errno.EIO])
def test_directory_sync_only_ignores_unsupported_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str, error_number: int
) -> None:
    def fail(*args: object) -> None:
        raise OSError(error_number, os.strerror(error_number))

    with monkeypatch.context() as patch:
        patch.setattr(journal.os, operation, fail)
        if error_number == errno.EINVAL:
            journal.fsync_directory(tmp_path)
        else:
            with pytest.raises(journal.JournalError, match="failed syncing directory") as exc:
                journal.fsync_directory(tmp_path)
            assert isinstance(exc.value.__cause__, OSError)
            assert exc.value.__cause__.errno == errno.EIO


@pytest.mark.parametrize(
    ("field", "value", "error_field"),
    [
        ("account", "0x" + "12" * 19, "account"),
        ("subject", "0x" + "zz" * 32, "subject"),
        ("new_salt", "12" * 32, "new_salt"),
        ("base_commitment", "0x" + "12" * 31, "base_commitment"),
        ("pq_root", "0x" + "12" * 33, "pq_root"),
        ("old_salt", "0x" + "12 " * 32, "old_salt"),
        ("config_digest", "0x" + "12" * 31, "config_digest"),
        ("update_identity", "0x" + "g1" * 32, "update_identity"),
        ("update_identity", "0x" + "00" * 32, "update_identity"),
        ("new_salt", "0x" + "12" * 32, "update_identity"),
        ("op", "UNKNOWN", "op"),
        ("update_nonce", 1 << 256, "update_nonce"),
        ("index", 256, "index"),
    ],
)
def test_load_rejects_malformed_or_tampered_records(
    tmp_path: Path, field: str, value: object, error_field: str
) -> None:
    intent = signers.UpdateIntent(
        account=b"\x11" * 20,
        update_nonce=1,
        op=crypto.OP_REPLACE,
        index=0,
        subject=b"\x22" * 32,
        new_salt=SALT_1,
        base_commitment=b"\x33" * 32,
        pq_root=crypto.ZERO_WORD,
        old_salt=crypto.ZERO_WORD,
        config_digest=b"\x44" * 32,
    )
    path = tmp_path / "journal.json"
    record = journal.intent_record(intent)
    record[field] = value
    path.write_text(json.dumps({"schema": journal.JOURNAL_SCHEMA, "entries": [record]}), encoding="utf-8")

    with pytest.raises(journal.JournalError, match=rf"entries\[0\]\.{error_field}\b"):
        journal.load_journal(path)


def test_failed_atomic_replace_keeps_previous_journal_and_signs_nothing(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    desc_path, _ = birth_descriptor
    journal_path = _default_journal(desc_path)
    synced: list[int] = []
    real_fsync = os.fsync

    def recording_fsync(fd: int) -> None:
        synced.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(journal.os, "fsync", recording_fsync)

    def failing_replace(src: object, dst: object) -> None:
        raise OSError("disk full")

    signatures = _count_signatures(monkeypatch)
    with monkeypatch.context() as patch:
        patch.setattr(journal.os, "replace", failing_replace)
        assert _sign(desc_path, tmp_path / "out.json") == 2
    assert "failed writing sign journal" in capsys.readouterr().err
    assert synced, "the temporary journal must be fsynced before it replaces the journal"
    assert signatures == []
    assert not journal_path.exists()
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]


def test_identical_retry_requires_successful_journal_directory_sync(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    desc_path, _ = birth_descriptor
    journal_path = _default_journal(desc_path)
    out = tmp_path / "out.json"
    signatures = _count_signatures(monkeypatch)
    real_fsync = os.fsync

    def failing_directory_fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        real_fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(journal.os, "fsync", failing_directory_fsync)
        assert _sign(desc_path, out) == 2
        assert "failed syncing sign journal directory" in capsys.readouterr().err
        before = journal_path.read_bytes()
        inode = journal_path.stat().st_ino

        assert _sign(desc_path, out) == 2
        assert "failed syncing sign journal directory" in capsys.readouterr().err
        assert not out.exists()
        assert signatures == []

    assert _sign(desc_path, out) == 0
    assert json.loads(capsys.readouterr().out)["journal_entry"] == journal.STATUS_ALREADY_RECORDED
    assert len(signatures) == 3
    assert out.exists()
    assert journal_path.read_bytes() == before
    assert journal_path.stat().st_ino == inode


def test_build_update_block_calls_before_sign_with_the_digest_and_aborts_on_error() -> None:
    dep = _deployment()
    seats = (
        signers.LocalP256Signer(P256_SK_A),
        signers.LocalWebAuthnP256Signer(P256_SK_B, rp_id="glaux.example"),
        signers.LocalSecp256k1Signer(SECP_SK_C, kind=crypto.KIND_SECP256K1_RAW),
        signers.LocalSecp256k1Signer(SECP_SK_D, kind=crypto.KIND_SECP256K1_EIP712),
    )
    account, c0, birth_seg = signers.build_birth_segment(seats, deployment=dep)
    state0 = descriptor.validate_descriptor(
        descriptor.RecoveryDescriptor(
            schema=descriptor.DESCRIPTOR_SCHEMA,
            protocol_version=descriptor.DEFAULT_PROTOCOL_VERSION,
            account=account,
            deployment=dep,
            birth=descriptor.BirthRecord(
                commitment=c0, segment_bytes=codec.encode_birth_segment(birth_seg), anchor=None
            ),
            updates=(),
            snapshots=(),
        )
    )
    new_signer = signers.LocalP256Signer(P256_SK_F)
    intents: list[signers.UpdateIntent] = []
    signers.build_update_block(
        state0,
        voter0=(2, seats[2]),
        voter1=(3, seats[3]),
        op=crypto.OP_REPLACE,
        index=1,
        new_salt=SALT_1,
        new_signer=new_signer,
        before_sign=intents.append,
    )
    (intent,) = intents
    assert intent.account == account
    assert intent.update_nonce == 1
    assert intent.base_commitment == state0.commitment
    assert intent.config_digest == crypto.config_digest(
        account, 1, crypto.OP_REPLACE, 1, new_signer.slot_hash, SALT_1
    )
    assert journal.update_identity(intent) != journal.update_identity(dataclasses.replace(intent, new_salt=SALT_2))
    assert journal.update_identity(intent) != journal.update_identity(
        dataclasses.replace(intent, base_commitment=crypto.ZERO_WORD)
    )

    class Refused(Exception):
        pass

    class ExplodingSigner:
        kind = seats[2].kind
        public_key = seats[2].public_key
        slot_hash = seats[2].slot_hash

        def sign_digest(self, acct: bytes, digest: bytes) -> codec.CurveSig:
            raise AssertionError("signed after before_sign refused")

    def refuse(_intent: signers.UpdateIntent) -> None:
        raise Refused

    with pytest.raises(Refused):
        signers.build_update_block(
            state0,
            voter0=(2, ExplodingSigner()),
            voter1=(3, seats[3]),
            op=crypto.OP_REPLACE,
            index=1,
            new_salt=SALT_1,
            new_signer=new_signer,
            before_sign=refuse,
        )

    # Invalid input is rejected before the hook runs, so a typo never takes the nonce in the journal.
    with pytest.raises(signers.SignerError):
        signers.build_update_block(
            state0,
            voter0=(2, seats[2]),
            voter1=(3, seats[3]),
            op=crypto.OP_REPLACE,
            index=7,
            new_salt=SALT_1,
            new_signer=new_signer,
            before_sign=refuse,
        )


@pytest.mark.parametrize("state", [None, "", "relative"])
def test_account_journal_falls_back_to_home(birth_descriptor, tmp_path, monkeypatch, state):
    desc, account = birth_descriptor
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    if state is None:
        monkeypatch.delenv("XDG_STATE_HOME")
    else:
        monkeypatch.setenv("XDG_STATE_HOME", state)
    assert _sign(desc, tmp_path / "signed") == 0
    path = tmp_path / ".local" / "state" / "glaux" / "sign-journals" / f"0x{account.hex()}.json"
    assert _entries(path)[0]["update_nonce"] == 1


def test_account_journal_follows_copies_and_renames(birth_descriptor, tmp_path, monkeypatch):
    desc, _ = birth_descriptor
    copy = tmp_path / "elsewhere" / "renamed.json"
    copy.parent.mkdir()
    copy.write_bytes(desc.read_bytes())
    assert _sign(desc, tmp_path / "one") == 0
    calls = _count_signatures(monkeypatch)
    assert _sign(copy, tmp_path / "two", salt=SALT_2) == 2
    assert not calls
    assert _default_journal(desc).exists()


def test_legacy_journal_requires_explicit_migration(birth_descriptor, tmp_path, capsys):
    desc, _ = birth_descriptor
    legacy = desc.with_name("desc.sign-journal.json")
    assert _sign(desc, tmp_path / "one", journal_path=legacy) == 0
    assert _sign(desc, tmp_path / "two", salt=SALT_2) == 2
    assert "--journal" in capsys.readouterr().err
    assert not _default_journal(desc).exists()


def test_descriptor_syncs_directory_after_replace(birth_descriptor, tmp_path, monkeypatch):
    desc, _ = birth_descriptor
    out = tmp_path / "signed"
    synced = []

    def sync(directory, *, label):
        assert label == "descriptor directory"
        assert out.read_bytes() == desc.read_bytes()
        synced.append(directory)

    monkeypatch.setattr(journal, "fsync_directory", sync)
    cli._write_descriptor_file(out, descriptor.load_descriptor_json(desc.read_text()))
    assert synced == [out.parent]


@pytest.mark.parametrize("link", ["symlink", "hardlink"])
def test_journal_refuses_linked_files(tmp_path, link):
    target = tmp_path / "original"
    journal.write_journal_atomic(target, [])
    alias = tmp_path / "alias"
    if link == "symlink":
        alias.symlink_to(target)
    else:
        alias.hardlink_to(target)
    with pytest.raises(journal.JournalError, match="regular file with a single link"):
        journal.load_journal(alias)
    with pytest.raises(journal.JournalError, match="regular file with a single link"):
        journal.write_journal_atomic(alias, [])
    assert alias.samefile(target)


def _sdk_doc(entries):
    data = {"schema": "glaux-file-journal/v1", "entries": entries, "latestUpgrades": {}}
    raw = json.dumps(data, separators=(",", ":")).encode()
    return {**data, "checksum": hashlib.sha256(raw).hexdigest()}


@pytest.mark.parametrize("field", ["config_digest", "update_identity"])
def test_sdk_cross_check_before_sign(birth_descriptor, tmp_path, monkeypatch, capsys, field):
    desc, _ = birth_descriptor
    sdk = tmp_path / "sdk.json"
    reference = tmp_path / "reference.json"
    assert _sign(desc, tmp_path / "reference", journal_path=reference) == 0
    (saved,) = _entries(reference)
    entry = {"kind": "update", "account": saved["account"], "updateNonce": 1, "payloadHash": saved[field]}
    data = _sdk_doc([entry, dict(entry, updateNonce=2, payloadHash=saved["new_salt"])])
    sdk.write_text(json.dumps(data))
    before = sdk.read_bytes()
    calls = _count_signatures(monkeypatch)
    assert _sign(desc, tmp_path / "bad", journal_path=sdk) == 2
    assert "--sdk-journal" in capsys.readouterr().err
    assert not sdk.with_name("sdk.json.lock").exists()
    conflict = tmp_path / "conflict.json"
    assert _sign(desc, tmp_path / "bad", salt=SALT_2, journal_path=conflict, sdk_path=sdk) == 2
    assert not conflict.exists()
    assert "refusing to sign" in capsys.readouterr().err
    assert _sign(desc, sdk, sdk_path=sdk) == 2
    assert not calls and not _default_journal(desc).exists()
    assert _sign(desc, tmp_path / "ok", sdk_path=sdk) == 0
    assert sdk.read_bytes() == before


def test_sdk_invalid_journal_never_allows_signing(birth_descriptor, tmp_path, monkeypatch):
    desc, _ = birth_descriptor
    sdk = tmp_path / "sdk.json"
    calls = _count_signatures(monkeypatch)
    assert _sign(desc, tmp_path / "bad", sdk_path=sdk) == 2
    other = {"kind": "update", "account": "0x" + "12" * 20, "updateNonce": 2, "payloadHash": "0x" + "34" * 32}
    for data in (
        {"schema": journal.SDK_SCHEMA, "entries": [], "latestUpgrades": {}},
        dict(_sdk_doc([]), checksum="0" * 64),
        dict(_sdk_doc([]), schema="other"),
        _sdk_doc([other, other]),
        _sdk_doc([dict(other, updateNonce=True)]),
        _sdk_doc([dict(other, payloadHash="0x00")]),
        _sdk_doc([dict(other, kind="unknown")]),
    ):
        sdk.write_text(json.dumps(data))
        assert _sign(desc, tmp_path / "bad", sdk_path=sdk) == 2
    assert not calls
    assert not _default_journal(desc).exists()


@pytest.mark.parametrize("refusal", ["conflict", "corrupt"])
def test_refused_sdk_check_leaves_the_journal_slot_free(birth_descriptor, tmp_path, monkeypatch, capsys, refusal):
    desc, _ = birth_descriptor
    reference = tmp_path / "reference.json"
    assert _sign(desc, tmp_path / "reference", journal_path=reference) == 0
    (saved,) = _entries(reference)
    entry = {"kind": "update", "account": saved["account"], "updateNonce": 1, "payloadHash": saved["update_identity"]}
    sdk = tmp_path / "sdk.json"
    good = json.dumps(_sdk_doc([entry]))
    sdk.write_text(good if refusal == "conflict" else json.dumps(dict(_sdk_doc([entry]), checksum="0" * 64)))
    capsys.readouterr()
    calls = _count_signatures(monkeypatch)

    # The SDK already signed the SALT_1 update at this nonce (or its journal cannot be read): SALT_2 is refused.
    assert _sign(desc, tmp_path / "refused", salt=SALT_2, sdk_path=sdk) == 2
    assert not calls and not _default_journal(desc).exists()

    # Retrying with the valid update must still be possible with the same recovery journal.
    sdk.write_text(good)
    capsys.readouterr()
    assert _sign(desc, tmp_path / "ok", sdk_path=sdk) == 0
    assert json.loads(capsys.readouterr().out)["journal_entry"] == journal.STATUS_RECORDED
    (recorded,) = _entries(_default_journal(desc))
    assert recorded["new_salt"] == "0x" + SALT_1.hex()


@pytest.mark.parametrize("option", ["--voter0-env", "--voter1-env", "--new-key-env"])
def test_private_key_pasted_as_a_variable_name_is_never_printed(
    birth_descriptor, tmp_path, monkeypatch, capsys, option
):
    desc, _ = birth_descriptor
    pasted = "5a" * 32
    if option != "--new-key-env":
        monkeypatch.setitem(globals(), "ENV_V0" if option == "--voter0-env" else "ENV_V1", pasted)
    calls = _count_signatures(monkeypatch)
    assert _sign(desc, tmp_path / "bad", new_env=pasted if option == "--new-key-env" else ENV_F) == 2
    captured = capsys.readouterr()
    assert option in captured.err
    assert pasted not in captured.out + captured.err
    assert not calls and not _default_journal(desc).exists()


_RPC_COMMANDS = {
    "inspect": [],
    "plan-exit": ["--descriptor", "unread.json"],
    "discover": ["--deployment", "unread.json"],
    "export-descriptor": ["--account", "0x" + "12" * 20, "--deployment", "unread.json", "--out", "unwritten.json"],
    "sign-update": [
        "--descriptor", "unread.json", "--out", "unwritten.json", "--op", "REMOVE", "--index", "0",
        "--new-salt", "0x" + SALT_1.hex(),
        "--voter0-index", "0", "--voter0-kind", "3", "--voter0-env", ENV_V0,
        "--voter1-index", "1", "--voter1-kind", "4", "--voter1-env", ENV_V1,
    ],
}  # fmt: skip


@pytest.mark.parametrize("command", sorted(_RPC_COMMANDS))
@pytest.mark.parametrize(
    "url", ["http://127.0.0.1:1", "http://localhost:8545", "http://user:s3cretpass@node.example/v2"]
)
def test_plain_http_rpc_needs_an_explicit_flag(monkeypatch, capsys, command, url):
    def forbidden(_url):
        raise AssertionError("an unvalidated URL reached the default RPC client")

    monkeypatch.setattr(chain.Web3RpcClient, "from_rpc_url", forbidden)
    assert cli.main([command, "--rpc", url, *_RPC_COMMANDS[command]]) == 2
    err = capsys.readouterr().err
    assert "https://" in err and "--allow-insecure-rpc" in err
    assert url not in err and "s3cretpass" not in err


@pytest.mark.parametrize(
    ("url", "flags"),
    [
        ("http://127.0.0.1:8545", ["--allow-insecure-rpc"]),
        ("http://localhost:8545", ["--allow-insecure-rpc"]),
        ("https://node.example", []),
    ],
)
def test_accepted_rpc_url_reaches_the_default_client(birth_descriptor, monkeypatch, url, flags):
    desc, _ = birth_descriptor
    seen = []

    def connect(rpc_url):
        seen.append(rpc_url)
        return FakeRpcClient(head_block=5)

    monkeypatch.setattr(chain.Web3RpcClient, "from_rpc_url", connect)
    assert cli.main(["inspect", "--rpc", url, "--descriptor", str(desc), *flags]) == 0
    assert seen == [url]


def _live_rpc(desc_path: Path, nonce: int, *, flags: int = 0, commitment: bytes | None = None) -> FakeRpcClient:
    desc = descriptor.load_descriptor_json(desc_path.read_text(encoding="utf-8"))
    account = desc.account
    rpc = FakeRpcClient(head_block=42)
    rpc.codes[account] = crypto.clone_runtime(desc.deployment.implementation)
    state_word = _pack_state_word(commitment or desc.birth.commitment, update_nonce=nonce, rotated=True) | flags
    rpc.calls[account, crypto.ABI_STATE] = state_word.to_bytes(32, "big")
    rpc.calls[account, crypto.ABI_PQ_ROOT] = crypto.ZERO_WORD
    return rpc


@pytest.mark.parametrize("record", ["mode_pq", "upgrade", "migra", "snapshot_migra", "lock"])
def test_descriptor_refuses_classical_signing_before_reservation(
    birth_descriptor, tmp_path, monkeypatch, capsys, record
):
    desc_path, _ = birth_descriptor
    doc = json.loads(desc_path.read_text(encoding="utf-8"))
    snapshot = {
        "chain_id": 1,
        "block_number": 42,
        "block_hash": "0x" + SALT_1.hex(),
        "update_nonce": 0,
        "pq_epoch": 0,
        "commitment": doc["birth"]["commitment"],
        "pq_root": "0x" + crypto.ZERO_WORD.hex(),
        "mode_pq": record == "mode_pq",
    }
    if record == "upgrade":
        snapshot["upgrade"] = {
            "epoch": 1,
            "target": "0x" + "11" * 20,
            "code_hash": "0x" + SALT_1.hex(),
            "scheme": "0x" + crypto.ZERO_ADDRESS.hex(),
            "scheme_epoch": 0,
            "scheme_code_hash": "0x" + crypto.ZERO_WORD.hex(),
            "publication_key": "0x" + crypto.ZERO_WORD.hex(),
        }
    elif record == "migra":
        doc["migra"] = "0x01"
    elif record == "snapshot_migra":
        snapshot["migra"] = "0x01"
    elif record == "lock":
        snapshot["lock"] = True
    doc["snapshots"] = [snapshot]
    desc_path.write_text(json.dumps(doc), encoding="utf-8")

    calls = _count_signatures(monkeypatch)
    out = tmp_path / "bad"
    assert _sign(desc_path, out) == 2
    reason = "lock" if record == "lock" else "descriptor records MIGRA, MODE_PQ or UPGRADED"
    assert reason in capsys.readouterr().err
    assert not calls and not _default_journal(desc_path).parent.exists() and not out.exists()


@pytest.mark.parametrize("flag", [crypto.MODE_PQ, crypto.UPGRADED, crypto.LOCK])
def test_rpc_refuses_nonclassical_or_locked_state_before_reservation(
    birth_descriptor, tmp_path, monkeypatch, capsys, flag
):
    desc, _ = birth_descriptor
    calls = _count_signatures(monkeypatch)
    out = tmp_path / "bad"
    assert _sign(desc, out, rpc=_live_rpc(desc, 0, flags=flag)) == 2
    assert "live MODE_PQ, UPGRADED or LOCK" in capsys.readouterr().err
    assert not calls and not _default_journal(desc).parent.exists() and not out.exists()


def test_rpc_refuses_wrong_base_commitment_before_reservation(birth_descriptor, tmp_path, monkeypatch, capsys):
    desc, _ = birth_descriptor
    journal_path = _default_journal(desc)
    assert _sign(desc, tmp_path / "signed") == 0
    before = journal_path.read_bytes()
    calls = _count_signatures(monkeypatch)
    out = tmp_path / "bad"
    assert _sign(desc, out, rpc=_live_rpc(desc, 0, commitment=crypto.ZERO_WORD)) == 2
    assert "live commitment mismatch" in capsys.readouterr().err
    assert not calls and not out.exists()
    assert journal_path.read_bytes() == before


def test_rpc_reorg_prevents_reservation(birth_descriptor, tmp_path, monkeypatch, capsys):
    desc, _ = birth_descriptor
    rpc = _live_rpc(desc, 0)
    monkeypatch.setattr(rpc, "get_block", lambda block: (block, b"R" * 32))
    calls = _count_signatures(monkeypatch)
    assert _sign(desc, tmp_path / "bad", rpc=rpc) == 2
    assert "reorganized" in capsys.readouterr().err
    assert not calls and not _default_journal(desc).exists()


@pytest.mark.parametrize("nonce", [1, 2])
def test_rpc_refuses_spent_nonce(birth_descriptor, tmp_path, nonce, monkeypatch, capsys):
    desc, _ = birth_descriptor
    calls = _count_signatures(monkeypatch)
    assert _sign(desc, tmp_path / "bad", rpc=_live_rpc(desc, nonce)) == 2
    assert "updateNonce" in capsys.readouterr().err
    assert not calls and not _default_journal(desc).exists()


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        ("ef00", "0xef00"), ("ef0001", "0xef00"),
        ("ef01", "0xef01"), ("ef0100", "0xef01"), ("ef0101", "0xef01"),
        ("", "empty"), ("6001", "hash"),
    ],
)
def test_rpc_refuses_invalid_module(birth_descriptor, tmp_path, code, reason, monkeypatch, capsys):
    desc, _ = birth_descriptor
    rpc = _live_rpc(desc, 0)
    runtime = bytes.fromhex(code)
    module = crypto.ModuleConfig(b"M" * 20, crypto.keccak(runtime) if code.startswith("ef") else SALT_2)
    rpc.codes[module.module] = runtime
    calls = _count_signatures(monkeypatch)
    assert _sign(desc, tmp_path / "bad", rpc=rpc, module=module, index=0) == 2
    assert reason in capsys.readouterr().err
    assert not calls and not _default_journal(desc).exists()


@pytest.mark.parametrize("clear", [False, True])
def test_offline_module_warning(birth_descriptor, tmp_path, capsys, clear):
    desc, _ = birth_descriptor
    module = crypto.ModuleConfig() if clear else crypto.ModuleConfig(b"M" * 20, SALT_2)
    assert _sign(desc, tmp_path / "ok", module=module, index=0) == 0
    assert ("module code was not checked on-chain" in capsys.readouterr().err) == (not clear)


@pytest.mark.parametrize("clear", [False, True])
def test_rpc_module_checks_pin_one_block(birth_descriptor, tmp_path, clear):
    desc, _ = birth_descriptor
    rpc = _live_rpc(desc, 0)
    code = bytes.fromhex("6000")
    module = crypto.ModuleConfig() if clear else crypto.ModuleConfig(b"M" * 20, crypto.keccak(code))
    if not clear:
        rpc.codes[module.module] = code
    assert _sign(desc, tmp_path / "ok", rpc=rpc, module=module, index=0) == 0
    assert rpc.recorded_code_blocks == ([42] if clear else [42, 42])
    assert rpc.recorded_call_blocks == [42, 42]
    assert rpc.recorded_block_reads == [42]
