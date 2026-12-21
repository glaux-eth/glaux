"""Offline tests of the Day-0 hegota-devnet-1 preparation tool.

One module-scoped build signs real SLH-DSA-SHA2-128s material through the command line with caller-supplied test
seeds; every other test reads that bundle or exercises a check that fails before any signing. The bundle is checked
against independent code: `eth_utils` and `eth_abi` for hashing and ABI, the oracle SLH-DSA implementation for keys
and signatures, and the standalone birth parser of `verify_address.py`. Nothing here touches a network.
"""

import ast
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from eth_abi import decode
from eth_utils import keccak

from scripts.oracle.glaux_oracle import k1
from scripts.oracle.glaux_oracle import slh as oracle_slh
from scripts.testnet import hegota_devnet1_prep as prep
from scripts.tools import verify_address

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts/testnet/hegota_devnet1_prep.py"
HEGOTA = 705537178
ACCOUNT = keccak(b"hegota-test/account")[12:]
SHELL = keccak(b"hegota-test/shell")[12:]
ANCHOR = keccak(b"hegota-test/anchor")[12:]
LOGIC = keccak(b"hegota-test/logic")[12:]
RECIPIENT = keccak(b"hegota-test/recipient")[12:]
VALUE = 12345
#: Caller-supplied test seeds: derived from labels, never the fixed seeds of the repository fixtures.
SEEDS = [hashlib.sha512(f"hegota-test/seed/{i}".encode()).digest()[:48] for i in (0, 1)]
FIXED_TEST_SEEDS = [bytes([i]) * 48 for i in (1, 2, 3)]
BIRTHPQ_TAG = keccak(text="GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)")
SPEND_TAG = keccak(text="GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)")
CALL_TAG = keccak(text="GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)")
SIG_LEN = 7856
PROOF_LEN = 1 + 32 + SIG_LEN
OPENING_LEN = 4 + 4 * 32
CALLS_AT = 4 + 5 + OPENING_LEN + 2 * PROOF_LEN
BIRTH_PROOFS_AT = 1 + OPENING_LEN + 32 + 84
MAGIC = keccak(text="glaux.eip7851.migrate.ok.v1")


def hx(data):
    return "0x" + data.hex()


def raw(value):
    return bytes.fromhex(value[2:])


def word(value):
    return value.to_bytes(32, "big")


def eip191(account, struct):
    return keccak(b"\x19\x00" + account + keccak(struct))


def flip(data, index):
    out = bytearray(data)
    out[index] ^= 1
    return bytes(out)


def legs(data, at, count):
    """Split `count` consecutive `index || pk || sig` proofs starting at `at`."""
    out = []
    for n in range(count):
        start = at + n * PROOF_LEN
        out.append((data[start], data[start + 1 : start + 33], data[start + 33 : start + PROOF_LEN]))
    return out


def build_args(seed_file, *extra):
    return [
        "build",
        "--account", hx(ACCOUNT),
        "--shell", hx(SHELL),
        "--anchor", hx(ANCHOR),
        "--recipient", hx(RECIPIENT),
        "--value-wei", str(VALUE),
        "--seed-file", str(seed_file),
        *extra,
    ]  # fmt: skip


def write_seeds(path, seeds):
    path.write_text(json.dumps({"schema": prep.SEED_SCHEMA, "seeds": [hx(seed) for seed in seeds]}))
    path.chmod(0o600)
    return path


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    directory = tmp_path_factory.mktemp("hegota")
    seed_file = write_seeds(directory / "seeds.json", SEEDS)
    out, preflight = directory / "bundle.json", directory / "preflight.json"
    args = build_args(seed_file, "--account-nonce", "7", "--out", str(out), "--preflight-json", str(preflight))
    subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), *args], cwd=ROOT, check=True, timeout=120)
    bundle = json.loads(out.read_text())
    payload = raw(bundle["migrate"]["payload"])
    end = 3 + int.from_bytes(payload[1:3], "big")
    return SimpleNamespace(
        directory=directory,
        bundle=bundle,
        bundle_path=out,
        preflight=json.loads(preflight.read_text()),
        payload=payload,
        birth=payload[3:end],
        canary=payload[end:],
        calldata=raw(bundle["migrate"]["calldata"]),
        transfer=raw(bundle["postMigration"]["pqSpend"]["calldata"]),
    )


# ---------------------------------------------------------------------------
# The bundle.
# ---------------------------------------------------------------------------


def test_default_chain_is_hegota_devnet1(built):
    assert prep.HEGOTA_DEVNET1_CHAIN_ID == HEGOTA
    assert built.bundle["chainId"] == HEGOTA
    assert built.bundle["network"] == "hegota-devnet-1"
    assert built.bundle["reserve"]["moduleTriple"] == "empty"


def test_lengths_match_the_two_key_reference(built):
    # docs/eip7851-migration.md: birth 16,027 bytes, canary 15,920 bytes, payload 31,950 bytes.
    assert len(built.birth) == 16027
    assert len(built.canary) == 15920 == CALLS_AT + 1
    assert len(built.payload) == 31950
    assert len(built.calldata) == 4 + 32 + 32 + 31968
    assert built.bundle["migrate"]["lengths"] == {"birth": 16027, "canary": 15920, "payload": 31950, "calldata": 32036}


def test_payload_follows_the_empty_module_triple_rules(built):
    payload, birth, canary = built.payload, built.birth, built.canary
    assert payload[0] == 0x01
    assert int.from_bytes(payload[1:3], "big") == len(birth)
    assert birth[0] == 0
    opening = birth[1 : 1 + OPENING_LEN]
    assert int.from_bytes(opening[:4], "big") == 1
    ids = [opening[4 + 32 * i : 36 + 32 * i] for i in range(4)]
    assert ids[2:] == [bytes(32)] * 2 and len({*ids[:2]}) == 2 and bytes(32) not in ids[:2]
    assert birth[1 + OPENING_LEN : 1 + OPENING_LEN + 32] == bytes(32)
    assert birth[1 + OPENING_LEN + 32 : BIRTH_PROOFS_AT] == bytes(84)
    assert canary[:4] == keccak(text="glaux.pqSpend")[:4]
    assert canary[CALLS_AT] == 0
    assert canary[9 : 9 + OPENING_LEN] == opening
    root = keccak(b"\x12" + opening)
    assert built.bundle["reserve"]["pqRoot"] == hx(root)
    assert built.bundle["reserve"]["keyIds"] == [hx(i) for i in ids[:2]]


def test_birth_parses_with_the_standalone_verifier(built):
    cert = verify_address.verify_birth(built.birth, bytes(32), "none")
    assert (cert["n"], cert["m"]) == (0, 2)
    assert cert["pqRoot"] == built.bundle["reserve"]["pqRoot"]
    assert (cert["initialModule"], cert["initialModuleCodeHash"]) == (hx(bytes(20)), hx(bytes(32)))
    assert cert["initPolicyHash"] == hx(bytes(32))
    assert cert["pqPublicKeys"][:2] == built.bundle["reserve"]["publicKeys"]


def test_signatures_bind_the_eoa_the_chain_and_the_nonce(built):
    birth, canary = built.birth, built.canary
    opening = birth[1 : 1 + OPENING_LEN]
    root = keccak(b"\x12" + opening)
    commitment = keccak(b"\x10\x00" + bytes(84) + keccak(b"\x11" + root + bytes(32)))
    for index, pk, sig in legs(birth, BIRTH_PROOFS_AT, 2):
        key_id = keccak(pk)
        digest = eip191(ACCOUNT, BIRTHPQ_TAG + commitment + word(index) + key_id)
        assert oracle_slh.verify(pk, digest, sig)
        assert not oracle_slh.verify(pk, eip191(SHELL, BIRTHPQ_TAG + commitment + word(index) + key_id), sig)

    expiry = int.from_bytes(canary[4:9], "big")
    assert expiry == prep.DEFAULT_VALID_UNTIL

    def spend_digest(account, chain_id, nonce, calls_hash):
        return eip191(account, SPEND_TAG + root + word(chain_id) + word(nonce) + word(expiry) + calls_hash)

    pair = legs(canary, 9 + OPENING_LEN, 2)
    assert [index for index, _, _ in pair] == [0, 1]
    for _, pk, sig in pair:
        assert oracle_slh.verify(pk, spend_digest(ACCOUNT, HEGOTA, 0, keccak(b"")), sig)
        assert not oracle_slh.verify(pk, spend_digest(ACCOUNT, 31337, 0, keccak(b"")), sig)
        assert not oracle_slh.verify(pk, spend_digest(ACCOUNT, HEGOTA, 1, keccak(b"")), sig)

    call_hash = keccak(CALL_TAG + bytes(12) + RECIPIENT + word(VALUE) + word(prep.DEFAULT_MIN_CALL_GAS) + keccak(b""))
    for _, pk, sig in legs(built.transfer, 9 + OPENING_LEN, 2):
        assert oracle_slh.verify(pk, spend_digest(ACCOUNT, HEGOTA, 1, keccak(call_hash)), sig)
        assert not oracle_slh.verify(pk, spend_digest(ACCOUNT, HEGOTA, 0, keccak(call_hash)), sig)


def test_post_migration_pq_spend_wire(built):
    transfer = built.transfer
    assert transfer[: 9 + OPENING_LEN] == built.canary[: 9 + OPENING_LEN]
    amount = VALUE.to_bytes(2, "big")
    tail = b"\x01" + RECIPIENT + b"\x02" + amount + prep.DEFAULT_MIN_CALL_GAS.to_bytes(4, "big") + bytes(3)
    assert transfer[CALLS_AT:] == tail
    spend = built.bundle["postMigration"]["pqSpend"]
    assert spend["nonce"] == 1 and spend["to"] == hx(ACCOUNT) and spend["valueWei"] == str(VALUE)
    parsed = prep.validate_pq_spend(transfer, ACCOUNT, HEGOTA, 1)
    assert parsed["calls"] == [prep.Call(RECIPIENT, VALUE, prep.DEFAULT_MIN_CALL_GAS)]
    assert built.bundle["postMigration"]["expectedCode"] == "0xef0101" + ANCHOR.hex()


def test_migrate_calldata_is_abi_encoded(built):
    assert built.calldata[:4] == keccak(text="migrate(bytes)")[:4]
    assert decode(["bytes"], built.calldata[4:])[0] == built.payload
    assert prep.decode_migrate_calldata(built.calldata) == built.payload


def test_signer_keys_match_the_reference_implementation():
    for seed in SEEDS:
        _, pk = oracle_slh.keypair(seed)
        assert prep.ReserveKey.from_seed(seed).pk == pk


def test_deterministic_pure_signature_matches_oracle(built):
    sk, pk = oracle_slh.keypair(SEEDS[0])
    digest = eip191(
        ACCOUNT,
        SPEND_TAG
        + keccak(b"\x12" + built.canary[9:141])
        + word(HEGOTA)
        + word(0)
        + word(prep.DEFAULT_VALID_UNTIL)
        + keccak(b""),
    )
    signature = legs(built.canary, 141, 2)[0][2]
    assert signature == oracle_slh.sign(sk, digest, context=b"")
    assert verify_address.slh_verify(pk, digest, signature)
    assert not verify_address.slh_verify(pk, digest, signature, context=b"other")


def test_type4_self_sponsored_nonces(built):
    type4 = built.bundle["type4"]
    assert type4["txNonce"] == 7
    assert type4["authorizationList"] == [{"chainId": HEGOTA, "address": hx(SHELL), "nonce": 8}]
    assert type4["from"] == type4["to"] == hx(ACCOUNT)
    assert type4["data"] == hx(built.calldata)


def test_no_secret_in_the_bundle(built):
    text = built.bundle_path.read_text()
    for seed in SEEDS:
        for part in (seed, seed[:16], seed[16:32]):
            assert part.hex() not in text


# ---------------------------------------------------------------------------
# Fixed test keys are never reused.
# ---------------------------------------------------------------------------


def test_no_fixed_test_key_reuse(built):
    fixed_ids = {hx(prep.ReserveKey.from_seed(seed).key_id) for seed in FIXED_TEST_SEEDS}
    assert fixed_ids.isdisjoint(built.bundle["reserve"]["keyIds"])
    fixture = json.loads((ROOT / "test/vectors/eip7851/eip7851.json").read_text())
    assert fixture["root"] != built.bundle["reserve"]["pqRoot"]
    assert prep.HARDCODED_TEST_SEEDS == frozenset(FIXED_TEST_SEEDS)


@pytest.mark.parametrize(
    "seeds",
    [
        FIXED_TEST_SEEDS[:2],
        [SEEDS[0], FIXED_TEST_SEEDS[2]],
        [SEEDS[0], bytes([0x42]) * 48],
        [SEEDS[0], SEEDS[0]],
        [SEEDS[0]],
        [SEEDS[0], SEEDS[1], *(hashlib.sha512(bytes([i])).digest()[:48] for i in range(3))],
        [SEEDS[0], SEEDS[1][:47]],
        [SEEDS[0], bytes(range(16)) * 3],
        [SEEDS[0], SEEDS[1][:32] + SEEDS[0][:16]],
        [SEEDS[0][:32] + SEEDS[1][16:32], SEEDS[1]],
    ],
)
def test_seed_policy_refuses(seeds):
    with pytest.raises(prep.PrepError):
        prep.check_seeds(seeds)


def test_cli_refuses_fixed_test_seeds_before_signing(tmp_path, capsys):
    seed_file = write_seeds(tmp_path / "seeds.json", FIXED_TEST_SEEDS[:2])
    assert prep.main(build_args(seed_file, "--out", str(tmp_path / "b.json"))) == 2
    assert "HARDCODED_TEST_SEED" in capsys.readouterr().err
    assert not (tmp_path / "b.json").exists()


# ---------------------------------------------------------------------------
# Offline validation: round trip and negatives.
# ---------------------------------------------------------------------------


def test_validate_payload_round_trip(built):
    checked = prep.validate_payload(built.payload, ACCOUNT, HEGOTA)
    assert hx(checked["pqRoot"]) == built.bundle["reserve"]["pqRoot"]
    assert (checked["birthLength"], checked["canaryLength"]) == (16027, 15920)


def _mutations(built):
    payload, end = built.payload, 3 + len(built.birth)
    birth_at = 3
    sig_at = birth_at + BIRTH_PROOFS_AT + 33
    nonempty_call = payload[: end + CALLS_AT] + b"\x01" + RECIPIENT + b"\x00" + (1).to_bytes(4, "big") + bytes(3)
    return {
        "version": (b"\x02" + payload[1:], "BAD_PAYLOAD"),
        "short": (payload[:2], "BAD_PAYLOAD"),
        "birth_length": (payload[:1] + (len(built.birth) + 1).to_bytes(2, "big") + payload[3:], "BAD_"),
        "curve_seats": (payload[:3] + b"\x03" + payload[4:], "BAD_PAYLOAD"),
        "epoch": (flip(payload, birth_at + 1 + 3), "pqEpoch"),
        "salt": (flip(payload, birth_at + 1 + OPENING_LEN), "salt"),
        "module": (flip(payload, birth_at + 1 + OPENING_LEN + 32), "MODULE_TRIPLE_NOT_EMPTY"),
        "init_policy": (flip(payload, birth_at + BIRTH_PROOFS_AT - 1), "MODULE_TRIPLE_NOT_EMPTY"),
        "proof_order": (flip(payload, birth_at + BIRTH_PROOFS_AT), "proof order"),
        "birth_signature": (flip(payload, sig_at + 100), "BAD_SIGNATURE"),
        "canary_selector": (flip(payload, end), "BAD_CANARY"),
        "canary_signature": (flip(payload, end + 9 + OPENING_LEN + 33 + 100), "BAD_SIGNATURE"),
        "canary_call": (nonempty_call, "BAD_CANARY"),
        "trailing": (payload + b"\x00", "BAD_CANARY"),
    }


@pytest.mark.parametrize(
    "name",
    [
        "version", "short", "birth_length", "curve_seats", "epoch", "salt", "module", "init_policy",
        "proof_order", "birth_signature", "canary_selector", "canary_signature", "canary_call", "trailing",
    ],
)  # fmt: skip
def test_validate_payload_negatives(built, name):
    mutated, code = _mutations(built)[name]
    with pytest.raises(prep.PrepError, match=code):
        prep.validate_payload(mutated, ACCOUNT, HEGOTA)


@pytest.mark.parametrize(("account", "chain_id"), [(SHELL, HEGOTA), (ACCOUNT, 31337), (ACCOUNT, HEGOTA + 1)])
def test_validate_payload_binds_account_and_chain(built, account, chain_id):
    with pytest.raises(prep.PrepError, match="BAD_SIGNATURE"):
        prep.validate_payload(built.payload, account, chain_id)


def test_validate_pq_spend_binds_the_nonce(built):
    with pytest.raises(prep.PrepError, match="BAD_SIGNATURE"):
        prep.validate_pq_spend(built.transfer, ACCOUNT, HEGOTA, 0)


@pytest.mark.parametrize("padding", [1, 31])
def test_spend_rejects_nonminimal_amount_even_with_valid_signatures(built, padding):
    pos = CALLS_AT + 1 + 20
    wire = built.transfer
    bad = wire[:pos] + bytes([wire[pos] + padding]) + bytes(padding) + wire[pos + 1 :]
    with pytest.raises(prep.PrepError, match="value"):
        prep.validate_pq_spend(bad, ACCOUNT, HEGOTA, 1)


@pytest.mark.parametrize(
    "overrides",
    [
        {"chain_id": 0},
        {"account": SHELL},
        {"anchor": ACCOUNT},
        {"recipient": ACCOUNT},
        {"recipient": bytes(20)},
        {"shell": b"\x01" * 19},
        {"value_wei": -1},
        {"value_wei": 2**256},
        {"valid_until": 2**40},
        {"account_nonce": -1},
        {"account_nonce": 2**64 - 2},
        {"seeds": FIXED_TEST_SEEDS[:2]},
    ],
)
def test_build_refuses_bad_inputs_before_signing(overrides):
    arguments = {
        "seeds": SEEDS,
        "account": ACCOUNT,
        "shell": SHELL,
        "anchor": ANCHOR,
        "recipient": RECIPIENT,
        "value_wei": VALUE,
    } | overrides
    with pytest.raises(prep.PrepError):
        prep.build_day0(**arguments)


# ---------------------------------------------------------------------------
# Preflight and the GO/NO-GO trace check.
# ---------------------------------------------------------------------------


def test_preflight_request(built):
    request = built.preflight
    assert request == built.bundle["preflight"]
    assert request["method"] == "debug_traceCall"
    call, block, config = request["params"]
    assert call == {"from": hx(ACCOUNT), "to": hx(ACCOUNT), "data": hx(built.calldata), "gas": hex(16_777_216)}
    assert block == "latest"
    assert config["tracer"] == "callTracer"
    assert config["stateOverrides"] == {hx(ACCOUNT): {"code": "0xef0100" + SHELL.hex()}}


def good_trace(calldata):
    return {
        "type": "CALL",
        "from": hx(ACCOUNT),
        "to": hx(ACCOUNT),
        "input": hx(calldata),
        "output": "0x",
        "calls": [
            {"type": "DELEGATECALL", "from": hx(ACCOUNT), "to": hx(LOGIC), "input": hx(calldata), "output": hx(MAGIC)}
        ],
    }


def test_check_trace_go(built):
    trace = good_trace(built.calldata)
    assert prep.check_trace(trace, ACCOUNT, built.calldata) == []
    assert prep.check_trace({"jsonrpc": "2.0", "id": 1, "result": trace}, ACCOUNT, built.calldata) == []


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"error": "invalid opcode: opcode 0xa7 not defined"}, "SETSELFDELEGATE_NOT_LIVE"),
        ({"error": "execution reverted", "calls": []}, "TOP_FRAME_ERROR"),
        ({"input": "0x00"}, "INPUT_MISMATCH"),
        ({"failed": True}, "TOP_FRAME_ERROR"),
        ({"revertReason": "reverted"}, "TOP_FRAME_ERROR"),
        ({"output": hx(MAGIC)}, "TOP_FRAME_OUTPUT"),
        ({"from": hx(SHELL)}, "TOP_FRAME_NOT_SELF_CALL"),
        ({"type": "CREATE"}, "TOP_FRAME_NOT_CALL"),
        ({"calls": [{"type": "DELEGATECALL", "from": hx(ACCOUNT), "output": "0x" + "00" * 32}]}, "NO_MIGRATE_MAGIC"),
        ({"calls": [{"type": "CALL", "from": hx(ACCOUNT), "output": hx(MAGIC)}]}, "NO_MIGRATE_MAGIC"),
        ({"calls": [{"type": "DELEGATECALL", "from": hx(ACCOUNT), "output": hx(MAGIC), "error": "x"}]}, "NO_MIGRATE"),
    ],
)
def test_check_trace_no_go(built, change, reason):
    reasons = prep.check_trace(good_trace(built.calldata) | change, ACCOUNT, built.calldata)
    assert any(item.startswith(reason) for item in reasons), reasons


@pytest.mark.parametrize(
    "change",
    [
        {"input": "0x00"},
        {"input": None},
        {"to": "0x"},
        {"calls": {}},
        {"calls": [None]},
        {"error": "execution reverted"},
        {"failed": True},
        {"revertReason": "reverted"},
    ],
)
def test_magic_cannot_mask_bad_delegate_frame(built, change):
    trace = good_trace(built.calldata)
    trace["calls"][0].update(change)
    assert prep.check_trace(trace, ACCOUNT, built.calldata)


@pytest.mark.parametrize(
    "failure",
    [
        {"error": "execution reverted"},
        {"error": "invalid opcode: 0xa7"},
        {"failed": True},
        {"revertReason": "reverted"},
        {"status": "0x0"},
    ],
)
def test_magic_cannot_mask_sibling_or_nested_failure(built, failure):
    trace = good_trace(built.calldata)
    child = {"type": "STATICCALL", "from": hx(ACCOUNT), "to": hx(ANCHOR), "input": "0x"}
    trace["calls"][0]["calls"] = [child]
    assert not prep.check_trace(trace, ACCOUNT, built.calldata)
    child["calls"] = [child.copy() | failure]
    assert prep.check_trace(trace, ACCOUNT, built.calldata)
    trace = good_trace(built.calldata)
    trace["calls"].append(child)
    assert prep.check_trace(trace, ACCOUNT, built.calldata)


@pytest.mark.parametrize("field", ["data", "from", "authorizationList", "preflight", "payload", "chainId"])
def test_trace_cli_refuses_inconsistent_send_bundle(built, tmp_path, capsys, field):
    bundle = json.loads(built.bundle_path.read_text())
    if field in ("preflight", "chainId"):
        bundle[field] = 31337
    elif field == "payload":
        bundle["migrate"][field] = "0x00"
    else:
        bundle["type4"][field] = hx(SHELL)
    path, trace = tmp_path / "bundle.json", tmp_path / "trace.json"
    path.write_text(json.dumps(bundle))
    trace.write_text(json.dumps(good_trace(built.calldata)))
    assert prep.main(["check-trace", "--bundle", str(path), "--trace", str(trace)]) == 2
    assert not capsys.readouterr().out


def test_trace_cli_rejects_duplicate_members(built, tmp_path):
    path = tmp_path / "trace.json"
    path.write_text('{"error":"invalid opcode: 0xa7","error":null,' + json.dumps(good_trace(built.calldata))[1:])
    assert prep.main(["check-trace", "--bundle", str(built.bundle_path), "--trace", str(path)]) == 2


@pytest.mark.parametrize("reply", [{"jsonrpc": "2.0", "id": 1, "error": {"code": -32601}}, None, [], "0x"])
def test_check_trace_refuses_malformed_replies(built, reply):
    assert prep.check_trace(reply, ACCOUNT, built.calldata) != []


def test_check_trace_cli(built, tmp_path, capsys):
    good, bad = tmp_path / "good.json", tmp_path / "bad.json"
    good.write_text(json.dumps({"jsonrpc": "2.0", "id": 1, "result": good_trace(built.calldata)}))
    bad.write_text(json.dumps(good_trace(built.calldata) | {"error": "invalid opcode: opcode 0xa7 not defined"}))
    assert prep.main(["check-trace", "--bundle", str(built.bundle_path), "--trace", str(good)]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "GO"
    assert prep.main(["check-trace", "--bundle", str(built.bundle_path), "--trace", str(bad)]) == 1
    assert json.loads(capsys.readouterr().out)["verdict"] == "NO_GO"
    assert prep.main(["check-trace", "--bundle", str(good), "--trace", str(good)]) == 2


# ---------------------------------------------------------------------------
# Code classifier, shell runtime, pins and the EIP-8151 probe.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "kind"),
    [
        (b"", "empty"),
        (bytes.fromhex("ef0100") + SHELL, "eip7702"),
        (bytes.fromhex("ef0101") + ANCHOR, "eip7851"),
        (bytes.fromhex("ef0102") + ANCHOR, "unknown-designator"),
        (bytes.fromhex("ef0101") + ANCHOR[:19], "malformed-designator"),
        (bytes.fromhex("ef01"), "malformed-designator"),
        (bytes.fromhex("6000"), "contract"),
    ],
)
def test_classify_code(code, kind):
    assert prep.classify_code(code)["kind"] == kind


def test_check_code_cli(capsys):
    migrated = "0xef0101" + ANCHOR.hex()
    assert prep.main(["check-code", "--anchor", hx(ANCHOR), "--code", migrated]) == 0
    report = json.loads(capsys.readouterr().out)
    assert (report["kind"], report["migrated"], report["delegate"]) == ("eip7851", True, hx(ANCHOR))
    assert prep.main(["check-code", "--anchor", hx(ANCHOR), "--code", "0xef0100" + SHELL.hex()]) == 1
    assert json.loads(capsys.readouterr().out)["kind"] == "eip7702"
    assert prep.main(["check-code", "--anchor", hx(ANCHOR), "--code", "0xef0101" + SHELL.hex()]) == 1
    assert prep.main(["check-code", "--anchor", hx(ANCHOR), "--code", "0xzz"]) == 2


def test_shell_runtime_layout():
    code = prep.shell_runtime(LOGIC, ANCHOR)
    assert len(code) == 127 and code[prep.SHELL_A7_OFFSET] == 0xA7
    assert code[20] == 0x73 and code[21:41] == LOGIC
    assert code[0x35] == code[0x37] == code[0x64] == code[0x68] == 0x5B
    assert code[62] == 0x7F and code[63:95] == MAGIC
    assert code[0x69] == 0x73 and code[0x6A:0x7E] == ANCHOR


def test_check_shell_cli(capsys):
    code = hx(prep.shell_runtime(LOGIC, ANCHOR))
    assert prep.main(["check-shell", "--logic", hx(LOGIC), "--anchor", hx(ANCHOR), "--code", code]) == 0
    assert json.loads(capsys.readouterr().out)["matches"] is True
    assert prep.main(["check-shell", "--logic", hx(LOGIC), "--anchor", hx(SHELL), "--code", code]) == 1


def test_slh_verifier_pins_match_the_repository():
    derived = keccak(b"\xff" + prep.NICK + prep.SLH_VERIFIER_SALT + prep.SLH_VERIFIER_INITCODE_KECCAK)[12:]
    assert hx(derived) == prep.SLH_VERIFIER.lower() == "0x8e54ce06a80620061bf0c54251f5f888b800caf9"
    assert prep.verify_slh_verifier_pin() == derived
    assert prep.SLH_VERIFIER_CODEHASH.hex().startswith("e12f5699")
    manifest = json.loads((ROOT / "deploy/glaux-k1-testnet-candidate.json").read_text())
    (node,) = [n for n in manifest["nick_dag"]["nodes"] if n["role"] == "V"]
    assert node["address"] == prep.SLH_VERIFIER
    assert raw(node["salt"]) == prep.SLH_VERIFIER_SALT
    assert raw(node["initcode_keccak"]) == prep.SLH_VERIFIER_INITCODE_KECCAK
    assert raw(node["runtime_codehash"]) == prep.SLH_VERIFIER_CODEHASH
    lock = json.loads((ROOT / "codehash.lock").read_text())
    (entry,) = [c for c in lock["contracts"] if c["name"] == "GlauxSlhVerifier"]
    assert raw(entry["runtime_keccak"]) == prep.SLH_VERIFIER_CODEHASH
    assert raw(entry["initcode_keccak"]) == prep.SLH_VERIFIER_INITCODE_KECCAK


def test_pins_cli(capsys):
    assert prep.main(["pins"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert prep.main(["pins", "--v-code", "0x6000"]) == 1


def test_ecrecover_probe(capsys):
    digest, r, s = keccak(b"probe"), word(5), word(6)
    request = prep.ecrecover_request(digest, r + s + b"\x01")
    assert request["params"][0]["to"] == "0x" + "00" * 19 + "01"
    assert raw(request["params"][0]["data"]) == digest + word(28) + r + s
    assert prep.classify_ecrecover(b"", ACCOUNT) == "empty"
    assert prep.classify_ecrecover(bytes(12) + ACCOUNT, ACCOUNT) == "account"
    assert prep.classify_ecrecover(bytes(32), ACCOUNT) == "other"
    with pytest.raises(prep.PrepError):
        prep.ecrecover_request(digest, r + s + b"\x02")


@pytest.mark.parametrize("high_s", [False, True])
def test_empty_probe_requires_a_valid_old_account_signature(capsys, high_s):
    digest = keccak(b"probe")
    account = k1.address_of(word(1))
    r, vs = k1.sign(word(1), digest)
    parity, s = divmod(int.from_bytes(vs, "big"), 2**255)
    if high_s:
        s, parity = k1.N - s, parity ^ 1
    signature = r + word(s) + bytes([27 + parity])
    args = ["ecrecover-probe", "--hash", hx(digest), "--signature", hx(signature), "--account"]
    assert prep.main([*args, hx(account), "--result", "0x"]) == 0
    assert json.loads(capsys.readouterr().out)["eip8151Restricted"] is True
    assert prep.main([*args, hx(account), "--result", hx(bytes(12) + account)]) == 1
    capsys.readouterr()
    assert prep.main([*args, hx(ACCOUNT), "--result", "0x"]) == 2
    assert not capsys.readouterr().out
    args[4] = hx(bytes(64) + b"\x1b")
    assert prep.main([*args, hx(account), "--result", "0x"]) == 2


# ---------------------------------------------------------------------------
# Seed files and the command line.
# ---------------------------------------------------------------------------


def test_fresh_seed_file(tmp_path):
    seeds = prep.generate_seeds(3)
    assert len(seeds) == 3 and len(set(seeds)) == 3
    path = tmp_path / "fresh.json"
    prep.write_seed_file(path, seeds, HEGOTA, ACCOUNT)
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    assert prep.read_seed_file(path) == seeds
    with pytest.raises(prep.PrepError, match="SEED_FILE_EXISTS"):
        prep.write_seed_file(path, prep.generate_seeds(2), HEGOTA, ACCOUNT)
    assert prep.read_seed_file(path) == seeds


def test_cli_never_overwrites_a_seed_file(tmp_path, capsys):
    existing = tmp_path / "seeds.json"
    existing.write_text("keep")
    args = [a if a != "--seed-file" else "--seed-out" for a in build_args(existing)]
    assert prep.main(args) == 2
    assert "SEED_FILE_EXISTS" in capsys.readouterr().err
    assert existing.read_text() == "keep"


@pytest.mark.parametrize("flag", ["--out", "--preflight-json"])
@pytest.mark.parametrize("alias", ["same", "symlink", "hardlink"])
def test_cli_preserves_input_seeds(tmp_path, flag, alias, monkeypatch):
    seed = write_seeds(tmp_path / "seeds.json", SEEDS)
    original = seed.read_bytes()
    out = tmp_path / "output.json"
    if alias == "symlink":
        out.symlink_to(seed)
    elif alias == "hardlink":
        out.hardlink_to(seed)
    else:
        out = seed
    monkeypatch.setattr(prep, "build_day0", lambda **kwargs: pytest.fail("signed before checking outputs"))
    assert prep.main(build_args(seed, flag, str(out))) == 2
    assert seed.read_bytes() == original


def test_cli_refuses_colliding_public_outputs_before_seed_creation(tmp_path):
    seed = tmp_path / "seeds.json"
    out = str(tmp_path / "public.json")
    args = build_args(seed, "--out", out, "--preflight-json", out)
    args[args.index("--seed-file")] = "--seed-out"
    assert prep.main(args) == 2
    assert not seed.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_read_seed_file_refuses_public_permissions(tmp_path):
    seed = write_seeds(tmp_path / "seeds.json", SEEDS)
    seed.chmod(0o644)
    with pytest.raises(prep.PrepError, match="0600"):
        prep.read_seed_file(seed)


def test_cli_requires_exactly_one_seed_source(tmp_path):
    seed_file = write_seeds(tmp_path / "seeds.json", SEEDS)
    with pytest.raises(SystemExit):
        prep.main([*build_args(seed_file), "--seed-out", str(tmp_path / "new.json")])
    with pytest.raises(SystemExit):
        prep.main([a for a in build_args(seed_file) if a not in ("--seed-file", str(seed_file))])


@pytest.mark.parametrize(
    ("flag", "value"),
    [("--chain-id", "0"), ("--chain-id", "0x2a0d2a5a"), ("--value-wei", "-1"), ("--keys", "5")],
)
def test_cli_refuses_malformed_numbers(tmp_path, flag, value):
    seed_file = write_seeds(tmp_path / "seeds.json", SEEDS)
    with pytest.raises(SystemExit) as raised:
        prep.main([*build_args(seed_file), flag, value])
    assert raised.value.code == 2


def test_cli_refuses_a_bad_checksum(tmp_path, capsys):
    seed_file = write_seeds(tmp_path / "seeds.json", SEEDS)
    checksummed = verify_address.checksum_address(ACCOUNT)
    letters = [i for i, char in enumerate(checksummed) if i >= 2 and char.isalpha()]
    upper = [i for i in letters if checksummed[i].isupper()]
    lower = [i for i in letters if checksummed[i].islower()]
    assert len(upper) >= 2 and len(lower) >= 2, "the test account needs a mixed-case checksum"
    flipped = upper[0]
    broken = checksummed[:flipped] + checksummed[flipped].lower() + checksummed[flipped + 1 :]
    args = [broken if a == hx(ACCOUNT) else a for a in build_args(seed_file)]
    assert prep.main(args) == 2
    assert "BAD_ADDRESS" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Standard library only.
# ---------------------------------------------------------------------------


def _imported_roots(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def test_imports_are_standard_library_only():
    allowed = set(sys.stdlib_module_names) | {"__future__"}
    assert _imported_roots(SCRIPT) - allowed == {"scripts"}
    assert _imported_roots(ROOT / "scripts/tools/verify_address.py") - allowed == set()
    for package in ("scripts/__init__.py", "scripts/tools/__init__.py", "scripts/testnet/__init__.py"):
        assert _imported_roots(ROOT / package) == set()


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (["pins"], 0),
        (["check-code", "--anchor", hx(ANCHOR), "--code", "0xef0101" + ANCHOR.hex()], 0),
        (["check-code", "--anchor", hx(ANCHOR), "--code", "0x"], 1),
    ],
)
def test_runs_without_site_packages(args, code):
    result = subprocess.run(
        [sys.executable, "-I", "-S", str(SCRIPT), *args], cwd=ROOT, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == code, result.stderr
    assert "Traceback" not in result.stderr
    json.loads(result.stdout)
