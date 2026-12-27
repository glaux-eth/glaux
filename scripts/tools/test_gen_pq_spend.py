"""Offline tests of `--chain-id` in the pqSpend benchmark generator.

A recording signer stands in for OpenSSL: it returns a deterministic public key and signature and keeps every digest
it signs, so the tests can check which chain each `pqSpend` digest binds without an SLH backend.
"""

import json
from pathlib import Path

import pytest
from eth_utils import keccak

from scripts.oracle.glaux_oracle import digest, encoding, slh
from scripts.tools import gen_pq_spend as gen

HEGOTA_DEVNET1 = 705537178
SPEND_TAG = keccak(text="GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)")
OPENING_AT = 4 + 5
OPENING_LEN = 4 + 4 * 32
PAIR_LEN = 2 * (1 + 32 + 7856)


class RecordingSigner:
    """Deterministic stand-in for the OpenSSL backend that records each signed digest."""

    def __init__(self):
        self.digests = []

    def key(self, seed):
        return keccak(b"pk" + seed)

    def sign(self, seed, digest):
        self.digests.append(digest)
        return self.key(seed), (keccak(seed + digest) * 246)[:7856]

    def verify(self, pk, digest, sig):
        return len(pk) == 32 and len(sig) == 7856


class RecordingBackend:
    """Context manager with the shape of `OpenSSL`."""

    last = None

    def __enter__(self):
        RecordingBackend.last = RecordingSigner()
        return RecordingBackend.last

    def __exit__(self, *exc):
        return False


def spend_rows(rows):
    return {key: bytes.fromhex(value[2:]) for key, value in rows.items() if key.startswith("pq_spend_")}


def benchmark_account():
    nick = bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c")
    manifest = json.loads(Path("deploy/glaux-k2-testnet-candidate.json").read_text())
    impl = bytes.fromhex(manifest["addresses"]["I"][2:])
    init = bytes.fromhex("3d603480600a3d3981f33615603257363d3d373d3d3d363d73") + impl
    init += bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")
    return keccak(b"\xff" + nick + bytes(32) + keccak(init))[12:]


def expected_digest(rows, chain_id, count=1):
    """Recompute the `pq_spend_eth_<count>` digest independently of the generator."""
    account = benchmark_account()
    root = bytes.fromhex(rows["root"][2:])
    hashed, _ = gen.calls(count, False)
    struct = SPEND_TAG + root + gen.word(chain_id) + gen.word(0) + gen.word(2**40 - 1) + hashed
    return keccak(b"\x19\x00" + account + keccak(struct))


@pytest.mark.parametrize("chain_id", [31337, HEGOTA_DEVNET1, 2**256 - 1])
def test_every_spend_matches_oracle_for_its_wire_calls(chain_id):
    signer = RecordingSigner()
    rows = gen.generate(signer, chain_id)
    expected = []
    for row in spend_rows(rows).values():
        op = encoding.parse_operation(row)
        assert isinstance(op, encoding.PqSpend)
        assert op.opening.pq_root == bytes.fromhex(rows["root"][2:])
        message = digest.pqspend_digest(
            benchmark_account(), op.opening.pq_root, chain_id, 0, op.valid_until, digest.calls_hash(op.calls)
        )
        expected.extend([message, message])
    assert signer.digests[2:] == expected


def test_committed_fixture_signatures_verify_on_default_chain():
    rows = spend_rows(json.loads(gen.DEFAULT_OUT.read_text()))
    assert len(rows) == 6
    for row in rows.values():
        op = encoding.parse_operation(row)
        message = digest.pqspend_digest(
            benchmark_account(), op.opening.pq_root, 31337, 0, op.valid_until, digest.calls_hash(op.calls)
        )
        assert slh.pq_pair_verify(message, op.opening.key_ids, op.pair)


def test_default_chain_id_is_unchanged():
    implicit, explicit = RecordingSigner(), RecordingSigner()
    assert gen.DEFAULT_CHAIN_ID == 31337
    assert gen.generate(implicit) == gen.generate(explicit, chain_id=31337)
    assert implicit.digests == explicit.digests


def test_chain_id_binds_every_pq_spend_row_and_nothing_else():
    base_signer, hegota_signer = RecordingSigner(), RecordingSigner()
    base = gen.generate(base_signer)
    hegota = gen.generate(hegota_signer, chain_id=HEGOTA_DEVNET1)
    assert base.keys() == hegota.keys()
    # The reserve root and the MIGRA row bind no chain.
    assert base["root"] == hegota["root"]
    assert base["migra_0_0"] == hegota["migra_0_0"]
    base_spends, hegota_spends = spend_rows(base), spend_rows(hegota)
    assert len(base_spends) == 6
    for key, row in base_spends.items():
        other = hegota_spends[key]
        assert row != other
        assert len(row) == len(other)
        # Only the signature pair changes: selector, expiry, opening and the call wire are identical.
        cut = OPENING_AT + OPENING_LEN
        assert row[:cut] == other[:cut]
        assert row[cut + PAIR_LEN :] == other[cut + PAIR_LEN :]
    assert expected_digest(base, 31337) in base_signer.digests
    assert expected_digest(base, HEGOTA_DEVNET1) not in base_signer.digests
    assert expected_digest(hegota, HEGOTA_DEVNET1) in hegota_signer.digests
    assert expected_digest(hegota, 31337) not in hegota_signer.digests


@pytest.mark.parametrize("bad", [0, -1, 2**256, True, "705537178", 1.0, None])
def test_generate_refuses_invalid_chain_ids(bad):
    with pytest.raises((TypeError, ValueError)):
        gen.generate(RecordingSigner(), chain_id=bad)


def test_cli_default_writes_the_benchmark_fixture_path(tmp_path, monkeypatch):
    target = tmp_path / "pq-spend.json"
    monkeypatch.setattr(gen, "DEFAULT_OUT", target)
    assert gen.main([], backend=RecordingBackend) == 0
    assert json.loads(target.read_text()) == gen.generate(RecordingSigner())


def test_cli_chain_id_with_out(tmp_path, monkeypatch):
    fixture = tmp_path / "fixture.json"
    monkeypatch.setattr(gen, "DEFAULT_OUT", fixture)
    out = tmp_path / "hegota.json"
    assert gen.main(["--chain-id", str(HEGOTA_DEVNET1), "--out", str(out)], backend=RecordingBackend) == 0
    rows = json.loads(out.read_text())
    assert rows == gen.generate(RecordingSigner(), chain_id=HEGOTA_DEVNET1)
    assert expected_digest(rows, HEGOTA_DEVNET1) in RecordingBackend.last.digests
    assert not fixture.exists()


def test_cli_non_default_chain_id_requires_out(tmp_path, monkeypatch, capsys):
    fixture = tmp_path / "fixture.json"
    monkeypatch.setattr(gen, "DEFAULT_OUT", fixture)
    with pytest.raises(SystemExit) as raised:
        gen.main(["--chain-id", str(HEGOTA_DEVNET1)], backend=RecordingBackend)
    assert raised.value.code == 2
    assert "--out is required" in capsys.readouterr().err
    assert not fixture.exists()


@pytest.mark.parametrize("link", ["same", "symlink", "hardlink"])
def test_other_chain_cannot_replace_the_fixture_via_out(tmp_path, monkeypatch, link):
    fixture = tmp_path / "fixture.json"
    fixture.write_text("keep")
    monkeypatch.setattr(gen, "DEFAULT_OUT", fixture)
    out = tmp_path / "out.json"
    if link == "same":
        out = fixture
    elif link == "symlink":
        out.symlink_to(fixture)
    else:
        out.hardlink_to(fixture)
    with pytest.raises(SystemExit) as raised:
        gen.main(["--chain-id", str(HEGOTA_DEVNET1), "--out", str(out)], backend=RecordingBackend)
    assert raised.value.code == 2
    assert fixture.read_text() == "keep"


@pytest.mark.parametrize("text", ["0", "-5", "0x2a0d2a5a", "abc", "", str(2**256)])
def test_cli_rejects_malformed_chain_ids(text, tmp_path, monkeypatch):
    monkeypatch.setattr(gen, "DEFAULT_OUT", tmp_path / "fixture.json")
    with pytest.raises(SystemExit) as raised:
        gen.main(["--chain-id", text, "--out", str(tmp_path / "x.json")], backend=RecordingBackend)
    assert raised.value.code == 2
    assert not (tmp_path / "x.json").exists()


def test_cli_explicit_default_chain_id_keeps_default_path(tmp_path, monkeypatch):
    target = tmp_path / "pq-spend.json"
    monkeypatch.setattr(gen, "DEFAULT_OUT", target)
    assert gen.main(["--chain-id", "31337"], backend=RecordingBackend) == 0
    assert json.loads(target.read_text()) == gen.generate(RecordingSigner())
