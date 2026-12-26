# SPDX-License-Identifier: MIT
"""Tests for the opt-in `glaux.migra` delivery of `plan-exit` and `build_catchup_transactions`."""

from __future__ import annotations

import dataclasses
import functools
import json
from pathlib import Path

import pytest
from eth_utils import keccak

from scripts.oracle.glaux_oracle import slh as oracle_slh
from scripts.recovery import chain, cli, codec, crypto, descriptor, signers
from scripts.recovery.tests.test_chain import (
    SIGNER_C,
    SIGNER_D,
    FakeRpcClient,
    _certified_copy_rpc,
    _certified_descriptor,
    _deployment,
    _pack_state_word,
    _signed_certified_history,
)
from scripts.recovery.tests.test_descriptor import _slh_keypairs
from scripts.recovery.tests.test_pq_cert_regressions import _copy_state, _recorded_descriptor, _signed_migra


def _bundled_migra() -> bytes:
    """Return the signed MIGRA for pq_epoch 2 with the certificate that installs that reserve in front of it."""
    _, _, change, _, _ = _signed_certified_history()
    payload = codec.parse_migra_calldata(_signed_migra())
    return codec.encode_migra_calldata(
        dataclasses.replace(payload, certificates=(descriptor.parse_change_certificate(change),))
    )


@functools.cache
def _birth_reserve_migra() -> bytes:
    """Sign once a MIGRA for the reserve of the birth (pq_epoch 1), which the certificate later replaces."""
    account, birth_seg, _, _, _ = _signed_certified_history()
    opening = birth_seg.opening
    payload = codec.parse_migra_calldata(_signed_migra())
    digest = crypto.migra_digest(
        account, opening.pq_root, payload.module, payload.module_code_hash, payload.init_policy_hash
    )
    legs = tuple(
        codec.PqSig(index=idx, pk=pk, sig=oracle_slh.sign(sk, digest)) for idx, (sk, pk) in enumerate(_slh_keypairs())
    )
    return codec.encode_migra_calldata(
        dataclasses.replace(
            payload,
            opening=codec.PqOpening(pq_epoch=1, key_ids=opening.key_ids, pq_root=opening.pq_root),
            pair=codec.PqPair(a=legs[0], b=legs[1]),
        )
    )


def _untouched_rpc() -> FakeRpcClient:
    return FakeRpcClient(chain_id=8453, head_block=10)


def _migrated_rpc(ran: str = "both") -> FakeRpcClient:
    """Return a copy that migrated at the given point in the history."""
    state = _copy_state(ran)
    rpc = _certified_copy_rpc(state, chain_id=10)
    word = _pack_state_word(
        bytes.fromhex("77" * 32), update_nonce=state.update_nonce, mode_pq=True, rotated=True, anchored=True
    )
    rpc.calls[(state.account, crypto.ABI_STATE)] = word.to_bytes(32, "big")
    return rpc


def _plan(
    rpc: FakeRpcClient, desc: descriptor.RecoveryDescriptor, migra: bytes | None
) -> tuple[signers.PreparedTx, ...]:
    """Plan everything `desc` holds for the copy behind `rpc`, as `plan-exit` does."""
    view = chain.reconstruct_with_descriptor(rpc, desc)
    return signers.build_catchup_transactions(
        view,
        deployment=desc.deployment,
        updates=tuple(codec.parse_update_block(record.block_bytes, 0)[0] for record in view.pending_updates),
        pq_changes=signers.pending_pq_changes(view, desc),
        migra=migra,
    )


def _run_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    desc: descriptor.RecoveryDescriptor,
    rpc: FakeRpcClient,
    *flags: str,
) -> tuple[int, str, str]:
    path = tmp_path / "desc.json"
    path.write_text(descriptor.dump_descriptor_json(desc), encoding="utf-8")
    code = cli.main(["plan-exit", "--rpc", "mock", "--descriptor", str(path), *flags], rpc_factory=lambda _url: rpc)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _snapshot(migra: bytes) -> descriptor.NetworkSnapshot:
    state = _copy_state("both")
    return descriptor.NetworkSnapshot(
        chain_id=1,
        block_number=45,
        block_hash=bytes.fromhex("99" * 32),
        update_nonce=1,
        pq_epoch=2,
        commitment=state.commitment,
        pq_root=state.pq_root,
        mode_pq=False,
        migra=migra,
    )


def test_plan_exit_without_the_flag_warns_and_leaves_migra_out(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    desc = dataclasses.replace(_certified_descriptor(), migra=_signed_migra())
    code, out, err = _run_cli(tmp_path, capsys, desc, _certified_copy_rpc(_copy_state("nothing"), chain_id=10))
    plan = json.loads(out)
    assert code == 0
    assert [tx["description"] for tx in plan["transactions"]] == ["pqCert[pq_epoch=2]", "config[0]"]
    assert (plan["pending_migra"], plan["migra_included"]) == (True, False)
    assert cli._PENDING_MIGRA_WARNING in plan["warnings"]
    assert cli._PENDING_MIGRA_WARNING in err


@pytest.mark.parametrize("holder", ["descriptor", "snapshot"])
@pytest.mark.parametrize(
    ("ran", "expected"),
    [
        ("untouched", ["entry(birth)+pqCert[pq_epoch=2]", "config[0]", "migra[pq_epoch=2]"]),
        ("nothing", ["pqCert[pq_epoch=2]", "config[0]", "migra[pq_epoch=2]"]),
        ("certificate", ["config[0]", "migra[pq_epoch=2]"]),
        ("both", ["migra[pq_epoch=2]"]),
    ],
)
def test_plan_exit_includes_migra_after_the_pending_operations(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], holder: str, ran: str, expected: list[str]
) -> None:
    desc = _certified_descriptor()
    if holder == "descriptor":
        desc = dataclasses.replace(desc, migra=_signed_migra())
    else:
        desc = dataclasses.replace(desc, snapshots=(_snapshot(_signed_migra()),))
    rpc = _untouched_rpc() if ran == "untouched" else _certified_copy_rpc(_copy_state(ran), chain_id=10)
    code, out, err = _run_cli(tmp_path, capsys, desc, rpc, "--include-migra")
    plan = json.loads(out)
    assert code == 0
    assert [tx["description"] for tx in plan["transactions"]] == expected
    assert plan["tx_count"] == len(expected)
    assert (plan["pending_migra"], plan["migra_included"]) == (True, True)
    assert not any("glaux.migra" in warning for warning in plan["warnings"])
    assert "glaux.migra" not in err
    last = plan["transactions"][-1]
    assert (last["to"], last["calldata_bytes"]) == ("0x" + desc.account.hex(), len(_signed_migra()))


def test_untouched_copy_gets_birth_and_migra_in_one_entry_transaction(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    desc = dataclasses.replace(_certified_descriptor(), updates=(), migra=_bundled_migra())
    (tx,) = _plan(_untouched_rpc(), desc, desc.migra)
    assert (tx.to, tx.description) == (_deployment().entry, "entry(birth)+migra[pq_epoch=2]")

    # GlauxEntry reads c(32) || birthLen(2) || BirthSegment and forwards every byte behind it to the account.
    segment = desc.birth.segment_bytes
    assert tx.calldata == desc.birth.commitment + len(segment).to_bytes(2, "big") + segment + _bundled_migra()
    entry = codec.parse_entry_payload(tx.calldata)
    assert entry.account_calldata[:4] == crypto.SEL_MIGRA == keccak(text="glaux.migra")[:4]
    assert codec.parse_migra_calldata(entry.account_calldata) == codec.parse_migra_calldata(_bundled_migra())

    code, out, _ = _run_cli(tmp_path, capsys, desc, _untouched_rpc(), "--include-migra")
    plan = json.loads(out)
    assert code == 0
    assert (plan["tx_count"], plan["migra_included"], plan["needs_birth"]) == (1, True, True)
    assert plan["transactions"][0]["calldata_bytes"] == len(tx.calldata)


def test_migra_carries_exactly_the_certificates_the_copy_still_lacks() -> None:
    # The update comes last, so the certificate goes out before it and MIGRA carries nothing.
    first = dataclasses.replace(_recorded_descriptor("certificate-first"), migra=_bundled_migra())
    txs = _plan(_certified_copy_rpc(_copy_state("nothing"), chain_id=10), first, first.migra)
    assert [tx.description for tx in txs] == ["pqCert[pq_epoch=2]", "config[0]", "migra[pq_epoch=2]"]
    assert txs[-1].calldata == _signed_migra()

    # The certificate comes last: it travels inside MIGRA and is not sent on its own.
    last = dataclasses.replace(_recorded_descriptor("update-first"), migra=_bundled_migra())
    txs = _plan(_certified_copy_rpc(_copy_state("nothing"), chain_id=10), last, last.migra)
    assert [tx.description for tx in txs] == ["config[0]", "migra[pq_epoch=2]"]
    assert txs[-1].calldata == _bundled_migra()
    assert {tx.to for tx in txs} == {last.account}
    txs = _plan(_untouched_rpc(), last, last.migra)
    assert [tx.description for tx in txs] == ["entry(birth)+config[0]", "migra[pq_epoch=2]"]
    assert [tx.to for tx in txs] == [_deployment().entry, last.account]

    # The copy ran the certificate already.
    (tx,) = _plan(_certified_copy_rpc(_copy_state("both"), chain_id=10), last, last.migra)
    assert (tx.to, tx.calldata) == (last.account, _signed_migra())


def test_oversized_migra_sends_its_certificates_first(monkeypatch: pytest.MonkeyPatch) -> None:
    desc = dataclasses.replace(_certified_descriptor(), updates=(), migra=_bundled_migra())
    segment = desc.birth.segment_bytes
    size = 34 + len(segment) + len(_bundled_migra())
    monkeypatch.setattr(signers, "MAX_TX_CALLDATA", size)
    assert len(_plan(_untouched_rpc(), desc, desc.migra)) == 1
    monkeypatch.setattr(signers, "MAX_TX_CALLDATA", size - 1)
    txs = _plan(_untouched_rpc(), desc, desc.migra)
    assert [tx.description for tx in txs] == ["entry(birth)+pqCert[pq_epoch=2]", "migra[pq_epoch=2]"]
    assert txs[-1].calldata == _signed_migra()


def test_migra_enforces_the_real_calldata_limit_with_or_without_pending_records() -> None:
    account, birth, _, _, _ = _signed_certified_history()
    current = _slh_keypairs()
    alternate = (oracle_slh.keypair(bytes([0xCC]) * 48), oracle_slh.keypair(bytes([0xDD]) * 48))
    opening = codec.PqOpening(pq_epoch=1, key_ids=birth.opening.key_ids, pq_root=birth.opening.pq_root)
    certificates = []
    changes = []

    def sign_leg(index: int, keypair: tuple[bytes, bytes], digest: bytes) -> codec.PqSig:
        sk, pk = keypair
        return codec.PqSig(index=index, pk=pk, sig=oracle_slh.sign(sk, digest))

    def pair_for(reserve: tuple[tuple[bytes, bytes], tuple[bytes, bytes]], digest: bytes) -> codec.PqPair:
        return codec.PqPair(
            a=sign_leg(0, reserve[0], digest),
            b=sign_leg(1, reserve[1], digest),
        )

    for epoch in range(2, 6):
        key_ids = (crypto.key_id(alternate[0][1]), crypto.key_id(alternate[1][1]), crypto.ZERO_WORD, crypto.ZERO_WORD)
        root = crypto.pq_root(epoch, key_ids)
        proofs = tuple(
            sign_leg(index, keypair, crypto.pq_cert_key_digest(account, opening.pq_root, root, index, key_ids[index]))
            for index, keypair in enumerate(alternate)
        )
        certificate = codec.PqCertificate(
            opening=opening,
            new_key_ids=key_ids,
            pair=pair_for(current, crypto.pq_cert_digest(account, opening.pq_root, root)),
            proofs=proofs,
        )
        certificates.append(certificate)
        changes.append(
            descriptor.PqChangeRecord(
                after_update_nonce=0,
                pq_epoch=epoch,
                key_ids=key_ids,
                certificate=codec.encode_pq_certificate(certificate),
            )
        )
        opening = codec.PqOpening(pq_epoch=epoch, key_ids=key_ids, pq_root=root)
        current, alternate = alternate, current

    digest = crypto.migra_digest(account, opening.pq_root, crypto.ZERO_ADDRESS, crypto.ZERO_WORD, crypto.ZERO_WORD)
    payload = codec.MigraPayload(
        certificates=tuple(certificates),
        opening=opening,
        module=crypto.ZERO_ADDRESS,
        module_code_hash=crypto.ZERO_WORD,
        init_policy_hash=crypto.ZERO_WORD,
        pair=pair_for(current, digest),
    )
    raw = codec.encode_migra_calldata(payload)
    assert len(raw) > 131_072
    desc = dataclasses.replace(_certified_descriptor(), updates=(), pq_changes=tuple(changes), migra=raw)
    view = chain.reconstruct_with_descriptor(_untouched_rpc(), desc)
    with_records = signers.build_catchup_transactions(view, deployment=desc.deployment, pq_changes=changes, migra=raw)
    bundle_only = signers.build_catchup_transactions(view, deployment=desc.deployment, migra=raw)
    assert len(bundle_only) == len(with_records) == 2
    assert all(len(tx.calldata) <= 131_072 for tx in bundle_only)
    assert bundle_only == with_records
    first, migration = bundle_only
    entry = codec.parse_entry_payload(first.calldata)
    assert entry.birth == birth
    (sent,) = codec.parse_pq_cert_calldata(entry.account_calldata, mode_pq=False).certificates
    assert codec.certificate_pq_form(sent) == certificates[0]
    suffix = dataclasses.replace(payload, certificates=tuple(certificates[1:]))
    assert codec.parse_migra_calldata(migration.calldata) == suffix

    # An anchored copy that already ran the first certificate needs only the trimmed, direct MIGRA.
    state = descriptor.apply_pq_change(descriptor.birth_state(desc), changes[0])
    (direct,) = _plan(_certified_copy_rpc(state, chain_id=10), desc, raw)
    assert (direct.to, direct.calldata) == (account, migration.calldata)


def test_certificates_after_the_signed_reserve_follow_migra() -> None:
    _, _, change, _, _ = _signed_certified_history()
    desc = dataclasses.replace(_certified_descriptor(), updates=(), migra=_birth_reserve_migra())
    txs = _plan(_untouched_rpc(), desc, desc.migra)
    assert [tx.description for tx in txs] == ["entry(birth)+migra[pq_epoch=1]", "pqCert[pq_epoch=2]"]
    assert codec.parse_entry_payload(txs[0].calldata).account_calldata == _birth_reserve_migra()
    # MODE_PQ is set by then, so the certificate travels under its PqOpening.
    (sent,) = codec.parse_pq_cert_calldata(txs[1].calldata, mode_pq=True).certificates
    assert sent == descriptor.parse_change_certificate(change)
    assert _plan(_migrated_rpc("nothing"), desc, desc.migra) == (txs[1],)

    view = chain.reconstruct_with_descriptor(_untouched_rpc(), desc)
    missing = dataclasses.replace(change, certificate=b"")
    with pytest.raises(signers.SignerError, match="carries no signed certificate"):
        signers.build_catchup_transactions(view, deployment=desc.deployment, pq_changes=(missing,), migra=desc.migra)


def test_migrated_copy_gets_no_second_migra(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    desc = dataclasses.replace(_certified_descriptor(), migra=_signed_migra())
    assert _plan(_migrated_rpc(), desc, desc.migra) == ()
    code, out, err = _run_cli(tmp_path, capsys, desc, _migrated_rpc(), "--include-migra")
    plan = json.loads(out)
    assert code == 0
    assert (plan["tx_count"], plan["transactions"]) == (0, [])
    assert (plan["pending_migra"], plan["migra_included"]) == (False, False)
    assert "glaux.migra" not in err


@pytest.mark.parametrize("migrated", [False, True])
def test_plan_exit_refuses_the_flag_without_a_migra(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], migrated: bool
) -> None:
    rpc = _migrated_rpc() if migrated else _untouched_rpc()
    code, out, err = _run_cli(tmp_path, capsys, _certified_descriptor(), rpc, "--include-migra")
    assert (code, out) == (2, "")
    assert "holds no signed glaux.migra" in err


def test_descriptor_migra_picks_the_fullest_payload_and_refuses_conflicts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    desc = _certified_descriptor()
    same = dataclasses.replace(desc, migra=_signed_migra(), snapshots=(_snapshot(_bundled_migra()),))
    assert signers.descriptor_migra(same) == _bundled_migra()

    # Both payloads are validly signed, for two different reserves: validation accepts them, the plan does not choose.
    conflict = dataclasses.replace(desc, migra=_birth_reserve_migra(), snapshots=(_snapshot(_signed_migra()),))
    descriptor.validate_descriptor(conflict)
    code, out, err = _run_cli(tmp_path, capsys, conflict, _untouched_rpc(), "--include-migra")
    assert (code, out) == (2, "")
    assert "conflicting glaux.migra" in err


def test_migra_refuses_a_classical_spend() -> None:
    desc = _certified_descriptor()
    spend = signers.build_spend_payload(
        _copy_state("both"),
        chain_id=10,
        spend_nonce=0,
        valid_until=2_000_000_000,
        voter0=(2, SIGNER_C),
        voter1=(3, SIGNER_D),
        calls=(crypto.CallSpec(to=SIGNER_C.public_key, value=1, min_call_gas=25_000, data=b""),),
    )
    view = chain.reconstruct_with_descriptor(_certified_copy_rpc(_copy_state("both"), chain_id=10), desc)
    assert len(signers.build_catchup_transactions(view, deployment=desc.deployment, spend=spend)) == 1
    with pytest.raises(signers.SignerError, match="cannot be combined with a classical spend"):
        signers.build_catchup_transactions(view, deployment=desc.deployment, spend=spend, migra=_signed_migra())


def test_migra_that_disagrees_with_the_planned_state_is_refused() -> None:
    _, birth_seg, change, _, _ = _signed_certified_history()
    dep = _deployment()
    desc = _certified_descriptor()
    born = chain.reconstruct_with_descriptor(_certified_copy_rpc(_copy_state("nothing"), chain_id=10), desc)
    done = chain.reconstruct_with_descriptor(_certified_copy_rpc(_copy_state("both"), chain_id=10), desc)
    payload = codec.parse_migra_calldata(_signed_migra())

    def changed(**fields: object) -> bytes:
        return codec.encode_migra_calldata(dataclasses.replace(payload, **fields))  # type: ignore[arg-type]

    flipped = bytearray(payload.pair.b.sig)
    flipped[100] ^= 0x01
    bad_leg = dataclasses.replace(payload.pair.b, sig=bytes(flipped))
    no_reserve_key = dataclasses.replace(payload.pair.b, pk=payload.pair.a.pk)
    refusals = (
        # The certificate that installs the signed reserve is missing.
        (born, _signed_migra(), "certificates in between are missing"),
        # The copy is past the signed reserve.
        (done, _birth_reserve_migra(), "signed for pq_epoch=1, but it meets pq_epoch=2"),
        # The same epoch with another reserve, another module than the signed one, and a damaged signature.
        (
            done,
            changed(
                opening=codec.PqOpening(
                    pq_epoch=2, key_ids=birth_seg.opening.key_ids, pq_root=crypto.pq_root(2, birth_seg.opening.key_ids)
                )
            ),
            "unknown reserve",
        ),
        (done, changed(module=bytes([0x78]) * crypto.ADDRESS_LEN), "MIGRA signature"),
        (done, changed(pair=codec.PqPair(a=payload.pair.b, b=payload.pair.a)), "two ordered reserve keys"),
        (done, changed(pair=dataclasses.replace(payload.pair, b=no_reserve_key)), "key is outside the reserve"),
        (done, changed(pair=dataclasses.replace(payload.pair, b=bad_leg)), "MIGRA signature"),
        # The older layout without an initial policy, and bytes that are no MIGRA.
        (done, changed(init_policy_hash=None), "legacy protocol"),
        (done, _signed_migra() + b"\x00", "invalid glaux.migra calldata"),
    )
    for view, migra, message in refusals:
        with pytest.raises(signers.SignerError, match=message):
            signers.build_catchup_transactions(view, deployment=dep, migra=migra)

    cert = descriptor.parse_change_certificate(change)
    corrupt_leg = dataclasses.replace(cert.pair.a, sig=bytes(crypto.SLH_SIG_LEN))
    corrupt_cert = dataclasses.replace(cert, pair=dataclasses.replace(cert.pair, a=corrupt_leg))
    with pytest.raises(signers.SignerError, match="certificate signature"):
        signers.build_catchup_transactions(born, deployment=dep, migra=changed(certificates=(corrupt_cert,)))

    # A pending record that names another reserve than the certificate inside MIGRA.
    other = dataclasses.replace(change, key_ids=birth_seg.opening.key_ids)
    with pytest.raises(signers.SignerError, match="installs another reserve"):
        signers.build_catchup_transactions(born, deployment=dep, pq_changes=(other,), migra=_bundled_migra())


def test_migra_refuses_duplicate_pending_certificate_epochs() -> None:
    _, _, change, _, _ = _signed_certified_history()
    desc = _certified_descriptor()
    born = chain.reconstruct_with_descriptor(_certified_copy_rpc(_copy_state("nothing"), chain_id=10), desc)
    with pytest.raises(signers.SignerError, match="pending certificate epochs must be strictly increasing"):
        signers.build_catchup_transactions(
            born, deployment=desc.deployment, pq_changes=(change, change), migra=_bundled_migra()
        )
