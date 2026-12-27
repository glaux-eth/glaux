"""Recovery of PQ-native accounts and module transitions."""

from dataclasses import replace

import eth_abi
import pytest

from scripts.oracle.glaux_oracle import slh
from scripts.recovery import chain, cli, codec, crypto, descriptor, signers
from scripts.recovery.tests.test_chain import (
    PINNED_LEGACY_DEPLOYMENTS,
    SIGNER_A,
    SIGNER_C,
    SIGNER_D,
    V040,
    FakeRpcClient,
    _candidate,
    _certified_descriptor,
    _configured_log_data,
    _deployment,
)
from scripts.recovery.tests.test_descriptor import _slh_keypairs

MODULE = b"1" * 20
CODE = b"2" * 32
POLICY = b"3" * 32


@pytest.fixture(scope="module")
def native_birth():
    pairs = _slh_keypairs()
    keys = [pk for _, pk in pairs]
    ids = (crypto.key_id(keys[0]), bytes(32), crypto.key_id(keys[1]), bytes(32))
    vector = (1).to_bytes(4, "big") + b"".join(ids)
    root = crypto.keccak(b"\x12" + vector)
    x = crypto.keccak(b"\x11" + root + bytes(32))
    c = crypto.keccak(b"\x10\x00" + MODULE + CODE + POLICY + x)
    dep = _deployment()
    account = crypto.create2_address(c, dep.init_hash)
    proofs = b"".join(
        bytes([i]) + pk + slh.sign(sk, crypto.birth_pq_digest(account, c, i, ids[i]))
        for i, (sk, pk) in zip((0, 2), pairs, strict=True)
    )
    wire = b"\0" + vector + bytes(32) + MODULE + CODE + POLICY + proofs
    desc = descriptor.RecoveryDescriptor(
        descriptor.DESCRIPTOR_SCHEMA,
        "0.6.0",
        account,
        dep,
        descriptor.BirthRecord(c, wire),
        (),
        (),
    )
    return desc, ids, root


def test_native_birth_descriptor_commits_module_triple(native_birth):
    desc, ids, root = native_birth
    dep, account = desc.deployment, desc.account
    c, wire = desc.birth.commitment, desc.birth.segment_bytes
    recovered = descriptor.validate_descriptor(descriptor.load_descriptor_json(descriptor.dump_descriptor_json(desc)))
    assert recovered.n == 0 and recovered.pq_root == root
    assert recovered.module_epoch == 1
    assert recovered.module_config.packed == MODULE + CODE + POLICY
    segment, end = codec.parse_birth_segment(wire)
    assert codec.encode_birth_segment(segment) == wire and end == 16027
    with pytest.raises(descriptor.DescriptorError, match="signature"):
        corrupt = wire[:-1] + bytes([wire[-1] ^ 1])
        descriptor.validate_descriptor(replace(desc, birth=descriptor.BirthRecord(c, corrupt)))
    for offset in (4, 133, 217, 249):
        bad = bytearray(wire)
        bad[offset] ^= 1
        with pytest.raises(descriptor.DescriptorError):
            descriptor.validate_descriptor(
                replace(desc, birth=descriptor.BirthRecord(c, bytes(bad))), verify_signatures=False
            )

    # A PQ-native birth announces the module with Migrated. A later pqSetModule revokes it at epoch two.
    rpc = FakeRpcClient(head_block=20)
    rpc.codes[account] = crypto.clone_runtime(dep.implementation)
    rpc.calls[account, crypto.ABI_STATE] = (crypto.ANCHORED | crypto.MODE_PQ).to_bytes(32, "big")
    rpc.calls[account, crypto.ABI_PQ_ROOT] = root
    tx = b"T" * 32
    rpc.txs[tx] = chain.RpcTx(tx, dep.entry, c + len(wire).to_bytes(2, "big") + wire, 10)
    rpc.logs = [
        chain.RpcLog(account, (crypto.TOPIC_CONFIGURED,), _configured_log_data(0, (), 1, ids, bytes(32)), 10, tx, 3),
        chain.RpcLog(
            account,
            (crypto.TOPIC_MIGRATED,),
            eth_abi.encode(["address", "bytes32", "bytes32"], [MODULE, CODE, POLICY]),
            10,
            tx,
            4,
        ),
        chain.RpcLog(account, (crypto.TOPIC_MODULE_CHANGED,), (2).to_bytes(32, "big") + bytes(96), 15, b"U" * 32, 1),
    ]
    module_slot = int.from_bytes(crypto.keccak(text="glaux.account.module"), "big") - 1
    rpc.storage[account, module_slot, 20] = (2 << 160).to_bytes(32, "big")
    view = chain.reconstruct_chain_state(rpc, account, dep)
    assert (view.module_epoch, view.module_config) == (2, crypto.ModuleConfig())
    view = chain.reconstruct_with_descriptor(rpc, desc)
    assert (view.module_epoch, view.module_config) == (2, crypto.ModuleConfig())
    rpc.storage.clear()
    with pytest.raises(chain.StateMismatchError, match="pinned storage"):
        chain.reconstruct_chain_state(rpc, account, dep)
    with pytest.raises(chain.StateMismatchError, match="PQ-only birth"):
        chain.reconstruct_with_descriptor(rpc, desc)
    rpc.storage[account, module_slot, 20] = ((1 << 160) | int.from_bytes(MODULE, "big")).to_bytes(32, "big")
    hash_slot = int.from_bytes(crypto.keccak(text="glaux.account.moduleHash"), "big") - 1
    rpc.storage[account, hash_slot, 20] = CODE
    with pytest.raises(chain.StateMismatchError, match="PQ-only birth"):
        chain.reconstruct_with_descriptor(rpc, desc)


PRE_V040 = _candidate("1a999ba7d65eb904f8ff6769dbab16c02bcb27b7")
LEGACY_DEPLOYMENTS = [
    ("0.3.0", _deployment()),
    *PINNED_LEGACY_DEPLOYMENTS,
    # An unpinned version cannot opt the pre-0.4.0 implementation into new features.
    ("0.6.0", PRE_V040),
]
CURRENT = _candidate("91cc8b13a3860f6b35ddb2e6860825e833b0dc06")
V015 = _candidate("515cb09d86e877d03a4efd7caba6de408d3b5c62")


def test_deployed_and_current_candidates_pin_their_own_protocol_version():
    assert descriptor.V060_CANDIDATE_INIT_HASH == CURRENT.init_hash
    assert descriptor.CANDIDATE_INIT_HASH == V015.init_hash
    for dep, version, other in ((CURRENT, "0.6.0", "0.15.0"), (V015, "0.15.0", "0.6.0")):
        assert descriptor.require_birth_protocol(dep.init_hash, True) == version
        assert descriptor.require_birth_protocol(dep.init_hash, True, version) == version
        with pytest.raises(descriptor.DescriptorError, match=f"protocol_version must match deployment {version}"):
            descriptor.require_birth_protocol(dep.init_hash, True, other)


@pytest.mark.parametrize("version,dep", [*LEGACY_DEPLOYMENTS, ("0.5.0", CURRENT)])
def test_birth_protocol_precedes_signature_checks(native_birth, version, dep):
    native_descriptor, _, _ = native_birth
    account = crypto.create2_address(native_descriptor.birth.commitment, dep.init_hash)
    desc = replace(native_descriptor, account=account, deployment=dep, protocol_version=version)
    reason = "protocol_version must match deployment 0.6.0" if dep == CURRENT else "does not support native PQ birth"
    for verify in (True, False):
        for replay in (descriptor.validate_descriptor, descriptor.replay_history):
            with pytest.raises(descriptor.DescriptorError, match=reason):
                replay(desc, verify_signatures=verify)


@pytest.mark.parametrize("version,dep", [*LEGACY_DEPLOYMENTS, ("0.6.0", CURRENT)])
def test_module_update_requires_current_protocol(version, dep):
    account, c, segment = signers.build_birth_segment((SIGNER_A, SIGNER_C, SIGNER_D), deployment=dep)
    desc = descriptor.RecoveryDescriptor(
        descriptor.DESCRIPTOR_SCHEMA,
        version,
        account,
        dep,
        descriptor.BirthRecord(c, codec.encode_birth_segment(segment)),
        (),
        (),
    )
    state = descriptor.birth_state(desc)
    if version in ("0.4.0", "0.5.0"):
        relabelled = replace(desc, protocol_version="0.6.0")
        for verify in (True, False):
            with pytest.raises(descriptor.DescriptorError, match=f"protocol_version must match deployment {version}"):
                descriptor.birth_state(relabelled, verify_signatures=verify)
    if state.legacy_protocol:
        with pytest.raises(signers.SignerError, match="OP_SET_MODULE is not supported on legacy protocol"):
            signers.build_update_block(
                state,
                op=crypto.OP_SET_MODULE,
                index=0,
                new_salt=b"S" * 32,
                voter0=(0, SIGNER_A),
                voter1=(2, SIGNER_D),
                module_config=crypto.ModuleConfig(MODULE, CODE, POLICY),
            )
    block, signed_state = signers.build_update_block(
        replace(state, legacy_protocol=False),
        op=crypto.OP_SET_MODULE,
        index=0,
        new_salt=b"S" * 32,
        voter0=(0, SIGNER_A),
        voter1=(2, SIGNER_D),
        module_config=crypto.ModuleConfig(MODULE, CODE, POLICY),
    )
    record = descriptor.UpdateRecord(1, "SET_MODULE", codec.encode_update_block(block))
    desc = replace(desc, updates=(record,))
    for verify in (True, False):
        if dep == CURRENT:
            assert descriptor.validate_descriptor(desc, verify_signatures=verify) == signed_state
            assert descriptor.replay_history(desc, verify_signatures=verify)[0] == signed_state
            assert descriptor.apply_update(state, record, verify_signatures=verify) == signed_state
        else:
            reason = "update_nonce=1 OP_SET_MODULE is not supported on legacy protocol"
            for replay in (descriptor.validate_descriptor, descriptor.replay_history):
                with pytest.raises(descriptor.DescriptorError, match=reason):
                    replay(desc, verify_signatures=verify)
            with pytest.raises(descriptor.DescriptorError, match=reason):
                descriptor.apply_update(state, record, verify_signatures=verify)


@pytest.mark.parametrize("dep", [V040, PRE_V040])
def test_pending_legacy_birth_rejects_module_update(dep, tmp_path, monkeypatch, capsys):
    account, c, segment = signers.build_birth_segment((SIGNER_A, SIGNER_C, SIGNER_D), deployment=dep)
    view = chain.reconstruct_chain_state(FakeRpcClient(), account, dep)
    view = replace(view, birth=descriptor.BirthRecord(c, codec.encode_birth_segment(segment)))
    state = signers._start_state(view, dep, segment, classical=True)
    with pytest.raises(signers.SignerError, match="OP_SET_MODULE is not supported on legacy protocol"):
        signers.build_update_block(
            state,
            op=crypto.OP_SET_MODULE,
            index=0,
            new_salt=b"S" * 32,
            voter0=(0, SIGNER_A),
            voter1=(2, SIGNER_D),
            module_config=crypto.ModuleConfig(MODULE, CODE, POLICY),
        )
    block, _ = signers.build_update_block(
        replace(state, legacy_protocol=False),
        op=crypto.OP_SET_MODULE,
        index=0,
        new_salt=b"S" * 32,
        voter0=(0, SIGNER_A),
        voter1=(2, SIGNER_D),
        module_config=crypto.ModuleConfig(MODULE, CODE, POLICY),
    )
    with pytest.raises(signers.SignerError, match="OP_SET_MODULE is not supported on legacy protocol"):
        signers.build_catchup_transactions(view, deployment=dep, updates=(block,))

    desc = descriptor.RecoveryDescriptor(
        descriptor.DESCRIPTOR_SCHEMA,
        descriptor.protocol_version_for_deployment(dep.init_hash),
        account,
        dep,
        view.birth,
        (),
        (),
    )
    desc_path = tmp_path / "legacy.json"
    out_path = tmp_path / "out.json"
    desc_path.write_text(descriptor.dump_descriptor_json(desc), encoding="utf-8")
    monkeypatch.setenv("GLAUX_LEGACY_V0", "a1" * 32)
    monkeypatch.setenv("GLAUX_LEGACY_V1", "c3" * 32)
    rc = cli.main(
        [
            "sign-update",
            "--descriptor",
            str(desc_path),
            "--out",
            str(out_path),
            "--op",
            "SET_MODULE",
            "--index",
            "0",
            "--new-salt",
            "0x" + ("53" * 32),
            "--module",
            "0x" + MODULE.hex(),
            "--module-code-hash",
            "0x" + CODE.hex(),
            "--init-policy-hash",
            "0x" + POLICY.hex(),
            "--voter0-index",
            "0",
            "--voter0-kind",
            str(SIGNER_A.kind),
            "--voter0-env",
            "GLAUX_LEGACY_V0",
            "--voter1-index",
            "1",
            "--voter1-kind",
            str(SIGNER_C.kind),
            "--voter1-env",
            "GLAUX_LEGACY_V1",
        ]
    )
    assert rc == 2
    assert "OP_SET_MODULE is not supported on legacy protocol" in capsys.readouterr().err
    assert not out_path.exists()
    assert not (tmp_path / "legacy.sign-journal.json").exists()


def test_pending_legacy_birth_rejects_native_pq(native_birth):
    desc, _, _ = native_birth
    account = crypto.create2_address(desc.birth.commitment, V040.init_hash)
    view = chain.reconstruct_chain_state(FakeRpcClient(), account, V040)
    with pytest.raises(signers.SignerError, match="does not support native PQ birth"):
        signers.build_catchup_transactions(replace(view, birth=desc.birth), deployment=V040)


def test_custom_patch_version_uses_current_migra_format():
    desc = _certified_descriptor()
    cert = descriptor.parse_change_certificate(desc.pq_changes[0])
    # Reuse the birth reserve's pair to check the wire format without verifying certificate signatures as MIGRA.
    payload = codec.MigraPayload((), cert.opening, MODULE, CODE, cert.pair, POLICY)
    custom = replace(desc, protocol_version="0.5.1", migra=codec.encode_migra_calldata(payload))
    assert not descriptor.validate_descriptor(custom, verify_signatures=False).legacy_protocol


def test_config_module_replay_and_revocation():
    dep = _deployment()
    account, c, segment = signers.build_birth_segment((SIGNER_A, SIGNER_C, SIGNER_D), deployment=dep)
    desc = descriptor.RecoveryDescriptor(
        descriptor.DESCRIPTOR_SCHEMA,
        "0.6.0",
        account,
        dep,
        descriptor.BirthRecord(c, codec.encode_birth_segment(segment)),
        (),
        (),
    )
    state = descriptor.birth_state(desc)
    for epoch, config in enumerate((crypto.ModuleConfig(MODULE, CODE, POLICY), crypto.ModuleConfig()), 1):
        block, signed_state = signers.build_update_block(
            state,
            op=5,
            index=0,
            new_salt=bytes([epoch]) * 32,
            voter0=(0, SIGNER_A),
            voter1=(2, SIGNER_D),
            module_config=config,
        )
        wire = codec.encode_update_block(block)
        assert wire.endswith(config.packed)
        assert codec.parse_config_calldata(crypto.SEL_CONFIG + wire) == block
        assert descriptor.update_identity(wire)[2] == crypto.keccak(config.packed)
        record = descriptor.UpdateRecord(epoch, "SET_MODULE", wire)
        desc = replace(desc, updates=desc.updates + (record,))
        state = descriptor.validate_descriptor(desc)
        assert signed_state == state
        assert state.slot_hashes == segment.opening.slot_hashes
        assert (state.module_epoch, state.module_config) == (epoch, config)
        with pytest.raises(codec.CodecError, match="SET_MODULE"):
            codec.parse_update_and_spend_calldata(crypto.SEL_UPDATE_SPEND + b"\x01" + wire)


def test_migration_binds_policy_to_wire_and_signed_digest():
    account = b"A" * 20
    keys = [b"a" * 32, b"b" * 32]
    ids = tuple(crypto.key_id(pk) for pk in keys) + (bytes(32), bytes(32))
    opening = codec.PqOpening(1, ids, crypto.pq_root(1, ids))
    pair = codec.PqPair(*(codec.PqSig(i, pk, bytes(7856)) for i, pk in enumerate(keys)))
    payload = codec.MigraPayload((), opening, MODULE, CODE, pair, POLICY)
    wire = codec.encode_migra_calldata(payload)
    assert wire[137:221] == MODULE + CODE + POLICY
    assert codec.parse_migra_calldata(wire) == payload
    with pytest.raises(codec.CodecError):
        codec.parse_migra_calldata(wire[:189] + wire[221:])
    with pytest.raises(codec.CodecError):
        codec.parse_migra_calldata(wire[:137] + bytes(52) + wire[189:])
    typehash = crypto.keccak(
        text="GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
    )
    fields = eth_abi.encode(
        ["bytes32", "bytes32", "address", "bytes32", "bytes32"], [typehash, opening.pq_root, MODULE, CODE, POLICY]
    )
    expected = crypto.keccak(b"\x19\x00" + account + crypto.keccak(fields))
    assert crypto.migra_digest(account, opening.pq_root, MODULE, CODE, POLICY) == expected
    assert crypto.migra_digest(account, opening.pq_root, MODULE, CODE) != expected


def test_module_event_epoch_reconstruction():
    def event(topic, fields, values, pos):
        return chain.RpcLog(bytes(20), (topic,), eth_abi.encode(fields, values), 10, bytes(32), pos)

    triple = ["address", "bytes32", "bytes32"]
    migration = event(crypto.TOPIC_MIGRATED, triple, [MODULE, CODE, POLICY], 0)
    revocation = event(crypto.TOPIC_MODULE_CHANGED, ["uint32", *triple], [2, bytes(20), bytes(32), bytes(32)], 1)
    assert chain.replay_module_logs([migration]) == (1, crypto.ModuleConfig(MODULE, CODE, POLICY))
    assert chain.replay_module_logs([migration, revocation]) == (2, crypto.ModuleConfig())
    with pytest.raises(chain.StateMismatchError):
        chain.replay_module_logs([revocation])
    with pytest.raises(chain.MalformedLogError):
        chain.replay_module_logs([replace(migration, data=migration.data[:-32])])
