// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {BirthKit, BBirth, BKey} from "../base/BirthKit.sol";
import {ECall, EHashOpening, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";
import {CoreTestBase} from "../GlauxV060Core.t.sol";
import {MatrixToken} from "../gas/PqSpendUsdMatrix.t.sol";
import {MinimalSafe2of3Reference} from "./Safe2of3Comparator.t.sol";
import {GlauxAccount} from "../../src/GlauxAccount.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import "../../src/lib/GlauxConstants.sol" as G;

// Per-transaction gas rows of a personal vault under three custody models (an EOA, a minimal 2-of-3 multisig
// reference and a Glaux account in classical and in PQ mode) for five operations: one ETH transfer, one ERC-20
// transfer, a key rotation, a batch of five ETH payments and the PQ reserve migration. Each contract writes one JSON
// file under test/gas/out; scripts/tools/annual_cost_matrix.py validates the rows and prices annual profiles.
//
// Conventions shared by every system, so that rows compare like for like:
// - one token (the OpenZeppelin ERC-20 of the PQ spend matrix) at 0xCAFE, and the payees 0xB000 + i fixed by the
//   signed PQ packets; every payee already exists, with a nonzero ETH balance and a nonzero token balance;
// - each payment moves 1 wei or 1 token unit;
// - exec_gas is the gas used inside the called frame (vm.lastCallGas), measured from an external self-call after
//   cooling every account and storage slot that a fresh transaction would find cold; refunds are not subtracted;
// - eip7623_total_gas = 21000 + max(4 * tokens + exec_gas, 10 * tokens), tokens = zero + 4 * nonzero calldata bytes;
// - a row is "local-measured" when exec_gas comes from this run, "protocol-constant" when the transaction is a plain
//   value transfer whose cost is fixed by the protocol (21000, no calldata, no execution).
//   The execution fork is recorded in each row. Glaux rows use the frozen v0.6.0 core in the v0.9.0 candidate tree.
// The rows make no claim about which system is cheaper; the multisig is a minimal clean-room reference, not a
// production multisig, and it has no batching, so its batch is five transactions.

/// @notice Serializes one transaction row with its EIP-7623 accounting and provenance label.
library AnnualRow {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    string internal constant MEASURED = "local-measured";
    string internal constant PROTOCOL = "protocol-constant";

    string internal constant EOA = "eoa";
    string internal constant SAFE = "safe-2of3-reference";
    string internal constant CLASSICAL = "glaux-v0.9.0-classical";
    string internal constant PQ = "glaux-v0.9.0-pq";

    string internal constant ETH = "eth_transfer";
    string internal constant ERC20_TRANSFER = "erc20_transfer";
    string internal constant ROTATION = "key_rotation";
    string internal constant BATCH = "batch_spend_5";
    string internal constant MIGRATION = "pq_reserve_migration";

    /// @dev One transaction of an operation: `txIndex` counts from 0 inside the operation.
    struct Tx {
        string system;
        string operation;
        uint256 txIndex;
        uint256 opsCount;
        uint256 execGas;
        bytes packet;
        string provenance;
    }

    function write(Tx memory t) internal returns (string memory) {
        uint256 zeros;
        for (uint256 i; i < t.packet.length; ++i) {
            if (t.packet[i] == 0) ++zeros;
        }
        uint256 other = t.packet.length - zeros;
        uint256 tokens = zeros + 4 * other;
        uint256 standard = 4 * tokens + t.execGas;
        uint256 floor = 10 * tokens;
        bool measured = keccak256(bytes(t.provenance)) == keccak256(bytes(MEASURED));
        require(t.opsCount > 0, "AnnualRow: no operation");
        require(measured ? t.execGas > 0 : t.execGas == 0 && t.packet.length == 0, "AnnualRow: provenance");
        string memory obj = string.concat(t.system, ".", t.operation, ".", VM.toString(t.txIndex));
        VM.serializeString(obj, "scenario", obj);
        VM.serializeString(obj, "system", t.system);
        VM.serializeString(obj, "operation", t.operation);
        VM.serializeString(obj, "execution_fork", VM.getEvmVersion());
        VM.serializeUint(obj, "tx_index", t.txIndex);
        VM.serializeUint(obj, "ops_count", t.opsCount);
        VM.serializeUint(obj, "exec_gas", t.execGas);
        VM.serializeUint(obj, "calldata_bytes", t.packet.length);
        VM.serializeUint(obj, "zero_bytes", zeros);
        VM.serializeUint(obj, "nonzero_bytes", other);
        VM.serializeUint(obj, "eip7623_total_gas", 21_000 + (standard > floor ? standard : floor));
        return VM.serializeString(obj, "provenance", t.provenance);
    }

    function append(string memory rows, string memory row) internal pure returns (string memory) {
        return bytes(rows).length == 0 ? row : string.concat(rows, ",", row);
    }

    function save(string memory rows, string memory file) internal {
        VM.createDir("test/gas/out", true);
        VM.writeJson(string.concat("[", rows, "]"), string.concat("test/gas/out/", file));
    }
}

/// @notice The EOA and the minimal 2-of-3 multisig reference. The EOA rotates its key the only way it can: it moves
/// its assets to a fresh key, one token sweep (measured) and one ETH sweep (protocol constant); a vault that holds
/// more tokens pays one sweep per token.
contract SafeEoaAnnualMatrixTest is Test {
    MatrixToken internal constant BENCH_TOKEN = MatrixToken(address(0xCAFE));
    address internal constant PAYEE0 = address(0xB000);
    uint160 internal constant PAYEES = 5;
    uint256 internal constant SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    uint256 internal constant SK0 = uint256(keccak256("annual.matrix.owner.0"));
    uint256 internal constant SK1 = uint256(keccak256("annual.matrix.owner.1"));
    uint256 internal constant SK2 = uint256(keccak256("annual.matrix.owner.2"));
    uint256 internal constant SK_NEW = uint256(keccak256("annual.matrix.owner.new"));
    uint256 internal constant SK_EOA = uint256(keccak256("annual.matrix.eoa"));
    uint256 internal constant SK_EOA_NEW = uint256(keccak256("annual.matrix.eoa.new"));

    MinimalSafe2of3Reference internal safe;
    address internal eoa;

    function setUp() public {
        vm.etch(address(BENCH_TOKEN), address(new MatrixToken()).code);
        safe = new MinimalSafe2of3Reference([vm.addr(SK0), vm.addr(SK1), vm.addr(SK2)]);
        eoa = vm.addr(SK_EOA);
        vm.deal(address(safe), 1 ether);
        vm.deal(eoa, 1 ether);
        BENCH_TOKEN.fund(address(safe));
        BENCH_TOKEN.fund(eoa);
        for (uint160 i; i < PAYEES; ++i) {
            vm.deal(_payee(i), 1);
            BENCH_TOKEN.fund(_payee(i));
        }
    }

    function test_safeAndEoaAnnualRows() public {
        string memory rows = _safeRows();
        rows = AnnualRow.append(rows, _eoaRows());
        AnnualRow.save(rows, "annual-matrix-safe-eoa.json");
    }

    // ================================================================================================ reference

    function _safeRows() internal returns (string memory rows) {
        rows = _safeRow(AnnualRow.ETH, 0, _exec(_payee(0), 1, ""));
        assertEq(_payee(0).balance, 2, "reference: ETH payment");

        bytes memory transfer = abi.encodeCall(ERC20.transfer, (_payee(0), 1));
        rows = AnnualRow.append(rows, _safeRow(AnnualRow.ERC20_TRANSFER, 0, _exec(address(BENCH_TOKEN), 0, transfer)));
        assertEq(BENCH_TOKEN.balanceOf(_payee(0)), 101, "reference: token payment");

        for (uint160 i; i < PAYEES; ++i) {
            rows = AnnualRow.append(rows, _safeRow(AnnualRow.BATCH, i, _exec(_payee(i), 1, "")));
        }
        assertEq(_payee(4).balance, 2, "reference: batch payments");

        bytes memory swap = abi.encodeCall(MinimalSafe2of3Reference.swapOwner, (vm.addr(SK2), vm.addr(SK_NEW)));
        rows = AnnualRow.append(rows, _safeRow(AnnualRow.ROTATION, 0, _exec(address(safe), 0, swap)));
        assertTrue(safe.isOwner(vm.addr(SK_NEW)), "reference: new owner");
        assertFalse(safe.isOwner(vm.addr(SK2)), "reference: retired owner");
        assertEq(safe.nonce(), 8, "reference: eight executions");
    }

    function _safeRow(string memory op, uint256 index, bytes memory packet) internal returns (string memory) {
        return _row(AnnualRow.SAFE, op, index, address(0), address(safe), packet);
    }

    /// @dev execTransaction calldata for the current nonce, signed by owners 0 and 1 in ascending signer order.
    function _exec(address to, uint256 value, bytes memory data) internal view returns (bytes memory) {
        bytes32 h = safe.getTransactionHash(to, value, data, safe.nonce());
        bytes memory a = _sig(SK0, h);
        bytes memory b = _sig(SK1, h);
        if (vm.addr(SK0) > vm.addr(SK1)) (a, b) = (b, a);
        return abi.encodeCall(MinimalSafe2of3Reference.execTransaction, (to, value, data, a, b));
    }

    /// @dev r || s || v, moved to low-s.
    function _sig(uint256 sk, bytes32 h) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sk, h);
        if (uint256(s) > SECP_N / 2) {
            s = bytes32(SECP_N - uint256(s));
            v = v == 27 ? 28 : 27;
        }
        return abi.encodePacked(r, s, v);
    }

    // ====================================================================================================== EOA

    function _eoaRows() internal returns (string memory rows) {
        string memory sys = AnnualRow.EOA;
        rows = _constant(sys, AnnualRow.ETH, 0);
        bytes memory transfer = abi.encodeCall(ERC20.transfer, (_payee(0), 1));
        rows = AnnualRow.append(rows, _row(sys, AnnualRow.ERC20_TRANSFER, 0, eoa, address(BENCH_TOKEN), transfer));
        assertEq(BENCH_TOKEN.balanceOf(_payee(0)), 102, "eoa: token payment");
        for (uint160 i; i < PAYEES; ++i) {
            rows = AnnualRow.append(rows, _constant(sys, AnnualRow.BATCH, i));
        }

        address fresh = vm.addr(SK_EOA_NEW);
        uint256 held = BENCH_TOKEN.balanceOf(eoa);
        bytes memory sweep = abi.encodeCall(ERC20.transfer, (fresh, held));
        rows = AnnualRow.append(rows, _row(sys, AnnualRow.ROTATION, 0, eoa, address(BENCH_TOKEN), sweep));
        rows = AnnualRow.append(rows, _constant(sys, AnnualRow.ROTATION, 1));
        assertEq(BENCH_TOKEN.balanceOf(fresh), held, "eoa: token sweep");
        assertEq(BENCH_TOKEN.balanceOf(eoa), 0, "eoa: emptied");
    }

    /// @dev A plain value transfer from an EOA: 21000 gas, no calldata, no execution.
    function _constant(string memory sys, string memory op, uint256 index) internal returns (string memory) {
        return AnnualRow.write(AnnualRow.Tx(sys, op, index, 1, 0, "", AnnualRow.PROTOCOL));
    }

    // ================================================================================================ measuring

    function _row(
        string memory sys,
        string memory op,
        uint256 index,
        address sender,
        address target,
        bytes memory packet
    ) internal returns (string memory) {
        uint256 used = this.measure(sender, target, packet);
        return AnnualRow.write(AnnualRow.Tx(sys, op, index, 1, used, packet, AnnualRow.MEASURED));
    }

    /// @notice Calls `target` with `packet` (from `sender` when nonzero) after cooling every account and slot that a
    /// fresh transaction finds cold; returns the gas used inside the called frame.
    /// @dev External, so that the measured call stays nested under transaction isolation.
    function measure(address sender, address target, bytes calldata packet) external returns (uint256) {
        vm.cool(address(BENCH_TOKEN));
        for (uint160 i; i < PAYEES; ++i) {
            vm.cool(_payee(i));
        }
        vm.cool(address(safe));
        vm.cool(target);
        if (sender != address(0)) vm.prank(sender);
        (bool ok, bytes memory ret) = target.call(packet);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        return vm.lastCallGas().gasTotalUsed;
    }

    function _payee(uint160 i) internal pure returns (address) {
        return address(uint160(PAYEE0) + i);
    }
}

/// @notice A Glaux account born through GlauxEntry with three kind-3 (secp256k1) slots, threshold two. The batch is
/// one SPEND with five calls; the key rotation is one REPLACE of slot 2 voted by seats 0 and 1.
contract GlauxClassicalAnnualMatrixTest is BirthKit {
    MatrixToken internal constant BENCH_TOKEN = MatrixToken(address(0xCAFE));
    address internal constant PAYEE0 = address(0xB000);
    uint160 internal constant PAYEES = 5;
    uint32 internal constant CALL_GAS = 100_000;
    uint40 internal constant EXPIRY = type(uint40).max;
    uint256 internal constant SEED = uint256(keccak256("annual.matrix.glaux.classical"));
    bytes32 internal constant ROTATION_SALT = keccak256("annual.matrix.glaux.rotation");

    function setUp() public override {
        super.setUp();
        vm.etch(address(BENCH_TOKEN), address(new MatrixToken()).code);
        for (uint160 i; i < PAYEES; ++i) {
            vm.deal(_payee(i), 1);
            BENCH_TOKEN.fund(_payee(i));
        }
    }

    function test_glauxClassicalAnnualRows() public {
        BBirth memory b = makeBirth(3, [uint8(3), uint8(3), uint8(3), uint8(0)], SEED);
        bornAccount(b);
        vm.deal(b.acct, 1 ether);
        BENCH_TOKEN.fund(b.acct);
        string memory sys = AnnualRow.CLASSICAL;

        ECall[] memory cs = new ECall[](1);
        cs[0] = ECall(_payee(0), 1, CALL_GAS, "");
        string memory rows = _row(sys, AnnualRow.ETH, 1, b.acct, _spend(b, 0, cs));
        assertEq(_payee(0).balance, 2, "glaux: ETH payment");

        cs[0] = ECall(address(BENCH_TOKEN), 0, CALL_GAS, abi.encodeCall(ERC20.transfer, (_payee(0), 1)));
        rows = AnnualRow.append(rows, _row(sys, AnnualRow.ERC20_TRANSFER, 1, b.acct, _spend(b, 1, cs)));
        assertEq(BENCH_TOKEN.balanceOf(_payee(0)), 101, "glaux: token payment");

        cs = new ECall[](PAYEES);
        for (uint160 i; i < PAYEES; ++i) {
            cs[i] = ECall(_payee(i), 1, CALL_GAS, "");
        }
        rows = AnnualRow.append(rows, _row(sys, AnnualRow.BATCH, PAYEES, b.acct, _spend(b, 2, cs)));
        assertEq(_payee(4).balance, 2, "glaux: batch payments");

        uint256 st = stateOf(b.acct);
        BKey memory cand = makeKey(3, uint256(ROTATION_SALT));
        rows = AnnualRow.append(rows, _row(sys, AnnualRow.ROTATION, 1, b.acct, _rotation(b, cand)));
        assertEq(stateOf(b.acct), withCommitment(st + (uint256(1) << 40), _rotated(b, cand)), "glaux: rotation");
        assertEq(stateOf(b.acct) & ((uint256(1) << 40) - 1), 3, "glaux: three spends");

        AnnualRow.save(rows, "annual-matrix-glaux-classical.json");
    }

    /// @dev SEL_SPEND || validUntil || CurveOpening(0, 1) || vote(0) || vote(1) || Calls.
    function _spend(BBirth memory b, uint64 nonce, ECall[] memory cs) internal view returns (bytes memory) {
        VoteOp memory t = spendVote(b.acct, block.chainid, nonce, EXPIRY, GlauxRef.callsHash(cs));
        bytes memory head = abi.encodePacked(EXPIRY, curveOpeningOf(b, 0, 1), signVote(b, 0, t), signVote(b, 1, t));
        return bytes.concat(SEL_SPEND, head, GlauxEncoder.calls(cs));
    }

    /// @dev SEL_CONFIG || REPLACE of slot 2 by `cand` for update nonce 1, voted by seats 0 and 1.
    function _rotation(BBirth memory b, BKey memory cand) internal pure returns (bytes memory) {
        bytes32 subject = slotHashOf(cand);
        VoteOp memory t = configVote(b.acct, 1, GlauxEncoder.REPLACE, 2, subject, ROTATION_SALT);
        bytes32 sh =
            keccak256(abi.encode(CONFIG_TYPEHASH, uint16(1), GlauxEncoder.REPLACE, uint8(2), subject, ROTATION_SALT));
        bytes memory head = abi.encodePacked(curveOpeningOf(b, 0, 1), signVote(b, 0, t), signVote(b, 1, t));
        bytes memory tail =
            abi.encodePacked(GlauxEncoder.REPLACE, uint8(2), rootOf(b.h), b.h.salt, ROTATION_SALT, cand.kind, cand.key);
        return bytes.concat(SEL_CONFIG, head, tail, signStruct(cand, b.acct, sh));
    }

    /// @dev The commitment after the rotation: slot 2 holds `cand`, the salt is ROTATION_SALT.
    function _rotated(BBirth memory b, BKey memory cand) internal pure returns (bytes32) {
        EHashOpening memory h;
        h.n = b.h.n;
        h.pqEpoch = b.h.pqEpoch;
        h.salt = ROTATION_SALT;
        for (uint256 j; j < 4; ++j) {
            h.slotHashes[j] = b.h.slotHashes[j];
            h.keyIds[j] = b.h.keyIds[j];
        }
        h.slotHashes[2] = slotHashOf(cand);
        return commitmentOf(h);
    }

    function _row(string memory sys, string memory op, uint256 ops, address target, bytes memory packet)
        internal
        returns (string memory)
    {
        uint256 used = this.measure(target, packet);
        return AnnualRow.write(AnnualRow.Tx(sys, op, 0, ops, used, packet, AnnualRow.MEASURED));
    }

    /// @notice Calls `target` with `packet` after cooling the account, its implementation and helpers, the token
    /// and the payees; returns the gas used inside the called frame.
    /// @dev External, so that the measured call stays nested under transaction isolation.
    function measure(address target, bytes calldata packet) external returns (uint256) {
        vm.cool(IMPL_ADDR);
        vm.cool(CHECKS_ADDR);
        vm.cool(COLD_ADDR);
        vm.cool(P256_SOFT_ADDR);
        vm.cool(address(BENCH_TOKEN));
        for (uint160 i; i < PAYEES; ++i) {
            vm.cool(_payee(i));
        }
        vm.cool(target);
        callOkValue(target, 0, packet);
        return vm.lastCallGas().gasTotalUsed;
    }

    function _payee(uint160 i) internal pure returns (address) {
        return address(uint160(PAYEE0) + i);
    }
}

/// @notice A Glaux account in PQ mode: the signed spend packets and the reserve migration of the PQ spend matrix
/// (test/gas/cells/pq-spend.json), replayed on the same deployment and measured with the same cooling. PQ-mode key
/// rotation has no packet in that file, so this system has no key_rotation row.
contract GlauxPqAnnualMatrixTest is CoreTestBase {
    MatrixToken private constant BENCH_TOKEN = MatrixToken(address(0xCAFE));
    address private constant PAYEE0 = address(0xB000);
    string private constant INPUT = "test/gas/cells/pq-spend.json";
    address private pq;
    address private migration;
    bool private nativeP256;

    function setUp() public override {
        super.setUp();
        vm.chainId(31337);
        vm.roll(0);
        vm.warp(1);
        vm.etch(address(BENCH_TOKEN), address(new MatrixToken()).code);
        bytes32 root = vm.parseJsonBytes32(vm.readFile(INPUT), ".root");
        pq = clone(0);
        migration = clone(bytes32(uint256(1)));
        setWord(pq, G.STATE_SLOT, G.ANCHORED | G.MODE_PQ);
        setWord(pq, G.PQ_ROOT_SLOT, uint256(root));
        setWord(migration, G.PQ_ROOT_SLOT, uint256(root));
        _seed(migration, root);
        vm.deal(pq, 100);
        BENCH_TOKEN.fund(pq);
        for (uint160 i; i < 5; ++i) {
            vm.deal(_payee(i), 1);
            BENCH_TOKEN.fund(_payee(i));
        }

        bytes32 digest = keccak256("P-256 probe");
        (bytes32 r, bytes32 s) = vm.signP256(1, digest);
        (uint256 x, uint256 y) = vm.publicKeyP256(1);
        (bool ok, bytes memory result) = address(0x100).staticcall(abi.encode(digest, r, s, x, y));
        nativeP256 = ok && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }

    function test_glauxPqAnnualRows() public {
        string memory rows = _spend(AnnualRow.ETH, "pq_spend_eth_1", false, 1);
        rows = AnnualRow.append(rows, _spend(AnnualRow.ERC20_TRANSFER, "pq_spend_erc20_1", true, 1));
        rows = AnnualRow.append(rows, _spend(AnnualRow.BATCH, "pq_spend_eth_5", false, 5));

        bytes memory packet = vm.parseJsonBytes(vm.readFile(INPUT), ".migra_0_0");
        uint256 used = this.measure(migration, packet);
        assertTrue(GlauxAccount(payable(migration)).isPqMode(), "migration: PQ mode");
        moduleRecord(migration, address(0), 0, 0, 0);
        rows = AnnualRow.append(rows, _write(AnnualRow.MIGRATION, 1, used, packet));

        AnnualRow.save(rows, "annual-matrix-glaux-pq.json");
    }

    function _spend(string memory op, string memory name, bool token, uint160 count) private returns (string memory) {
        bytes memory packet = vm.parseJsonBytes(vm.readFile(INPUT), string.concat(".", name));
        uint256 snapshot = vm.snapshotState();
        uint256 used = this.measure(pq, packet);
        for (uint160 i; i < count; ++i) {
            if (token) assertEq(BENCH_TOKEN.balanceOf(_payee(i)), 101, "pq: token payment");
            else assertEq(_payee(i).balance, 2, "pq: ETH payment");
        }
        assertTrue(vm.revertToStateAndDelete(snapshot));
        return _write(op, count, used, packet);
    }

    function _write(string memory op, uint256 ops, uint256 used, bytes memory packet) private returns (string memory) {
        return AnnualRow.write(AnnualRow.Tx(AnnualRow.PQ, op, 0, ops, used, packet, AnnualRow.MEASURED));
    }

    /// @dev The classical commitment of the migration account: three kind-3 slots of the scalars 1 to 3 over the
    /// PQ root, as in the PQ spend matrix that signed the migration packet.
    function _seed(address account, bytes32 root) private {
        bytes32[4] memory hashes;
        for (uint256 i; i < 3; ++i) {
            hashes[i] = keccak256(abi.encodePacked(uint8(3), vm.addr(i + 1)));
        }
        bytes32 c = GlauxCommit.commitC(3, hashes, GlauxCommit.commitX(root, 0));
        setWord(account, G.STATE_SLOT, GlauxCommit.withCommitment(G.ANCHORED, c));
        vm.deal(account, 100);
        BENCH_TOKEN.fund(account);
    }

    /// @notice The cooling of the PQ spend matrix: implementation, helpers, verifiers, deployer, token, payees and
    /// the target; returns the gas used inside the called frame.
    /// @dev External, so that the measured call stays nested under transaction isolation.
    function measure(address target, bytes calldata packet) external returns (uint256) {
        vm.cool(IMPL);
        vm.cool(C);
        vm.cool(R);
        vm.cool(V);
        vm.cool(G.NICK);
        vm.cool(address(BENCH_TOKEN));
        if (!nativeP256) vm.cool(F);
        for (uint160 i; i < 10; ++i) {
            vm.cool(_payee(i));
        }
        vm.cool(target);
        invoke(target, packet);
        return vm.lastCallGas().gasTotalUsed;
    }

    function _payee(uint160 i) private pure returns (address) {
        return address(uint160(PAYEE0) + i);
    }
}
