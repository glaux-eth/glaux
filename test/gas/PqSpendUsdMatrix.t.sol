// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {CoreTestBase} from "../GlauxV060Core.t.sol";
import {GlauxAccount} from "../../src/GlauxAccount.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";
import "../../src/lib/GlauxConstants.sol" as G;

contract MatrixToken is ERC20 {
    constructor() ERC20("Benchmark", "BENCH") {}

    function fund(address account) external {
        _mint(account, 100);
    }
}

contract PqSpendUsdMatrixTest is CoreTestBase {
    MatrixToken private constant TOKEN = MatrixToken(address(0xCAFE));
    address private constant FIRST = address(0xB000);
    uint40 private constant EXPIRY = type(uint40).max;
    uint256 private constant ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    string private constant INPUT = "test/gas/cells/pq-spend.json";
    address private pq;
    address private migration;
    address private secp;
    address private p256;
    bool private nativeP256;

    function setUp() public override {
        super.setUp();
        vm.chainId(31337);
        vm.roll(0);
        vm.warp(1);
        vm.etch(address(TOKEN), address(new MatrixToken()).code);
        bytes32 root = vm.parseJsonBytes32(vm.readFile(INPUT), ".root");
        pq = clone(0);
        migration = clone(bytes32(uint256(1)));
        secp = clone(bytes32(uint256(2)));
        p256 = clone(bytes32(uint256(3)));
        setWord(pq, G.STATE_SLOT, G.ANCHORED | G.MODE_PQ);
        setWord(pq, G.PQ_ROOT_SLOT, uint256(root));
        setWord(migration, G.PQ_ROOT_SLOT, uint256(root));
        _seed(migration, 3, root);
        _seed(secp, 3, 0);
        _seed(p256, 1, 0);
        vm.deal(pq, 100);
        TOKEN.fund(pq);

        bytes32 digest = keccak256("P-256 probe");
        (bytes32 r, bytes32 s) = vm.signP256(1, digest);
        (uint256 x, uint256 y) = vm.publicKeyP256(1);
        bytes memory probe = abi.encode(digest, r, s, x, y);
        (bool ok, bytes memory result) = address(0x100).staticcall(probe);
        nativeP256 = ok && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }

    function _key(uint8 kind, uint256 scalar) private pure returns (bytes memory) {
        if (kind == 3) return abi.encodePacked(kind, vm.addr(scalar));
        (uint256 x, uint256 y) = vm.publicKeyP256(scalar);
        return abi.encodePacked(kind, x, y);
    }

    function _seed(address account, uint8 kind, bytes32 root) private {
        bytes32[4] memory hashes;
        for (uint256 i; i < 3; ++i) {
            hashes[i] = keccak256(_key(kind, i + 1));
        }
        bytes32 c = GlauxCommit.commitC(3, hashes, GlauxCommit.commitX(root, 0));
        setWord(account, G.STATE_SLOT, GlauxCommit.withCommitment(G.ANCHORED, c));
        vm.deal(account, 100);
        TOKEN.fund(account);
    }

    function _vote(address account, uint8 kind, bytes32 digest, uint8 index) private pure returns (bytes memory) {
        uint256 scalar = index + 1;
        bytes32 vote = GlauxDigest.wrapFor(
            account, keccak256(abi.encode(G.VOTE_TYPEHASH, digest, index, keccak256(_key(kind, scalar))))
        );
        if (kind == 3) {
            (bytes32 r, bytes32 vs) = vm.signCompact(scalar, vote);
            return abi.encodePacked(r, vs);
        }
        (bytes32 rx, bytes32 s) = vm.signP256(scalar, vote);
        if (uint256(s) > ORDER / 2) s = bytes32(ORDER - uint256(s));
        return abi.encodePacked(rx, s);
    }

    function _singleCall(bool token) private pure returns (bytes32 item, bytes memory calls) {
        address target = token ? address(TOKEN) : FIRST;
        bytes memory data = token ? abi.encodeCall(ERC20.transfer, (FIRST, 1)) : bytes("");
        item = keccak256(abi.encode(G.CALL_TYPEHASH, target, token ? uint256(0) : 1, uint32(100_000), keccak256(data)));
        calls = abi.encodePacked(
            hex"01", target, token ? bytes(hex"00") : bytes(hex"0101"), uint32(100_000), uint24(data.length), data
        );
    }

    function _classical(address account, uint8 kind, bool token) private view returns (bytes memory) {
        (bytes32 item, bytes memory calls) = _singleCall(token);
        bytes32 digest = GlauxDigest.wrapFor(
            account,
            keccak256(abi.encode(G.SPEND_TYPEHASH, block.chainid, uint64(0), EXPIRY, keccak256(abi.encode(item))))
        );
        bytes memory opening = abi.encodePacked(
            hex"04", _key(kind, 1), _key(kind, 2), keccak256(_key(kind, 3)), GlauxCommit.commitX(0, 0)
        );
        return abi.encodePacked(
            G.SEL_SPEND, EXPIRY, opening, _vote(account, kind, digest, 0), _vote(account, kind, digest, 1), calls
        );
    }

    // Keep the measured call nested even under transaction isolation. Only the callee frame counts.
    function measure(address target, bytes calldata packet) external returns (uint256 gasUsed, bytes memory result) {
        vm.cool(IMPL);
        vm.cool(C);
        vm.cool(R);
        vm.cool(V);
        vm.cool(G.NICK);
        vm.cool(address(TOKEN));
        if (!nativeP256) vm.cool(F);
        for (uint160 i; i < 10; ++i) {
            vm.cool(address(uint160(FIRST) + i));
        }
        // Conservatively cools the target account's storage/code accesses; real txs start with `to` warm.
        vm.cool(target);
        result = invoke(target, packet);
        gasUsed = vm.lastCallGas().gasTotalUsed;
    }

    function _row(string memory name, uint256 count, bytes memory packet, uint256 used)
        private
        returns (string memory)
    {
        uint256 zeros;
        for (uint256 i; i < packet.length; ++i) {
            if (packet[i] == 0) ++zeros;
        }
        uint256 other = packet.length - zeros;
        uint256 tokens = zeros + 4 * other;
        uint256 standard = 4 * tokens + used;
        uint256 floor = 10 * tokens;
        uint256 total = 21_000 + (standard > floor ? standard : floor);
        assertGt(count, 0);
        assertGt(used, 0);
        assertGt(other, 0);
        assertEq(zeros + other, packet.length);
        assertGe(total, 21_000 + floor);
        assertGe(total, 21_000 + used + 4 * zeros + 16 * other);
        vm.serializeString(name, "scenario", name);
        vm.serializeUint(name, "ops_count", count);
        vm.serializeUint(name, "exec_gas", used);
        vm.serializeUint(name, "calldata_bytes", packet.length);
        vm.serializeUint(name, "zero_bytes", zeros);
        vm.serializeUint(name, "nonzero_bytes", other);
        return vm.serializeUint(name, "eip7623_total_gas", total);
    }

    function _spend(string memory prefix, address account, uint8 kind, bool token, uint256 count)
        private
        returns (string memory)
    {
        string memory name = string.concat(prefix, token ? "_erc20_" : "_eth_", vm.toString(count));
        bytes memory packet = kind == 0
            ? vm.parseJsonBytes(vm.readFile(INPUT), string.concat(".", name))
            : _classical(account, kind, token);
        uint256 snapshot = vm.snapshotState();
        (uint256 used,) = this.measure(account, packet);
        for (uint160 i; i < count; ++i) {
            address recipient = address(uint160(FIRST) + i);
            assertEq(token ? TOKEN.balanceOf(recipient) : recipient.balance, 1);
        }
        assertTrue(vm.revertToStateAndDelete(snapshot));
        return _row(name, count, packet, used);
    }

    function _migrate() private returns (string memory) {
        bytes memory packet = vm.parseJsonBytes(vm.readFile(INPUT), ".migra_0_0");
        (uint256 used,) = this.measure(migration, packet);
        assertTrue(GlauxAccount(payable(migration)).isPqMode());
        moduleRecord(migration, address(0), 0, 0, 0);
        return _row("migra_0_0", 1, packet, used);
    }

    function _birth() private returns (string memory) {
        bytes memory body = invoke(vm.deployCode("GlauxV060Core.t.sol:BirthVector2Part0"), "");
        assertEq(body.length, 249 + 2 * 7889);
        bytes32 root;
        assembly ("memory-safe") {
            let start := add(body, 32)
            mstore8(start, 0x12)
            root := keccak256(start, 133)
            mstore8(start, 0)
        }
        bytes32 c = GlauxCommit.commitPqBirth(GlauxCommit.commitX(root, 0), address(0), 0, 0);
        bytes memory packet = abi.encodePacked(c, uint16(body.length), body);
        (uint256 used, bytes memory out) = this.measure(ENTRY, packet);
        address account = GlauxCommit.create2Address(c, GlauxCommit.initHash(IMPL));
        assertEq(abi.decode(out, (address)), account);
        assertEq(GlauxAccount(payable(account)).state(), G.ANCHORED | G.MODE_PQ);
        return _row("pq_birth_n0", 1, packet, used);
    }

    function test_pqSpendUsdMatrix() public {
        string memory rows = _spend("spend_secp256k1", secp, 3, false, 1);
        rows = string.concat(rows, ",", _spend("spend_secp256k1", secp, 3, true, 1));
        string memory curve = nativeP256 ? "spend_p256_native" : "spend_p256_software";
        rows = string.concat(rows, ",", _spend(curve, p256, 1, false, 1));
        rows = string.concat(rows, ",", _spend(curve, p256, 1, true, 1));
        uint256[4] memory counts = [uint256(1), 2, 5, 10];
        for (uint256 i; i < counts.length; ++i) {
            rows = string.concat(rows, ",", _spend("pq_spend", pq, 0, false, counts[i]));
        }
        rows = string.concat(rows, ",", _spend("pq_spend", pq, 0, true, 1));
        rows = string.concat(rows, ",", _spend("pq_spend", pq, 0, true, 5));
        rows = string.concat(rows, ",", _migrate());
        rows = string.concat(rows, ",", _birth());
        vm.createDir("test/gas/out", true);
        vm.writeJson(string.concat("[", rows, "]"), "test/gas/out/pq-spend-usd-bench.json");
    }
}
