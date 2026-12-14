// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {Glaux8151VouchModule as Module} from "../../../src/modules/Glaux8151VouchModule.sol";
import {MigrationFixture, Eip7851VmHarness, TransientReader} from "./Eip7851VmHarness.sol";
import "../../../src/lib/GlauxConstants.sol" as G;

contract LegacyApplications {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    Eip7851VmHarness private immutable HOST;
    address private immutable OWNER;
    uint256 private constant ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    bytes32 private constant ACTION = keccak256("legacy multisig action");
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public nonces;
    bool public executed;
    bool public cleared;

    constructor(Eip7851VmHarness host, address owner) {
        HOST = host;
        OWNER = owner;
    }

    function digest(address spender, uint256 value, uint256 deadline) public view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(uint256 chainId,address verifyingContract)"), block.chainid, address(this)
            )
        );
        bytes32 permitHash = keccak256(
            abi.encode(
                keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
                OWNER,
                spender,
                value,
                nonces[OWNER],
                deadline
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domain, permitHash));
    }

    function permit(address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline);
        bytes memory recovered = HOST.recover(digest(spender, value, deadline), v, r, s);
        require(recovered.length == 32 && abi.decode(recovered, (address)) == OWNER, "invalid permit");
        ++nonces[OWNER];
        allowance[OWNER][spender] = value;
    }

    function execute() external payable {
        require(msg.sender == OWNER && msg.value == 7);
        (uint8 v, bytes32 r, bytes32 s) = VM.sign(1, ACTION);
        require(abi.decode(HOST.recover(ACTION, v, r, s), (address)) == OWNER);
        bytes32 twin = bytes32(ORDER - uint256(s));
        require(ecrecover(ACTION, 55 - v, r, twin) == OWNER);
        require(HOST.recover(ACTION, 55 - v, r, twin).length == 0);
        (v, r, s) = VM.sign(2, ACTION);
        require(abi.decode(HOST.recover(ACTION, v, r, s), (address)) == VM.addr(2));
        executed = true;
    }

    function checkCleared() external {
        (uint8 v, bytes32 r, bytes32 s) = VM.sign(1, ACTION);
        require(executed && HOST.recover(ACTION, v, r, s).length == 0);
        cleared = true;
    }
}

contract Glaux8151VouchTest is MigrationFixture {
    LegacyApplications private constant APP = LegacyApplications(address(0x81510001));

    function setUp() public override {
        super.setUp();
        deployCodeTo("Glaux8151Vouch.t.sol:LegacyApplications", abi.encode(host, A), address(APP));
    }

    function test_permitBeforeAndAfter() public {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, APP.digest(address(this), 100, 999));
        APP.permit(address(this), 100, 999, v, r, s);
        assertEq(APP.allowance(A, address(this)), 100);
        bytes32 hash = APP.digest(address(this), 200, 999);
        (v, r, s) = vm.sign(1, hash);
        assertEq(host.recover(hash, v, r, s), abi.encode(A));
        _migrate(_vector("birth"));
        assertEq(ecrecover(hash, v, r, s), A);
        (bool success, bytes memory output) = address(host).staticcall(abi.encode(hash, v, r, s));
        assertTrue(success);
        assertEq(output.length, 0);
        assertEq(host.recover(hash, 256 + uint256(v), r, s).length, 0);
        vm.expectRevert("invalid permit");
        APP.permit(address(this), 200, 999, v, r, s);
        assertEq(APP.allowance(A, address(this)), 100);
    }

    function test_multisigInsideSpend() public {
        _migrate(_moduleVector("moduleBirth"));
        host.instrument(A);
        bytes memory spend = _vector("vouch");
        vm.prank(address(0x9876));
        invoke(A, spend);
        assertTrue(APP.executed());
        assertTrue(APP.cleared());
        assertEq(address(APP).balance, 7);
    }
}

contract VouchProbe {
    function fail() external pure {
        revert("legacy failure");
    }

    function check(bytes32 slot) external view returns (uint256) {
        return TransientReader(payable(msg.sender)).readTransient(slot);
    }
}

/// @dev Isolate the module guards, independently of any signed module hash in the migration fixtures.
contract VouchFrame is Module {
    function readTransient(bytes32 slot) external view returns (uint256 value) {
        assembly ("memory-safe") { value := tload(slot) }
    }

    function inFrame(address target, bytes calldata data, bytes32 slot)
        external
        returns (bytes memory ret, uint256 afterCall)
    {
        ret = this.vouchAndCall(bytes32("hash"), 28, bytes32("r"), bytes32("s"), target, 0, data);
        assembly ("memory-safe") { afterCall := tload(slot) }
    }
}

contract VouchGuardsTest is Test {
    VouchFrame private frame;
    VouchProbe private probe;
    uint256 private constant ACTIVE = G.ANCHORED | G.MODE_PQ | G.LOCK;

    function setUp() public {
        frame = new VouchFrame();
        probe = new VouchProbe();
        _state(ACTIVE);
    }

    function _state(uint256 st) private {
        vm.store(address(frame), bytes32(G.STATE_SLOT), bytes32(st));
    }

    function _reject(address target, uint8 v, bytes4 error) private {
        vm.expectRevert(error);
        vm.prank(address(frame));
        frame.vouchAndCall(0, v, 0, 0, target, 0, "");
    }

    function test_selfAndLock() public {
        vm.expectRevert(G.BadAuth.selector);
        frame.vouchAndCall(0, 27, 0, 0, address(probe), 0, "");
        uint256[4] memory bits = [G.ANCHORED, G.MODE_PQ, G.LOCK, G.UPGRADED];
        for (uint256 i; i < 4; i++) {
            _state(ACTIVE ^ bits[i]);
            _reject(address(probe), 27, G.BadState.selector);
        }
    }

    function test_targetsAndRecoveryId() public {
        _reject(address(frame), 27, G.BadConfig.selector);
        _reject(address(0), 27, G.BadConfig.selector);
        _reject(address(probe), 29, G.BadEncoding.selector);
        assertEq(frame.isValidSignature(0, ""), bytes4(0xffffffff));
        vm.expectRevert("legacy failure");
        vm.prank(address(frame));
        frame.vouchAndCall(0, 27, 0, 0, address(probe), 0, abi.encodeCall(VouchProbe.fail, ()));
    }

    function test_exactSlotAndClear() public {
        bytes32 prefix = 0x0a49df071b52ad385cf3b868cfb9a22dcb15cf05316eb181a1c94a3b7ef68e19;
        assertEq(frame.VOUCH_PREFIX(), prefix);
        bytes32 slot = keccak256(abi.encode(prefix, bytes32("hash"), uint256(28), bytes32("r"), bytes32("s")));
        (bytes memory ret, uint256 afterCall) =
            frame.inFrame(address(probe), abi.encodeCall(VouchProbe.check, (slot)), slot);
        assertEq(abi.decode(ret, (uint256)), 1);
        assertEq(afterCall, 0);
    }
}
