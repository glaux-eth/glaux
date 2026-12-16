// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {
    Glaux8151VouchModule as Module,
    IRelayableVouches as Relay
} from "../../../src/modules/Glaux8151VouchModule.sol";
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

function _items() pure returns (Relay.Vouch[] memory items) {
    items = new Relay.Vouch[](2);
    items[0] = Relay.Vouch(0, 27, bytes32(uint256(2)), bytes32(uint256(3)));
    items[1] = Relay.Vouch(bytes32(uint256(1)), 28, bytes32(uint256(2)), bytes32(uint256(3)));
}

contract Glaux8151VouchTest is MigrationFixture {
    LegacyApplications private constant APP = LegacyApplications(address(0x81510001));

    function setUp() public override {
        super.setUp();
        deployCodeTo("Glaux8151Vouch.t.sol:LegacyApplications", abi.encode(host, A), address(APP));
    }

    function test_relayAndEmptyArray() public {
        _migrate(_moduleVector("moduleBirth"));
        assertTrue(Module(VOUCH).supportsInterface(type(Relay).interfaceId));
        assertTrue(Module(VOUCH).supportsInterface(0x01ffc9a7));
        assertFalse(Module(VOUCH).supportsInterface(0xffffffff));
        Relay.Vouch[] memory items = _items();
        assertEq(Relay(A).vouchAuthorizationHash(items, 100), bytes32(_vector("relayHash")));
        assertNotEq(Module(VOUCH).vouchAuthorizationHash(items, 100), bytes32(_vector("relayHash")));
        new RelayConsumer().relay(Relay(A), items, _vector("relay"));
        items = new Relay.Vouch[](0);
        assertEq(Relay(A).vouchAuthorizationHash(items, 100), bytes32(_vector("emptyHash")));
        Relay(A).vouch(items, 100, _vector("empty"));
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

/// @dev A single external call keeps the transient checks in one transaction under --isolate.
contract RelayConsumer {
    function relay(Relay account, Relay.Vouch[] calldata items, bytes calldata auth) external {
        account.vouch(items, 100, auth);
        for (uint256 i; i < items.length; ++i) {
            Relay.Vouch calldata x = items[i];
            require(account.isVouched(x.hash, x.v, x.r, x.s));
            require(!account.isVouched(x.hash, x.v, x.s, x.r));
        }
    }
}

contract RelayVouchTest is MigrationFixture {
    Relay private constant ACCOUNT = Relay(A);

    // Keep guard tests independent of the signed module runtime hash, including in mutation runs.
    function setUp() public override {
        super.setUp();
        vm.etch(A, anchor.code);
        vm.store(A, bytes32(G.STATE_SLOT), bytes32(G.ANCHORED | G.MODE_PQ));
        vm.store(A, bytes32(G.PQ_ROOT_SLOT), bytes32(_vector("root")));
        vm.store(A, bytes32(G.MODULE_SLOT), bytes32(uint256(uint160(VOUCH)) | (1 << 160)));
        vm.store(A, bytes32(G.MODULE_HASH_SLOT), VOUCH.codehash);
    }

    function test_relayExpiryAndSelfAuth() public {
        bytes memory auth = _vector("relay");
        vm.warp(101);
        vm.expectRevert(abi.encodeWithSelector(Module.VouchAuthorizationExpired.selector, 100));
        vm.prank(A);
        ACCOUNT.vouch(_items(), 100, auth);
        vm.warp(100);
        vm.expectRevert(Module.InvalidVouchAuthorization.selector);
        vm.prank(A);
        ACCOUNT.vouch(_items(), 101, auth);
    }

    function test_relayInvalidV() public {
        Relay.Vouch[] memory items = _items();
        items[1].v = 29;
        bytes memory auth = _vector("invalidV");
        vm.expectRevert(abi.encodeWithSelector(Module.InvalidVouchV.selector, uint8(29)));
        ACCOUNT.vouch(items, 100, auth);
    }

    function test_relayRequiresBothSignatures() public {
        bytes memory auth = _vector("relay");
        auth[auth.length - 1] ^= 0x01;
        vm.expectRevert(Module.InvalidVouchAuthorization.selector);
        ACCOUNT.vouch(_items(), 100, auth);
        auth = _vector("relay");
        auth[G.PQ_OPENING_LEN + 33] ^= 0x01;
        vm.expectRevert(Module.InvalidVouchAuthorization.selector);
        ACCOUNT.vouch(_items(), 100, auth);
    }

    function test_relayOpeningAndPair() public {
        bytes memory auth = _vector("relay");
        vm.expectRevert(G.BadEncoding.selector);
        ACCOUNT.vouch(_items(), 100, bytes.concat(auth, hex"00"));
        auth[G.PQ_OPENING_LEN] = 0x01;
        vm.expectRevert(Module.InvalidVouchAuthorization.selector);
        ACCOUNT.vouch(_items(), 100, auth);
        auth[G.PQ_OPENING_LEN] = 0;
        auth[G.PQ_OPENING_LEN + 1] ^= 0x01;
        vm.expectRevert(Module.InvalidVouchAuthorization.selector);
        ACCOUNT.vouch(_items(), 100, auth);
        vm.store(A, bytes32(G.PQ_ROOT_SLOT), bytes32("rotated"));
        vm.expectRevert(Module.InvalidVouchAuthorization.selector);
        ACCOUNT.vouch(_items(), 100, _vector("relay"));
    }

    function test_relayStateAndVerifier() public {
        vm.expectRevert(G.BadConfig.selector);
        new Module(V, 0);
        vm.expectRevert(G.BadAuth.selector);
        Module(VOUCH).vouch(_items(), 100, "");
        vm.store(A, bytes32(G.STATE_SLOT), bytes32(G.ANCHORED | G.MODE_PQ | G.LOCK));
        vm.expectRevert(G.BadState.selector);
        vm.prank(A);
        ACCOUNT.vouch(_items(), 100, "");
        vm.store(A, bytes32(G.STATE_SLOT), bytes32(G.ANCHORED | G.MODE_PQ));
        bytes memory auth = _vector("relay");
        vm.mockCall(V, bytes(""), abi.encode(uint256(2)));
        vm.expectRevert(G.BadState.selector);
        ACCOUNT.vouch(_items(), 100, auth);
        vm.clearMockedCalls();
        vm.etch(V, hex"00");
        vm.expectRevert(G.BadState.selector);
        ACCOUNT.vouch(_items(), 100, auth);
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
    constructor(address verifier) Module(verifier, verifier.codehash) {}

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
        frame = new VouchFrame(address(this));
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
