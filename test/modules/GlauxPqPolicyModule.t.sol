// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {stopAtTimestamp} from "./ValidationOpcodes.sol";
import {Test} from "forge-std/Test.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation as AAUserOp} from "account-abstraction/interfaces/PackedUserOperation.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {
    GlauxPqPolicyModule,
    IGlauxPqPolicyActions,
    IPqPolicyVerifier,
    PolicyCall,
    PolicyConfig,
    PolicyOperation,
    PolicyRule
} from "../../src/modules/GlauxPqPolicyModule.sol";
import {Photo, UpgradedKit} from "../account/UpgradedKit.sol";
import {ECall, EPqOpening, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoidReturnToken, TestPqPaymaster} from "./PqModuleMocks.sol";

// ================================================================================================== doubles

/// @dev Minimal ERC-20 with controllable failure and malformed return data.
contract PolicyProdToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public mode;

    function setMode(uint256 value) external {
        mode = value;
    }

    function mint(address owner, uint256 amount) external {
        balanceOf[owner] += amount;
    }

    function transfer(address recipient, uint256 amount) external returns (bool) {
        uint256 m = mode;
        if (m == 1) return false;
        if (m == 2) revert("token down");
        if (m == 3) {
            assembly {
                mstore(0, 1)
                return(31, 1)
            }
        }
        if (m == 4) {
            assembly {
                mstore(0, 2)
                return(0, 32)
            }
        }
        if (m == 5) {
            assembly {
                mstore(0, 1)
                mstore(32, 1)
                return(0, 64)
            }
        }
        balanceOf[msg.sender] -= amount;
        balanceOf[recipient] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }
}

/// @notice MOCK ONLY: NO CRYPTOGRAPHIC SECURITY.
/// @dev Accepts the publicly computable proof `proofFor(digest, authority)`. `mode` injects malformed answers:
/// 1 reverts, 2 returns 64 bytes, 3 returns a foreign word. Storage does not change the pinned code hash.
contract PolicyProdVerifier is IPqPolicyVerifier {
    bytes32 internal constant TAG = keccak256("glaux.test.pqPolicy.proof");
    uint256 public mode;

    function setMode(uint256 value) external {
        mode = value;
    }

    function proofFor(bytes32 digest, bytes32 authority) public pure returns (bytes memory) {
        return abi.encode(TAG, digest, authority);
    }

    function verifyPolicyOperation(bytes32 digest, bytes32 authority, bytes calldata proof)
        external
        view
        returns (bytes4)
    {
        uint256 m = mode;
        if (m == 1) revert("verifier down");
        if (m == 2) {
            bytes4 word = IPqPolicyVerifier.verifyPolicyOperation.selector;
            assembly {
                mstore(0, word)
                mstore(32, 0)
                return(0, 64)
            }
        }
        if (m == 3) return bytes4(0xdeadbeef);
        if (keccak256(proof) != keccak256(proofFor(digest, authority))) return bytes4(0);
        return IPqPolicyVerifier.verifyPolicyOperation.selector;
    }
}

/// @notice Model of the frozen account's module route: forward by DELEGATECALL to the admissible module of an
/// anchored, unlocked account (or on a self-call), then refuse the frame if any of the eight core words changed.
/// `reserveCall` models a reserve spend (SEL_PQ_SPEND): LOCK is held while the call runs, the call may target the
/// account itself, and it never reaches the module unless it calls the account. `delegateTo` forces a delegation
/// to arbitrary code, to reach the module's own route guard with a module record that names other code.
contract PolicyProdCore {
    address private immutable OWNER;

    constructor() {
        OWNER = msg.sender;
    }

    receive() external payable {}

    function seed() external {
        require(msg.sender == OWNER, "owner");
        GlauxState.storePqRoot(keccak256("glaux.test.core.root"));
        _put(G.PQ_SCHEME_SLOT, keccak256("glaux.test.core.scheme"));
        _put(G.PQ_SCHEME_HASH_SLOT, keccak256("glaux.test.core.schemeHash"));
        _put(G.PUBLISHED_SLOT, keccak256("glaux.test.core.published"));
        _put(G.INIT_POLICY_SLOT, keccak256("glaux.test.core.initPolicy"));
    }

    function configure(address module, uint32 epoch, uint256 state) external {
        require(msg.sender == OWNER, "owner");
        GlauxState.storeState(state);
        GlauxState.storeModule(module, epoch, module.codehash);
    }

    function reserveCall(address target, uint256 value, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == OWNER, "owner");
        uint256 st = GlauxState.loadState();
        GlauxState.storeState(st | G.LOCK);
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        GlauxState.storeState(st);
        if (!ok) _bubble(ret);
        return ret;
    }

    function delegateTo(address implementation, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == OWNER, "owner");
        (bool ok, bytes memory ret) = implementation.delegatecall(data);
        if (!ok) _bubble(ret);
        return ret;
    }

    function frame() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                GlauxState.loadState(),
                GlauxState.loadPqRoot(),
                GlauxState.loadModuleWord(),
                GlauxState.loadWord(G.MODULE_HASH_SLOT),
                GlauxState.loadWord(G.PQ_SCHEME_SLOT),
                GlauxState.loadWord(G.PQ_SCHEME_HASH_SLOT),
                GlauxState.loadWord(G.PUBLISHED_SLOT),
                GlauxState.loadWord(G.INIT_POLICY_SLOT)
            )
        );
    }

    fallback(bytes calldata data) external payable returns (bytes memory) {
        uint256 st = GlauxState.loadState();
        if (st & G.ANCHORED == 0 || (st & G.LOCK != 0 && msg.sender != address(this))) revert G.NoModule();
        (address module,) = GlauxState.unpackModule(GlauxState.loadModuleWord());
        if (!GlauxState.admissible(module, GlauxState.loadWord(G.MODULE_HASH_SLOT))) revert G.NoModule();
        bytes32 before = frame();
        (bool ok, bytes memory ret) = module.delegatecall(data);
        if (frame() != before) revert G.BadState();
        if (!ok) _bubble(ret);
        return ret;
    }

    function _put(uint256 slot, bytes32 value) private {
        assembly {
            sstore(slot, value)
        }
    }

    function _bubble(bytes memory ret) private pure {
        assembly {
            revert(add(ret, 32), mload(ret))
        }
    }
}

/// @dev Etched at the EntryPoint address. `run` validates and executes in one transaction, so the transient
/// ticket survives `isolate = true`, exactly as within one `handleOps`.
contract PolicyProdEntryPoint {
    receive() external payable {}

    function validate(PackedUserOperation calldata op, uint256 missing) public returns (uint256) {
        return GlauxPqPolicyModule(op.sender).validateUserOp(op, bytes32(0), missing);
    }

    function validateAt(address account, PackedUserOperation calldata op) external returns (uint256) {
        return GlauxPqPolicyModule(account).validateUserOp(op, bytes32(0), 0);
    }

    function run(PackedUserOperation calldata op, uint256 missing) external returns (uint256 validation) {
        validation = validate(op, missing);
        if (validation != 1) GlauxPqPolicyModule(op.sender).executeUserOp(op, bytes32(0));
    }
}

// ================================================================================================== fixture

abstract contract PolicyProdFixture is Test {
    address internal constant PAYEE = address(0x1001);
    address internal constant PAYEE_TWO = address(0x1002);
    address internal constant SPENDER = address(0x2002);
    address internal constant STRANGER = address(0x3003);
    uint32 internal constant EPOCH = 1;
    uint256 internal constant DAY = 86_400;
    uint256 internal constant MAX_FEE = 0.011 ether;
    uint256 internal constant DELAY = 2 days;
    uint256 internal constant EXPIRY = 3 days;
    uint256 internal constant VERIFICATION_GAS = 300_000;
    uint256 internal constant CALL_GAS = 200_000;
    uint256 internal constant PRE_VERIFICATION_GAS = 50_000;
    /// @dev (300_000 + 200_000 + 50_000) * 20 gwei == MAX_FEE: the fixture sits exactly on the fee ceiling.
    uint128 internal constant PRICE = 20 gwei;
    uint256 internal constant START = 1_700_000_000;
    bytes4 internal constant TRANSFER = 0xa9059cbb;
    bytes32 internal constant AUTH = keccak256("glaux.test.pqPolicy.authority");
    bytes32 internal constant AUTH_TWO = keccak256("glaux.test.pqPolicy.authority.two");
    string internal constant FILE = "GlauxPqPolicyModule.t.sol:";

    bytes32 internal constant AUTHORITY_TAG = keccak256("glaux.pqPolicy.authority");
    bytes32 internal constant GENERATION_TAG = keccak256("glaux.pqPolicy.authorityGeneration");
    bytes32 internal constant FROZEN_TAG = keccak256("glaux.pqPolicy.frozen");
    bytes32 internal constant WINDOW_TAG = keccak256("glaux.pqPolicy.window");
    bytes32 internal constant QUEUE_TAG = keccak256("glaux.pqPolicy.queue");

    event AuthoritySet(uint32 indexed moduleEpoch, uint256 authorityGeneration, bytes32 authority);
    event FreezeSet(uint32 indexed moduleEpoch, bool frozen);
    event LargeSpendProposed(uint32 indexed moduleEpoch, uint256 indexed id, bytes32 callsHash, uint256 eta);
    event LargeSpendExecuted(uint32 indexed moduleEpoch, uint256 indexed id);
    event LargeSpendCancelled(uint32 indexed moduleEpoch, uint256 indexed id);

    PolicyProdToken internal token;
    PolicyProdVerifier internal verifier;
    GlauxPqPolicyModule internal policy;
    PolicyProdCore internal core;
    PolicyProdEntryPoint internal ep;
    bytes32 internal signingKey = AUTH;

    function setUp() public virtual {
        vm.warp(START);
        token = PolicyProdToken(vm.deployCode(string.concat(FILE, "PolicyProdToken")));
        verifier = PolicyProdVerifier(vm.deployCode(string.concat(FILE, "PolicyProdVerifier")));
        policy = GlauxPqPolicyModule(_deployModule(_config(), _rules()));
        vm.etch(G.ENTRYPOINT, vm.getDeployedCode(string.concat(FILE, "PolicyProdEntryPoint")));
        ep = PolicyProdEntryPoint(payable(G.ENTRYPOINT));
        core = _newCore(address(policy));
        vm.deal(address(core), 10 ether);
        token.mint(address(core), 1_000);
        _setAuthority(AUTH);
    }

    // ------------------------------------------------------------------------------------------ deployment

    function _newCore(address module) internal returns (PolicyProdCore c) {
        c = PolicyProdCore(payable(vm.deployCode(string.concat(FILE, "PolicyProdCore"))));
        c.seed();
        c.configure(module, EPOCH, G.ANCHORED | G.MODE_PQ);
    }

    function _config() internal view returns (PolicyConfig memory) {
        return PolicyConfig(address(verifier), MAX_FEE, 8 * MAX_FEE, DELAY, EXPIRY);
    }

    /// @dev Strictly ascending by (asset, counterparty): native rows first, each asset's aggregate row first.
    function _rules() internal view returns (PolicyRule[] memory r) {
        r = new PolicyRule[](6);
        r[0] = PolicyRule(address(0), address(0), 2 ether);
        r[1] = PolicyRule(address(0), PAYEE, 1 ether);
        r[2] = PolicyRule(address(0), PAYEE_TWO, 2 ether);
        r[3] = PolicyRule(address(token), address(0), 300);
        r[4] = PolicyRule(address(token), PAYEE, 100);
        r[5] = PolicyRule(address(token), SPENDER, 100);
    }

    function _init(PolicyConfig memory c, PolicyRule[] memory r) internal view returns (bytes memory) {
        return abi.encodePacked(vm.getCode("GlauxPqPolicyModule.sol:GlauxPqPolicyModule"), abi.encode(c, r));
    }

    function _deployModule(PolicyConfig memory c, PolicyRule[] memory r) internal returns (address deployed) {
        bytes memory err;
        (deployed, err) = _create(_init(c, r));
        assertEq(err.length, 0, "module deployment reverted");
        assertTrue(deployed != address(0), "module deployment failed");
    }

    /// @dev CREATE that keeps the constructor's revert data.
    function _create(bytes memory init) internal returns (address deployed, bytes memory err) {
        assembly {
            deployed := create(0, add(init, 32), mload(init))
            if iszero(deployed) {
                err := mload(0x40)
                mstore(err, returndatasize())
                returndatacopy(add(err, 32), 0, returndatasize())
                mstore(0x40, and(add(add(err, 63), returndatasize()), not(31)))
            }
        }
    }

    // ------------------------------------------------------------------------------------------ reserve

    function _reserve(bytes memory data) internal returns (bytes memory) {
        return core.reserveCall(address(core), 0, data);
    }

    function _setAuthority(bytes32 authority) internal {
        _reserve(abi.encodeCall(GlauxPqPolicyModule.setAuthority, (authority)));
    }

    function _state() internal view returns (uint32, uint64, bytes32, bool) {
        return GlauxPqPolicyModule(address(core)).policyState();
    }

    function _largeSpend(uint256 id) internal view returns (bytes32, uint256) {
        return GlauxPqPolicyModule(address(core)).largeSpend(id);
    }

    // ------------------------------------------------------------------------------------------ calls

    function _native(address to, uint256 amount) internal pure returns (PolicyCall memory) {
        return PolicyCall(to, amount, "");
    }

    function _transfer(address to, uint256 amount) internal view returns (PolicyCall memory) {
        return PolicyCall(address(token), 0, abi.encodeCall(PolicyProdToken.transfer, (to, amount)));
    }

    function _approve(address spender, uint256 amount) internal view returns (PolicyCall memory) {
        return PolicyCall(address(token), 0, abi.encodeCall(PolicyProdToken.approve, (spender, amount)));
    }

    function _one(PolicyCall memory c) internal pure returns (PolicyCall[] memory calls) {
        calls = new PolicyCall[](1);
        calls[0] = c;
    }

    function _two(PolicyCall memory a, PolicyCall memory b) internal pure returns (PolicyCall[] memory calls) {
        calls = new PolicyCall[](2);
        calls[0] = a;
        calls[1] = b;
    }

    function _many(PolicyCall memory c, uint256 n) internal pure returns (PolicyCall[] memory calls) {
        calls = new PolicyCall[](n);
        for (uint256 i; i < n; ++i) {
            calls[i] = c;
        }
    }

    // ------------------------------------------------------------------------------------------ call data

    function _wrap(bytes memory inner) internal pure returns (bytes memory) {
        return abi.encodePacked(GlauxPqPolicyModule.executeUserOp.selector, inner);
    }

    function _spendData(PolicyCall[] memory calls) internal pure returns (bytes memory) {
        return _wrap(abi.encodeCall(IGlauxPqPolicyActions.spend, (calls)));
    }

    function _proposeData(PolicyCall[] memory calls) internal pure returns (bytes memory) {
        return _wrap(abi.encodeCall(IGlauxPqPolicyActions.proposeLargeSpend, (calls)));
    }

    function _executeData(uint256 id, PolicyCall[] memory calls) internal pure returns (bytes memory) {
        return _wrap(abi.encodeCall(IGlauxPqPolicyActions.executeLargeSpend, (id, calls)));
    }

    function _cancelData(uint256 id) internal pure returns (bytes memory) {
        return _wrap(abi.encodeCall(IGlauxPqPolicyActions.cancelLargeSpend, (id)));
    }

    function _freezeData() internal pure returns (bytes memory) {
        return _wrap(abi.encodeCall(IGlauxPqPolicyActions.emergencyFreeze, ()));
    }

    // ------------------------------------------------------------------------------------------ operations

    function _validUntil() internal view returns (uint48) {
        return uint48(block.timestamp + 1 days);
    }

    function _accepted() internal view returns (uint256) {
        return uint256(_validUntil()) << 160;
    }

    function _op(uint256 nonce, bytes memory callData) internal view returns (PackedUserOperation memory op) {
        op.sender = address(core);
        op.nonce = nonce;
        op.callData = callData;
        op.accountGasLimits = bytes32((VERIFICATION_GAS << 128) | CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS;
        op.gasFees = bytes32((uint256(PRICE) << 128) | PRICE);
    }

    function _digest(PackedUserOperation memory op, uint48 validUntil) internal view returns (bytes32) {
        return GlauxPqPolicyModule(op.sender)
            .operationDigest(
                op.nonce,
                op.callData,
                op.accountGasLimits,
                op.preVerificationGas,
                op.gasFees,
                op.paymasterAndData,
                validUntil
            );
    }

    function _sign(PackedUserOperation memory op) internal view {
        uint48 validUntil = _validUntil();
        op.signature = abi.encodePacked(validUntil, verifier.proofFor(_digest(op, validUntil), signingKey));
    }

    function _signed(uint256 nonce, bytes memory callData) internal view returns (PackedUserOperation memory op) {
        op = _op(nonce, callData);
        _sign(op);
    }

    function _signedSpend(uint256 nonce, PolicyCall[] memory calls) internal view returns (PackedUserOperation memory) {
        return _signed(nonce, _spendData(calls));
    }

    function _expectRun(PackedUserOperation memory op, bytes memory reason) internal {
        vm.expectRevert(reason);
        ep.run(op, 0);
    }

    function _expectValidate(PackedUserOperation memory op, bytes memory reason) internal {
        vm.expectRevert(reason);
        ep.validate(op, 0);
    }

    function _expectNoTicket(address account, PackedUserOperation memory op, string memory tag) internal {
        vm.prank(G.ENTRYPOINT);
        (bool ok, bytes memory ret) = account.call(abi.encodeCall(GlauxPqPolicyModule.executeUserOp, (op, bytes32(0))));
        assertFalse(ok, tag);
        assertEq(ret, _err(GlauxPqPolicyModule.InvalidTicket.selector), tag);
    }

    function _err(bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(selector);
    }

    // ------------------------------------------------------------------------------------------ namespace

    function _slot(bytes32 tag, uint32 epoch) internal pure returns (bytes32) {
        return keccak256(abi.encode(tag, epoch));
    }

    function _window(uint32 epoch, address asset, address counterparty) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(WINDOW_TAG, epoch, asset, counterparty)));
    }

    function _queue(uint32 epoch, uint256 generation, uint256 id) internal pure returns (bytes32) {
        return keccak256(abi.encode(QUEUE_TAG, epoch, generation, id));
    }

    /// @dev Sum of the live ring entries of a window of the account, read straight from storage.
    function _windowTotal(address asset, address counterparty) internal view returns (uint256 total) {
        uint256 base = _window(EPOCH, asset, counterparty);
        for (uint256 i; i < 8; ++i) {
            uint256 entry = uint256(vm.load(address(core), bytes32(base + i)));
            if (entry != 0 && (entry >> 192) + DAY > block.timestamp) total += uint192(entry);
        }
    }

    function _liveEntries(address asset, address counterparty) internal view returns (uint256 n) {
        uint256 base = _window(EPOCH, asset, counterparty);
        for (uint256 i; i < 8; ++i) {
            uint256 entry = uint256(vm.load(address(core), bytes32(base + i)));
            if (entry != 0 && (entry >> 192) + DAY > block.timestamp) ++n;
        }
    }

    function _coreSlots() internal pure returns (uint256[8] memory) {
        return [
            G.STATE_SLOT,
            G.PQ_ROOT_SLOT,
            G.MODULE_SLOT,
            G.MODULE_HASH_SLOT,
            G.PQ_SCHEME_SLOT,
            G.PQ_SCHEME_HASH_SLOT,
            G.PUBLISHED_SLOT,
            G.INIT_POLICY_SLOT
        ];
    }
}

// ================================================================================================== deployment

/// @notice Runtime size of the policy module, its immutables, the inert rule table, the EIP-712 commitments and
/// every constructor rejection.
contract GlauxPqPolicyModuleProdDeployTest is PolicyProdFixture {
    function test_runtimeSizeAndImmutables() public view {
        uint256 size = address(policy).code.length;
        assertGt(size, 0, "policy has no code");
        assertLe(size, 24_576, "EIP-170");
        assertEq(policy.VERIFIER(), address(verifier));
        assertEq(policy.MAX_FEE_WEI(), MAX_FEE);
        assertEq(policy.MAX_PERIOD_FEE_WEI(), 8 * MAX_FEE);
        assertEq(policy.MIN_DELAY(), 1 hours);
        assertEq(policy.DELAY(), DELAY);
        assertEq(policy.EXPIRY(), EXPIRY);
        assertEq(policy.WINDOW(), 86_400);
        assertEq(policy.RING(), 8);
        assertEq(policy.MAX_RULES(), 32);
        assertEq(policy.MAX_CALLS(), 8);
        assertEq(policy.MAX_DELAY(), 30 days);
    }

    function test_eip712Commitments() public view {
        assertEq(
            policy.POLICY_OP_TYPEHASH(),
            keccak256(
                "PolicyOperation(address account,uint256 chainId,uint32 moduleEpoch,uint64 authorityGeneration,"
                "uint256 nonce,bytes32 callDataHash,bytes32 gasHash,bytes32 paymasterHash,uint48 validUntil)"
            )
        );
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version)"), keccak256("GlauxPqPolicy"), keccak256("1")
            )
        );
        assertEq(policy.POLICY_DOMAIN_SEPARATOR(), domain);

        PolicyOperation memory o = PolicyOperation(
            address(core),
            block.chainid,
            EPOCH,
            1,
            42,
            keccak256(hex"c0ffee"),
            keccak256(abi.encode(bytes32(uint256(1)), uint256(2), bytes32(uint256(3)))),
            keccak256(hex""),
            1_800_000_000
        );
        bytes32 structHash = keccak256(
            abi.encode(
                policy.POLICY_OP_TYPEHASH(),
                o.account,
                o.chainId,
                o.moduleEpoch,
                o.authorityGeneration,
                o.nonce,
                o.callDataHash,
                o.gasHash,
                o.paymasterHash,
                o.validUntil
            )
        );
        assertEq(policy.hashPolicyOperation(o), keccak256(abi.encodePacked("\x19\x01", domain, structHash)));
        // The live digest binds the account, the chain, the live epoch and the live generation.
        assertEq(
            GlauxPqPolicyModule(address(core))
                .operationDigest(42, hex"c0ffee", bytes32(uint256(1)), 2, bytes32(uint256(3)), "", 1_800_000_000),
            policy.hashPolicyOperation(o)
        );
    }

    function test_inertRuleTable() public {
        address table = policy.RULES();
        assertEq(uint8(table.code[0]), 0, "leading STOP");
        (bool ok, bytes memory ret) = table.call(abi.encodeCall(GlauxPqPolicyModule.installedRules, ()));
        assertTrue(ok);
        assertEq(ret.length, 0, "the table is inert");
        PolicyRule[] memory installed = policy.installedRules();
        PolicyRule[] memory expected = _rules();
        assertEq(installed.length, expected.length);
        for (uint256 i; i < expected.length; ++i) {
            assertEq(installed[i].asset, expected[i].asset);
            assertEq(installed[i].counterparty, expected[i].counterparty);
            assertEq(installed[i].dailyCap, expected[i].dailyCap);
        }
        assertEq(GlauxPqPolicyModule(address(core)).installedRules().length, expected.length, "through the route");
    }

    function test_constructorRejectsInvalidConfig() public {
        PolicyConfig memory c = _config();
        c.verifier = address(0);
        _expectInvalid(c, _rules(), "zero verifier");
        c.verifier = STRANGER;
        _expectInvalid(c, _rules(), "verifier without code");
        address delegated = address(0x7702);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(verifier)));
        c.verifier = delegated;
        _expectInvalid(c, _rules(), "EIP-7702 delegated verifier");
        c = _config();
        c.maxFeeWei = 0;
        _expectInvalid(c, _rules(), "zero fee cap");
        c = _config();
        c.maxPeriodFeeWei = MAX_FEE - 1;
        _expectInvalid(c, _rules(), "period fee cap below operation cap");
        c = _config();
        c.delay = 1 hours - 1;
        _expectInvalid(c, _rules(), "delay below minimum");
        c.delay = 0;
        _expectInvalid(c, _rules(), "zero delay");
        c.delay = 30 days + 1;
        _expectInvalid(c, _rules(), "delay above MAX_DELAY");
        c = _config();
        c.expiry = 0;
        _expectInvalid(c, _rules(), "zero expiry");
        c.expiry = 30 days + 1;
        _expectInvalid(c, _rules(), "expiry above MAX_DELAY");
        _expectInvalid(_config(), new PolicyRule[](0), "no rules");
        _expectInvalid(_config(), _ascending(33), "more than MAX_RULES");
    }

    function test_constructorRejectsInvalidRules() public {
        PolicyRule[] memory r = new PolicyRule[](1);
        r[0] = PolicyRule(STRANGER, address(0), 1);
        _expectInvalid(_config(), r, "asset without code");
        r[0] = PolicyRule(address(0), address(0), 0);
        _expectInvalid(_config(), r, "zero cap");
        r[0] = PolicyRule(address(0), address(0), uint256(type(uint192).max) + 1);
        _expectInvalid(_config(), r, "cap above 2^192 - 1");

        r = _rules();
        (r[0], r[3]) = (r[3], r[0]);
        _expectInvalid(_config(), r, "assets out of order");
        r = _rules();
        (r[1], r[2]) = (r[2], r[1]);
        _expectInvalid(_config(), r, "counterparties out of order");
        r = _rules();
        r[2] = r[1];
        _expectInvalid(_config(), r, "duplicate row");
        r = _rules();
        r[3].counterparty = address(1);
        _expectInvalid(_config(), r, "missing token aggregate");
        r = _rules();
        r[0].counterparty = address(1);
        _expectInvalid(_config(), r, "missing native aggregate");
    }

    function test_constructorAcceptsBoundaries() public {
        PolicyConfig memory c = _config();
        c.delay = 30 days;
        c.expiry = 30 days;
        GlauxPqPolicyModule wide = GlauxPqPolicyModule(_deployModule(c, _ascending(32)));
        assertEq(wide.DELAY(), 30 days);
        assertEq(wide.EXPIRY(), 30 days);
        assertEq(wide.installedRules().length, 32);

        PolicyRule[] memory r = new PolicyRule[](2);
        r[0] = PolicyRule(address(0), address(0), type(uint192).max);
        r[1] = PolicyRule(address(token), address(0), 1);
        c.delay = 1 hours;
        c.maxPeriodFeeWei = c.maxFeeWei;
        GlauxPqPolicyModule edge = GlauxPqPolicyModule(_deployModule(c, r));
        assertEq(edge.installedRules()[0].dailyCap, type(uint192).max, "cap at 2^192 - 1");
    }

    function _ascending(uint256 n) internal pure returns (PolicyRule[] memory r) {
        r = new PolicyRule[](n);
        for (uint256 i; i < n; ++i) {
            r[i] = PolicyRule(address(0), address(uint160(i)), 1);
        }
    }

    function _expectInvalid(PolicyConfig memory c, PolicyRule[] memory r, string memory tag) internal {
        (address deployed, bytes memory err) = _create(_init(c, r));
        assertEq(deployed, address(0), tag);
        assertEq(err, _err(GlauxPqPolicyModule.InvalidConfig.selector), tag);
    }
}

// ================================================================================================== frame

/// @notice Route guards of the module frame, the reserve entry points, and the isolation of every write of the
/// policy from the eight core slots.
contract GlauxPqPolicyModuleProdFrameTest is PolicyProdFixture {
    function test_policyStateAfterSetUp() public view {
        (uint32 epoch, uint64 generation, bytes32 authority, bool frozen) = _state();
        assertEq(epoch, EPOCH);
        assertEq(generation, 1);
        assertEq(authority, AUTH);
        assertFalse(frozen);
    }

    function test_entryPointAndRouteGuards() public {
        PackedUserOperation memory op = _signedSpend(1, _one(_native(PAYEE, 1)));

        vm.expectRevert(GlauxPqPolicyModule.Unauthorized.selector);
        GlauxPqPolicyModule(address(core)).validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(GlauxPqPolicyModule.Unauthorized.selector);
        GlauxPqPolicyModule(address(core)).executeUserOp(op, bytes32(0));

        // The implementation itself, outside any account.
        vm.prank(G.ENTRYPOINT);
        vm.expectRevert(G.NoModule.selector);
        policy.validateUserOp(op, bytes32(0), 0);
        vm.prank(G.ENTRYPOINT);
        vm.expectRevert(G.NoModule.selector);
        policy.executeUserOp(op, bytes32(0));
        vm.expectRevert(G.NoModule.selector);
        policy.policyState();
        vm.expectRevert(G.NoModule.selector);
        policy.largeSpend(1);

        core.configure(address(policy), EPOCH, G.ANCHORED | G.MODE_PQ | G.UPGRADED);
        _expectValidate(op, _err(G.NoModule.selector));
        core.configure(address(policy), EPOCH, G.ANCHORED);
        _expectValidate(op, _err(G.NoModule.selector));
    }

    /// @dev A forced delegation reaches the body with a module record that names other code, or on an account that
    /// is not anchored: the module's own guard refuses both.
    function test_moduleGuardWithoutTheCoreRoute() public {
        bytes memory view_ = abi.encodeCall(GlauxPqPolicyModule.policyState, ());
        core.configure(address(token), EPOCH, G.ANCHORED | G.MODE_PQ);
        vm.expectRevert(G.NoModule.selector);
        core.delegateTo(address(policy), view_);

        core.configure(address(policy), EPOCH, G.MODE_PQ);
        vm.expectRevert(G.NoModule.selector);
        core.delegateTo(address(policy), view_);

        core.configure(address(policy), EPOCH, G.ANCHORED | G.MODE_PQ);
        (uint32 epoch,, bytes32 authority,) =
            abi.decode(core.delegateTo(address(policy), view_), (uint32, uint64, bytes32, bool));
        assertEq(epoch, EPOCH);
        assertEq(authority, AUTH);
    }

    function test_reserveEntryPointsRejectForeignCallers() public {
        GlauxPqPolicyModule account = GlauxPqPolicyModule(address(core));
        vm.expectRevert(GlauxPqPolicyModule.Unauthorized.selector);
        account.setAuthority(AUTH_TWO);
        vm.expectRevert(GlauxPqPolicyModule.Unauthorized.selector);
        account.emergencyFreeze();
        vm.expectRevert(GlauxPqPolicyModule.Unauthorized.selector);
        account.unfreeze();
        vm.expectRevert(GlauxPqPolicyModule.Unauthorized.selector);
        account.cancelLargeSpend(1);
        vm.expectRevert(GlauxPqPolicyModule.Unauthorized.selector);
        policy.emergencyFreeze();
    }

    function test_setAuthorityRules() public {
        vm.expectRevert(GlauxPqPolicyModule.InvalidAuthority.selector);
        _setAuthority(bytes32(0));

        vm.expectEmit(true, false, false, true, address(core));
        emit AuthoritySet(EPOCH, 2, AUTH_TWO);
        _setAuthority(AUTH_TWO);
        (, uint64 generation, bytes32 authority,) = _state();
        assertEq(generation, 2);
        assertEq(authority, AUTH_TWO);

        vm.store(address(core), _slot(GENERATION_TAG, EPOCH), bytes32(uint256(type(uint64).max)));
        vm.expectRevert(G.Overflow.selector);
        _setAuthority(AUTH);
        vm.store(address(core), _slot(GENERATION_TAG, EPOCH), bytes32(uint256(type(uint64).max) - 1));
        _setAuthority(AUTH);
        (, generation,,) = _state();
        assertEq(generation, type(uint64).max, "last generation");
    }

    /// @dev No namespace slot is a core slot, for several epochs and generations.
    function test_namespaceSlotsNeverCollideWithCoreSlots() public view {
        PolicyRule[] memory r = _rules();
        for (uint32 e; e < 4; ++e) {
            _assertNotCore(uint256(_slot(AUTHORITY_TAG, e)));
            _assertNotCore(uint256(_slot(GENERATION_TAG, e)));
            _assertNotCore(uint256(_slot(FROZEN_TAG, e)));
            for (uint256 i; i < r.length; ++i) {
                uint256 base = _window(e, r[i].asset, r[i].counterparty);
                uint256 count = r[i].counterparty == address(0) ? 8 : 9;
                for (uint256 k; k < count; ++k) {
                    _assertNotCore(base + k);
                }
            }
            for (uint256 g; g < 3; ++g) {
                for (uint256 id; id < 8; ++id) {
                    uint256 q = uint256(_queue(e, g, id));
                    _assertNotCore(q);
                    _assertNotCore(q + 1);
                }
            }
        }
    }

    /// @dev Every write of a spend, a proposal, a cancellation and a freeze lands in the policy namespace of the
    /// live epoch, and the eight core words are unchanged.
    function test_policyWritesOnlyNamespaceSlots() public {
        _assertNamespaceWrites(_signedSpend(1, _two(_native(PAYEE, 1), _transfer(PAYEE, 1))));
        _assertNamespaceWrites(_signedSpend(2, _two(_approve(SPENDER, 5), _native(PAYEE_TWO, 1))));
        _assertNamespaceWrites(_signed(3, _proposeData(_one(_native(PAYEE, 5 ether)))));
        _assertNamespaceWrites(_signed(4, _cancelData(3)));
        _assertNamespaceWrites(_signed(5, _freezeData()));

        // Reserve writes keep the core frame too (the double itself toggles LOCK around the call).
        bytes32 frame = core.frame();
        _setAuthority(AUTH_TWO);
        _reserve(abi.encodeCall(GlauxPqPolicyModule.unfreeze, ()));
        assertEq(core.frame(), frame, "core frame after reserve writes");
    }

    function _assertNamespaceWrites(PackedUserOperation memory op) internal {
        bytes32 frame = core.frame();
        vm.record();
        ep.run(op, 0);
        (, bytes32[] memory writes) = vm.accesses(address(core));
        assertGt(writes.length, 0, "no write");
        for (uint256 w; w < writes.length; ++w) {
            _assertNotCore(uint256(writes[w]));
            assertTrue(_isPolicySlot(writes[w]), "write outside the policy namespace");
        }
        assertEq(core.frame(), frame, "core frame");
    }

    function _isPolicySlot(bytes32 s) internal view returns (bool) {
        // The regular fee ring, then the emergency fee ring: eight fees and eight timestamps each.
        uint256 fee = uint256(_slot(keccak256("glaux.pqPolicy.feeRing"), EPOCH));
        if (uint256(s) >= fee && uint256(s) < fee + 32) return true;
        if (s == _slot(AUTHORITY_TAG, EPOCH) || s == _slot(GENERATION_TAG, EPOCH) || s == _slot(FROZEN_TAG, EPOCH)) {
            return true;
        }
        PolicyRule[] memory r = _rules();
        for (uint256 i; i < r.length; ++i) {
            uint256 base = _window(EPOCH, r[i].asset, r[i].counterparty);
            uint256 count = r[i].counterparty == address(0) ? 8 : 9;
            if (uint256(s) >= base && uint256(s) < base + count) return true;
        }
        uint256 generation = uint256(vm.load(address(core), _slot(GENERATION_TAG, EPOCH)));
        for (uint256 id; id < 16; ++id) {
            uint256 q = uint256(_queue(EPOCH, generation, id));
            if (uint256(s) == q || uint256(s) == q + 1) return true;
        }
        return false;
    }

    function _assertNotCore(uint256 slot) internal pure {
        uint256[8] memory coreSlots = _coreSlots();
        for (uint256 i; i < 8; ++i) {
            assertTrue(slot != coreSlots[i], "namespace slot equals a core slot");
        }
    }
}

// ================================================================================================== validation

/// @notice Operation shape, fee ceiling, signature verdicts, prefund and the one-use execution ticket.
contract PolicyValidationWindowTest is PolicyProdFixture {
    function test_op011PaidValidationWithoutTimestamp() public {
        PolicyCall[] memory calls = _one(_native(PAYEE, 1));
        ep.run(_signed(1, _proposeData(calls)), 0);
        vm.etch(address(policy), stopAtTimestamp(address(policy)));
        core.configure(address(policy), EPOCH, G.ANCHORED | G.MODE_PQ);
        assertEq(ep.validate(_signedSpend(2, calls), 1), _accepted());
        assertEq(ep.validate(_signed(3, _cancelData(1)), 1), _accepted());
        uint48 eta = uint48(START + DELAY);
        PackedUserOperation memory op = _op(4, _executeData(1, calls));
        uint48 until = eta - 1;
        op.signature = abi.encodePacked(until, verifier.proofFor(_digest(op, until), AUTH));
        _expectValidate(op, _err(GlauxPqPolicyModule.NotExecutable.selector));
        until = uint48(eta + EXPIRY + 1);
        op.signature = abi.encodePacked(until, verifier.proofFor(_digest(op, until), AUTH));
        assertEq(ep.validate(op, 1), (uint256(eta) << 208) | ((eta + EXPIRY) << 160));
        assertEq(ep.validate(_signed(5, _freezeData()), 1), _accepted());
    }

    function test_rollingFeeReleaseUsesLatestRequiredExpiry() public {
        PolicyConfig memory config = _config();
        config.maxPeriodFeeWei = MAX_FEE;
        core.configure(_deployModule(config, _rules()), EPOCH + 1, G.ANCHORED | G.MODE_PQ);
        _setAuthority(AUTH);
        bytes memory data = _spendData(_one(_native(PAYEE, 1)));
        for (uint256 i; i < 2; ++i) {
            PackedUserOperation memory small = _op(i, data);
            small.gasFees = bytes32(uint256(PRICE / 2));
            uint48 until = uint48(START + 10 - i);
            small.signature = abi.encodePacked(until, verifier.proofFor(_digest(small, until), AUTH));
            assertEq(ep.validate(small, 0), uint256(until) << 160);
        }
        vm.warp(START + 9);
        _expectValidate(_signed(2, data), _err(GlauxPqPolicyModule.FeeCapExceeded.selector));
        vm.warp(START + 11);
        assertEq(ep.validate(_signed(2, data), 0), _accepted() | ((START + 10 + DAY) << 208));
    }
}

contract PolicyFeeValidationTest is PolicyProdFixture {
    function test_emergencyActionsBypassSaturatedFeeRing() public {
        ep.run(_signed(1, _proposeData(_one(_native(PAYEE, 2 ether)))), 0);
        bytes memory spend = _spendData(_one(_native(PAYEE, 1)));
        for (uint256 i = 2; i <= 8; ++i) {
            ep.run(_signed(i, spend), 0);
        }
        bytes memory capped = _err(GlauxPqPolicyModule.FeeCapExceeded.selector);
        _expectValidate(_signed(9, spend), capped);

        PackedUserOperation memory freeze = _signed(9, _freezeData());
        ++freeze.preVerificationGas;
        _expectValidate(freeze, capped);
        --freeze.preVerificationGas;
        assertEq(ep.run(freeze, 0), _accepted());
        (,,, bool frozen) = GlauxPqPolicyModule(address(core)).policyState();
        assertTrue(frozen);

        PackedUserOperation memory cancel = _signed(10, _cancelData(1));
        ++cancel.preVerificationGas;
        _expectValidate(cancel, capped);
        --cancel.preVerificationGas;
        assertEq(ep.run(cancel, 0), _accepted());
        (bytes32 callsHash, uint256 eta) = GlauxPqPolicyModule(address(core)).largeSpend(1);
        assertEq(callsHash, bytes32(0));
        assertEq(eta, 0);

        _reserve(abi.encodeCall(GlauxPqPolicyModule.unfreeze, ()));
        _expectValidate(_signed(11, spend), capped);
    }

    /// @dev Regression: the EntryPoint charges a validated operation even when its execution fails or repeats, so
    /// a repeated cancellation must not be free of the rolling budget. Each of the
    /// eight validations below prefunds the full per-operation ceiling and none executes; the ninth is refused.
    function test_emergencyFeesAreCappedByTheirOwnRing() public {
        ep.run(_signed(1, _proposeData(_one(_native(PAYEE, 2 ether)))), 0);
        assertEq(_feeEntries(0), 1, "proposal on the regular ring");
        assertEq(_feeEntries(16), 0, "emergency ring empty");

        uint256 paid = G.ENTRYPOINT.balance;
        for (uint256 i = 2; i <= 9; ++i) {
            bytes memory data = _cancelData(1);
            assertEq(ep.validate(_signed(i, data), MAX_FEE), _accepted());
        }
        assertEq(G.ENTRYPOINT.balance, paid + 8 * MAX_FEE, "eight prefunds");
        assertEq(_feeEntries(16), 8, "emergency ring debited");
        assertEq(_feeEntries(0), 1, "regular ring untouched");

        bytes memory capped = _err(GlauxPqPolicyModule.FeeCapExceeded.selector);
        PackedUserOperation memory cancel = _signed(10, _cancelData(1));
        vm.expectRevert(capped);
        ep.validate(cancel, MAX_FEE);
        assertEq(G.ENTRYPOINT.balance, paid + 8 * MAX_FEE, "no prefund past the emergency budget");

        // The regular budget is independent, and an operation that costs the account nothing needs no budget.
        assertEq(ep.validate(_signedSpend(10, _one(_native(PAYEE, 1))), 0), _accepted(), "regular ring open");
        PackedUserOperation memory free = _op(10, _cancelData(1));
        free.gasFees = 0;
        _sign(free);
        assertEq(ep.validate(free, 0), _accepted(), "zero price");
        PackedUserOperation memory sponsored = _op(10, _cancelData(1));
        sponsored.paymasterAndData = abi.encodePacked(STRANGER, uint128(50_000), uint128(0));
        _sign(sponsored);
        assertEq(ep.validate(sponsored, 0), _accepted(), "sponsored");
        _reserve(abi.encodeCall(GlauxPqPolicyModule.emergencyFreeze, ()));
        (,,, bool frozen) = GlauxPqPolicyModule(address(core)).policyState();
        assertTrue(frozen, "reserve freeze needs no budget");
        _reserve(abi.encodeCall(GlauxPqPolicyModule.unfreeze, ()));

        vm.warp(START + DAY - 1);
        _expectValidate(_signed(10, _cancelData(1)), capped);
        vm.warp(START + 2 * DAY);
        assertEq(ep.run(_signed(10, _cancelData(1)), 0), _accepted() | ((START + 2 * DAY) << 208));
    }

    function test_fullCancellationRingCannotBlockValidationFreeze() public {
        ep.run(_signed(1, _proposeData(_one(_native(PAYEE, 2 ether)))), 0);
        for (uint256 i = 2; i <= 9; ++i) {
            PackedUserOperation memory small = _op(i, _cancelData(1));
            small.gasFees = bytes32(uint256(1));
            _sign(small);
            assertEq(ep.validate(small, 0), _accepted());
        }
        bytes memory full = _err(GlauxPqPolicyModule.WindowFull.selector);
        _expectValidate(_signed(10, _cancelData(1)), full);

        assertEq(ep.validate(_signedSpend(10, _one(_native(PAYEE, 1))), 0), _accepted(), "regular ring open");
        assertEq(ep.validate(_signed(11, _freezeData()), MAX_FEE), _accepted());
        (,,, bool frozen) = GlauxPqPolicyModule(address(core)).policyState();
        assertTrue(frozen, "freeze must take effect before execution");
        _expectValidate(_signed(12, _freezeData()), _err(GlauxPqPolicyModule.Frozen.selector));
        assertEq(_feeEntries(16), 8);
        vm.warp(START + 2 * DAY);
        assertEq(ep.run(_signed(13, _cancelData(1)), 0), _accepted() | ((START + 2 * DAY) << 208));
    }

    /// @dev Fees recorded in the ring that starts `offset` words after the fee ring base: 0 regular, 16 emergency.
    function _feeEntries(uint256 offset) private view returns (uint256 n) {
        uint256 base = uint256(_slot(keccak256("glaux.pqPolicy.feeRing"), EPOCH)) + offset;
        for (uint256 i; i < 8; ++i) {
            if (vm.load(address(core), bytes32(base + i)) != bytes32(0)) ++n;
        }
    }

    function test_frozenAndUnknownActionsRejectedAtValidation() public {
        bytes memory unknown = _err(GlauxPqPolicyModule.UnknownSpend.selector);
        _expectValidate(_signed(1, _cancelData(77)), unknown);
        _expectValidate(
            _signed(1, bytes.concat(_cancelData(77), hex"00")), _err(GlauxPqPolicyModule.InvalidOperation.selector)
        );
        ep.run(_signed(1, _freezeData()), 0);
        _expectValidate(_signed(2, _freezeData()), _err(GlauxPqPolicyModule.Frozen.selector));
        _expectValidate(_signed(2, _cancelData(77)), unknown);
    }

    function test_gasTamperingInvalidatesPolicySignature() public {
        PackedUserOperation memory op = _signedSpend(1, _one(_native(PAYEE, 1)));
        op.accountGasLimits = bytes32(uint256(op.accountGasLimits) - 1);
        assertEq(ep.validate(op, 0), 1);
        op.accountGasLimits = bytes32(uint256(op.accountGasLimits) + 1);
        --op.preVerificationGas;
        assertEq(ep.validate(op, 0), 1);
        ++op.preVerificationGas;
        op.gasFees ^= bytes32(uint256(1) << 128);
        assertEq(ep.validate(op, 0), 1);
    }

    function test_rollingFeeCapExpiresOneOperationAtATime() public {
        PolicyConfig memory config = _config();
        config.maxPeriodFeeWei = 2 * MAX_FEE;
        core.configure(_deployModule(config, _rules()), EPOCH + 1, G.ANCHORED | G.MODE_PQ);
        _setAuthority(AUTH);
        bytes memory data = _spendData(_one(_native(PAYEE, 1)));
        assertEq(ep.validate(_signed(1, data), 0), _accepted());
        vm.warp(START + 1);
        assertEq(ep.validate(_signed(2, data), 0), _accepted());
        vm.warp(START + DAY - 1);
        PackedUserOperation memory op = _signed(3, data);
        uint256 before = G.ENTRYPOINT.balance;
        vm.expectRevert(GlauxPqPolicyModule.FeeCapExceeded.selector);
        ep.validate(op, 1);
        assertEq(G.ENTRYPOINT.balance, before);
        vm.warp(START + DAY);
        assertEq(ep.validate(_signed(3, data), 0), _accepted() | (uint256(_validUntil()) << 208));
        _expectValidate(_signed(4, data), _err(GlauxPqPolicyModule.FeeCapExceeded.selector));
        vm.warp(START + DAY + 1);
        assertEq(ep.validate(_signed(4, data), 0), _accepted() | (uint256(_validUntil()) << 208));
    }

    function test_feeRingFullAndZeroPriceBypass() public {
        bytes memory data = _spendData(_one(_native(PAYEE, 1)));
        for (uint256 i; i < 8; ++i) {
            PackedUserOperation memory small = _op(i, data);
            small.gasFees = bytes32(uint256(1));
            _sign(small);
            assertEq(ep.validate(small, 0), _accepted());
        }
        _expectValidate(_signed(8, data), _err(GlauxPqPolicyModule.WindowFull.selector));
        PackedUserOperation memory free = _op(8, data);
        free.gasFees = 0;
        free.preVerificationGas = type(uint256).max;
        _sign(free);
        assertEq(ep.validate(free, 0), _accepted());
        vm.warp(START + DAY);
        assertEq(ep.validate(_signed(9, data), 0), _accepted() | (uint256(_validUntil()) << 208));
    }
}

contract PolicySponsorshipTest is PolicyProdFixture {
    function test_sponsorshipBindsPaymasterAndSkipsFullFeeRing() public {
        bytes memory spend = _spendData(_one(_native(PAYEE, 1)));
        for (uint256 i = 1; i <= 8; ++i) {
            PackedUserOperation memory funded = _op(i, spend);
            funded.gasFees = bytes32(uint256(1));
            _sign(funded);
            assertEq(ep.validate(funded, 0), _accepted());
        }
        PackedUserOperation memory op = _signed(9, spend);
        bytes memory full = _err(GlauxPqPolicyModule.WindowFull.selector);
        _expectValidate(op, full);

        bytes memory sponsor = abi.encodePacked(STRANGER, uint128(50_000), uint128(0), hex"01");
        op.paymasterAndData = sponsor;
        assertEq(ep.validate(op, 0), 1, "cannot add sponsorship to a self-funded signature");
        _sign(op);
        op.paymasterAndData = bytes.concat(sponsor, hex"02");
        assertEq(ep.validate(op, 0), 1, "cannot change the signed paymaster data");
        op.paymasterAndData = "";
        assertEq(ep.validate(op, 0), 1, "cannot remove sponsorship");
        op.paymasterAndData = sponsor;
        ++op.preVerificationGas;
        _expectValidate(op, _err(GlauxPqPolicyModule.FeeCapExceeded.selector));
        --op.preVerificationGas;
        assertEq(ep.run(op, 0), _accepted());
        assertEq(PAYEE.balance, 1);
        _expectValidate(_signed(10, spend), full);
    }
}

contract GlauxPqPolicyModuleProdValidationTest is PolicyProdFixture {
    function test_operationShapeRejected() public {
        bytes memory invalid = _err(GlauxPqPolicyModule.InvalidOperation.selector);
        bytes memory data = _spendData(_one(_native(PAYEE, 1)));

        PackedUserOperation memory op = _op(1, data);
        op.sender = STRANGER;
        vm.expectRevert(invalid);
        ep.validateAt(address(core), op);

        op = _op(1, data);
        op.initCode = hex"01";
        _expectValidate(op, invalid);
        op = _op(1, data);
        op.paymasterAndData = hex"01";
        _expectValidate(op, invalid);
        op.paymasterAndData = new bytes(52);
        _expectValidate(op, invalid);
        op = _op(1, abi.encodeCall(IGlauxPqPolicyActions.spend, (_one(_native(PAYEE, 1)))));
        _expectValidate(op, invalid);
        op = _op(1, hex"8dd771");
        _expectValidate(op, invalid);

        bytes memory unsupported = _err(GlauxPqPolicyModule.UnsupportedAction.selector);
        _expectValidate(_op(1, _wrap(abi.encodeWithSelector(bytes4(0xdeadbeef)))), unsupported);
        _expectValidate(_op(1, _wrap("")), unsupported);
        _expectValidate(_op(1, _wrap(abi.encodeCall(GlauxPqPolicyModule.unfreeze, ()))), unsupported);
    }

    function test_everyActionKindValidates() public {
        PolicyCall[] memory calls = _one(_native(PAYEE, 1));
        assertEq(ep.validate(_signed(1, _spendData(calls)), 0), _accepted(), "spend");
        assertEq(ep.validate(_signed(1, _proposeData(calls)), 0), _accepted(), "propose");
        _expectValidate(_signed(1, _executeData(1, calls)), _err(GlauxPqPolicyModule.UnknownSpend.selector));
        ep.run(_signed(1, _proposeData(calls)), 0);
        uint256 eta = block.timestamp + DELAY;
        PackedUserOperation memory execOp = _op(2, _executeData(1, calls));
        uint48 shorter = uint48(eta + 1 days);
        execOp.signature = abi.encodePacked(shorter, verifier.proofFor(_digest(execOp, shorter), AUTH));
        assertEq(ep.validate(execOp, 0), (eta << 208) | (uint256(shorter) << 160), "execute");
        uint48 longer = uint48(eta + EXPIRY + 1);
        execOp.signature = abi.encodePacked(longer, verifier.proofFor(_digest(execOp, longer), AUTH));
        assertEq(ep.validate(execOp, 0), (eta << 208) | ((eta + EXPIRY) << 160), "execute capped to queue expiry");
        assertEq(ep.validate(_signed(1, _cancelData(1)), 0), _accepted(), "cancel");
        assertEq(ep.validate(_signed(1, _freezeData()), 0), _accepted(), "freeze");
    }

    function test_feeCeilingCoversEveryGasField() public {
        bytes memory capped = _err(GlauxPqPolicyModule.FeeCapExceeded.selector);
        assertEq((VERIFICATION_GAS + CALL_GAS + PRE_VERIFICATION_GAS) * PRICE, MAX_FEE, "fixture on the ceiling");
        PackedUserOperation memory op = _signedSpend(1, _one(_native(PAYEE, 1)));
        assertEq(ep.validate(op, 0), _accepted(), "exactly at the ceiling");

        op.accountGasLimits = bytes32(((VERIFICATION_GAS + 1) << 128) | CALL_GAS);
        _expectValidate(op, capped);
        op.accountGasLimits = bytes32((VERIFICATION_GAS << 128) | (CALL_GAS + 1));
        _expectValidate(op, capped);
        op.accountGasLimits = bytes32((VERIFICATION_GAS << 128) | CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS + 1;
        _expectValidate(op, capped);
        op.preVerificationGas = PRE_VERIFICATION_GAS;
        op.gasFees = bytes32((uint256(PRICE) << 128) | (PRICE + 1));
        _expectValidate(op, capped);

        // The priority fee is not part of the bound; moving gas between fields at the same total stays inside.
        op.gasFees = bytes32((uint256(type(uint128).max) << 128) | PRICE);
        _sign(op);
        assertEq(ep.validate(op, 0), _accepted(), "priority fee outside fee bound");
        op.accountGasLimits = bytes32(((VERIFICATION_GAS + 1) << 128) | CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS - 1;
        _sign(op);
        assertEq(ep.validate(op, 0), _accepted(), "same total");

        // Budget comparison rejects overflowing gas quantities with FeeCapExceeded rather than arithmetic panic.
        op.preVerificationGas = type(uint256).max;
        _expectValidate(op, capped);
    }

    function test_notConfiguredWithoutAuthority() public {
        core.configure(address(policy), EPOCH + 1, G.ANCHORED | G.MODE_PQ);
        _expectValidate(_op(1, _freezeData()), _err(GlauxPqPolicyModule.NotConfigured.selector));
    }

    function test_signatureFailuresReturnOne() public {
        PackedUserOperation memory op = _op(1, _spendData(_one(_native(PAYEE, 1))));
        uint48 validUntil = _validUntil();
        bytes32 digest = _digest(op, validUntil);
        bytes memory proof = verifier.proofFor(digest, AUTH);

        op.signature = "";
        assertEq(ep.validate(op, 0), 1, "empty signature");
        op.signature = hex"0000000001";
        assertEq(ep.validate(op, 0), 1, "five-byte signature");
        op.signature = abi.encodePacked(uint48(0), verifier.proofFor(_digest(op, 0), AUTH));
        assertEq(ep.validate(op, 0), 1, "zero validUntil");
        op.signature = abi.encodePacked(validUntil);
        assertEq(ep.validate(op, 0), 1, "no proof");
        op.signature = abi.encodePacked(validUntil, bytes("forged"));
        assertEq(ep.validate(op, 0), 1, "forged proof");
        op.signature = abi.encodePacked(validUntil, verifier.proofFor(digest, AUTH_TWO));
        assertEq(ep.validate(op, 0), 1, "proof under another key");
        op.signature = abi.encodePacked(uint48(validUntil + 1), proof);
        assertEq(ep.validate(op, 0), 1, "validUntil bound into the digest");

        op.signature = abi.encodePacked(validUntil, proof);
        assertEq(ep.validate(op, 0), _accepted(), "valid");
        for (uint256 m = 1; m <= 3; ++m) {
            verifier.setMode(m);
            assertEq(ep.validate(op, 0), 1, "malformed verifier answer");
        }
        verifier.setMode(0);

        bytes memory code = address(verifier).code;
        vm.etch(address(verifier), abi.encodePacked(code, hex"00"));
        assertEq(ep.validate(op, 0), 1, "verifier code changed");
        vm.etch(address(verifier), "");
        assertEq(ep.validate(op, 0), 1, "verifier removed");
        vm.etch(address(verifier), code);
        assertEq(ep.validate(op, 0), _accepted(), "verifier restored");
    }

    function test_prefundOnlyOnAcceptedValidation() public {
        PackedUserOperation memory op = _signedSpend(1, _one(_native(PAYEE, 1)));
        uint256 entryPoint = G.ENTRYPOINT.balance;
        uint256 account = address(core).balance;

        assertEq(ep.validate(op, 0), _accepted());
        assertEq(G.ENTRYPOINT.balance, entryPoint, "nothing due, nothing paid");
        assertEq(ep.validate(op, 1 gwei), _accepted());
        assertEq(G.ENTRYPOINT.balance, entryPoint + 1 gwei, "prefund paid");
        assertEq(address(core).balance, account - 1 gwei);

        op.signature = hex"00";
        assertEq(ep.validate(op, 1 gwei), 1);
        assertEq(G.ENTRYPOINT.balance, entryPoint + 1 gwei, "prefund paid on refusal");
    }

    function test_ticketBindsAccountEpochGenerationNonceAndCallData() public {
        PackedUserOperation memory op = _signedSpend(1, _one(_native(PAYEE, 7)));
        this.ticketProbe(op);
        assertEq(PAYEE.balance, 7);
    }

    /// @dev One external call, so the ticket survives `isolate = true`.
    function ticketProbe(PackedUserOperation memory op) external {
        require(msg.sender == address(this), "self only");
        vm.prank(G.ENTRYPOINT);
        assertEq(GlauxPqPolicyModule(address(core)).validateUserOp(op, bytes32(0), 0), _accepted());

        _expectNoTicket(address(core), _op(1, _spendData(_one(_native(PAYEE, 8)))), "other call data");
        _expectNoTicket(address(core), _op(2, op.callData), "other nonce");
        _expectNoTicket(address(_newCore(address(policy))), op, "other account");

        _setAuthority(AUTH);
        _expectNoTicket(address(core), op, "advanced generation");
        vm.store(address(core), _slot(GENERATION_TAG, EPOCH), bytes32(uint256(1)));

        core.configure(address(policy), EPOCH + 1, G.ANCHORED | G.MODE_PQ);
        _expectNoTicket(address(core), op, "advanced module epoch");
        core.configure(address(policy), EPOCH, G.ANCHORED | G.MODE_PQ);

        bytes memory execute = abi.encodeCall(GlauxPqPolicyModule.executeUserOp, (op, bytes32(0)));
        (bool ok, bytes memory ret) = address(core).call(execute);
        assertFalse(ok, "consumed by a caller other than the EntryPoint");
        assertEq(ret, _err(GlauxPqPolicyModule.Unauthorized.selector));

        vm.prank(G.ENTRYPOINT);
        (ok,) = address(core).call(execute);
        assertTrue(ok, "exact ticket");
        _expectNoTicket(address(core), op, "consumed ticket");
    }

    function test_executionWithoutValidationRejected() public {
        PackedUserOperation memory op = _signedSpend(1, _one(_native(PAYEE, 1)));
        _expectNoTicket(address(core), op, "no validation in this transaction");
    }
}

// ================================================================================================== windows

/// @notice Rolling 24-hour caps per asset and per counterparty, ring capacity, bundle sums, zero-first approvals,
/// call classification and call failures.
contract GlauxPqPolicyModuleProdWindowTest is PolicyProdFixture {
    function test_rollingWindowExpiresEntryByEntry() public {
        bytes memory capped = _err(GlauxPqPolicyModule.WindowCapExceeded.selector);
        uint256 t0 = block.timestamp;
        ep.run(_signedSpend(1, _one(_transfer(PAYEE, 60))), 0);
        vm.warp(t0 + 1 hours);
        ep.run(_signedSpend(2, _one(_transfer(PAYEE, 40))), 0);
        _expectRun(_signedSpend(3, _one(_transfer(PAYEE, 1))), capped);

        vm.warp(t0 + DAY - 1);
        _expectRun(_signedSpend(3, _one(_transfer(PAYEE, 1))), capped);

        vm.warp(t0 + DAY);
        assertEq(_windowTotal(address(token), PAYEE), 40, "first entry expired at its 86_400th second");
        ep.run(_signedSpend(3, _one(_transfer(PAYEE, 60))), 0);
        _expectRun(_signedSpend(4, _one(_transfer(PAYEE, 1))), capped);

        vm.warp(t0 + 1 hours + DAY);
        ep.run(_signedSpend(4, _one(_transfer(PAYEE, 40))), 0);
        assertEq(token.balanceOf(PAYEE), 200);
        assertEq(_windowTotal(address(token), PAYEE), 100);
        assertEq(_windowTotal(address(token), address(0)), 100, "aggregate row debited too");
    }

    function test_nativeAggregateCapBindsAcrossCounterparties() public {
        bytes memory capped = _err(GlauxPqPolicyModule.WindowCapExceeded.selector);
        ep.run(_signedSpend(1, _one(_native(PAYEE, 1 ether))), 0);
        _expectRun(_signedSpend(2, _one(_native(PAYEE, 1))), capped);
        ep.run(_signedSpend(2, _one(_native(PAYEE_TWO, 1 ether))), 0);
        // PAYEE_TWO still has 1 ether of its own row, but the native aggregate (2 ether) is spent.
        _expectRun(_signedSpend(3, _one(_native(PAYEE_TWO, 1))), capped);
        assertEq(_windowTotal(address(0), address(0)), 2 ether);
        assertEq(_windowTotal(address(0), PAYEE_TWO), 1 ether);
        // Another asset keeps its own windows.
        ep.run(_signedSpend(3, _one(_transfer(PAYEE, 100))), 0);
        assertEq(token.balanceOf(PAYEE), 100);
    }

    function test_bundleSumEnforcedAtExecution() public {
        bytes memory capped = _err(GlauxPqPolicyModule.WindowCapExceeded.selector);
        PackedUserOperation memory op = _signedSpend(1, _two(_transfer(PAYEE, 60), _transfer(PAYEE, 41)));
        assertEq(ep.validate(op, 0), _accepted(), "validation does not price the calls");
        _expectRun(op, capped);
        assertEq(token.balanceOf(PAYEE), 0, "whole bundle reverted");
        assertEq(_windowTotal(address(token), PAYEE), 0);

        ep.run(_signedSpend(1, _two(_transfer(PAYEE, 60), _transfer(PAYEE, 40))), 0);
        assertEq(token.balanceOf(PAYEE), 100);
    }

    function test_windowFullAfterRingEntries() public {
        ep.run(_signedSpend(1, _many(_native(PAYEE, 1), 8)), 0);
        assertEq(_liveEntries(address(0), PAYEE), 8);
        assertEq(_liveEntries(address(0), address(0)), 8);
        _expectRun(_signedSpend(2, _one(_native(PAYEE, 1))), _err(GlauxPqPolicyModule.WindowFull.selector));
        _expectRun(_signedSpend(2, _one(_native(PAYEE_TWO, 1))), _err(GlauxPqPolicyModule.WindowFull.selector));

        vm.warp(block.timestamp + DAY);
        ep.run(_signedSpend(2, _one(_native(PAYEE, 1))), 0);
        assertEq(_liveEntries(address(0), PAYEE), 1, "expired slots reused");
        assertEq(PAYEE.balance, 9);
    }

    function test_spendCallCountBounds() public {
        bytes memory invalid = _err(GlauxPqPolicyModule.InvalidCalls.selector);
        _expectRun(_signedSpend(1, new PolicyCall[](0)), invalid);
        _expectRun(_signedSpend(1, _many(_native(PAYEE, 1), 9)), invalid);
    }

    function test_zeroFirstApprovalsAndRevocationHeadroom() public {
        bytes memory outstanding = _err(GlauxPqPolicyModule.ApprovalOutstanding.selector);
        bytes memory capped = _err(GlauxPqPolicyModule.WindowCapExceeded.selector);
        ep.run(_signedSpend(1, _one(_approve(SPENDER, 50))), 0);
        assertEq(token.allowance(address(core), SPENDER), 50);

        _expectRun(_signedSpend(2, _one(_approve(SPENDER, 10))), outstanding);

        // A revocation earlier in the bundle clears the allowance and is never charged.
        ep.run(_signedSpend(2, _two(_approve(SPENDER, 0), _approve(SPENDER, 10))), 0);
        assertEq(token.allowance(address(core), SPENDER), 10);
        assertEq(_windowTotal(address(token), SPENDER), 60);
        assertEq(_windowTotal(address(token), address(0)), 60, "approvals debit the aggregate row");

        _expectRun(_signedSpend(3, _two(_approve(SPENDER, 0), _approve(SPENDER, 41))), capped);
        ep.run(_signedSpend(3, _two(_approve(SPENDER, 0), _approve(SPENDER, 40))), 0);
        assertEq(_windowTotal(address(token), SPENDER), 100);

        // With the window spent, a revocation alone still runs.
        ep.run(_signedSpend(4, _one(_approve(SPENDER, 0))), 0);
        assertEq(token.allowance(address(core), SPENDER), 0);
        assertEq(_windowTotal(address(token), SPENDER), 100, "revocation not charged");
        _expectRun(_signedSpend(5, _one(_approve(SPENDER, 1))), capped);
    }

    function test_unsupportedCallsRejected() public {
        bytes memory unsupported = _err(GlauxPqPolicyModule.UnsupportedCall.selector);
        PolicyCall memory c = _transfer(PAYEE, 1);
        c.value = 1;
        _expectRun(_signedSpend(1, _one(c)), unsupported);

        c = _transfer(PAYEE, 1);
        c.target = STRANGER;
        _expectRun(_signedSpend(1, _one(c)), unsupported);

        c = _transfer(PAYEE, 1);
        c.target = address(core);
        _expectRun(_signedSpend(1, _one(c)), unsupported);

        c = PolicyCall(address(token), 0, abi.encodeWithSelector(TRANSFER, PAYEE));
        _expectRun(_signedSpend(1, _one(c)), unsupported);
        c = PolicyCall(address(token), 0, abi.encodePacked(_transfer(PAYEE, 1).data, hex"00"));
        _expectRun(_signedSpend(1, _one(c)), unsupported);
        c = PolicyCall(address(token), 0, abi.encodeWithSelector(bytes4(0x23b872dd), PAYEE, uint256(1)));
        _expectRun(_signedSpend(1, _one(c)), unsupported);
        c = PolicyCall(address(token), 0, abi.encodePacked(TRANSFER, uint256(uint160(PAYEE)) | (1 << 200), uint256(1)));
        _expectRun(_signedSpend(1, _one(c)), unsupported);

        _expectRun(_signedSpend(1, _one(_transfer(address(0), 1))), unsupported);
        _expectRun(_signedSpend(1, _one(_native(address(0), 1))), unsupported);
        _expectRun(_signedSpend(1, _one(_native(address(core), 1))), unsupported);
    }

    function test_counterpartiesOutsideTheTableNotAllowed() public {
        bytes memory notAllowed = _err(GlauxPqPolicyModule.NotAllowed.selector);
        _expectRun(_signedSpend(1, _one(_transfer(STRANGER, 1))), notAllowed);
        _expectRun(_signedSpend(1, _one(_approve(STRANGER, 1))), notAllowed);
        _expectRun(_signedSpend(1, _one(_native(STRANGER, 1))), notAllowed);
    }

    function test_revocationRequiresListedTokenAndSpender() public {
        bytes memory reason = _err(GlauxPqPolicyModule.NotAllowed.selector);
        _expectRun(_signedSpend(1, _one(_approve(STRANGER, 0))), reason);
        PolicyCall memory item = _approve(SPENDER, 0);
        item.target = vm.deployCode(string.concat(FILE, "PolicyProdToken"));
        _expectRun(_signedSpend(1, _one(item)), reason);
    }

    function test_revocationWithoutReservationLeavesWindowsUntouched() public {
        vm.prank(address(core));
        token.approve(SPENDER, 10);
        ep.run(_signedSpend(1, _one(_approve(SPENDER, 0))), 0);
        assertEq(token.allowance(address(core), SPENDER), 0);
        assertEq(_windowTotal(address(token), SPENDER), 0);
        assertEq(_windowTotal(address(token), address(0)), 0);
    }

    function test_voidTransferAndApproval() public {
        // Keep the installed token address and its balance/allowance storage.
        vm.etch(address(token), vm.getDeployedCode("PqModuleMocks.sol:VoidReturnToken"));
        ep.run(_signedSpend(1, _two(_transfer(PAYEE, 5), _approve(SPENDER, 10))), 0);
        assertEq(VoidReturnToken(address(token)).balanceOf(PAYEE), 5);
        assertEq(VoidReturnToken(address(token)).allowance(address(core), SPENDER), 10);
    }

    function test_tokenTargetMustHaveCode() public {
        PackedUserOperation memory op = _signedSpend(1, _one(_transfer(PAYEE, 5)));
        vm.etch(address(token), "");
        assertEq(ep.validate(op, 0), _accepted());
        _expectRun(op, _err(GlauxPqPolicyModule.UnsupportedCall.selector));
    }

    function test_failedCallsRevertExecution() public {
        for (uint256 m = 1; m <= 5; ++m) {
            token.setMode(m);
            _expectRun(
                _signedSpend(1, _one(_transfer(PAYEE, 5))),
                abi.encodeWithSelector(GlauxPqPolicyModule.CallFailed.selector, uint256(0))
            );
        }
        token.setMode(1);
        _expectRun(
            _signedSpend(1, _two(_native(PAYEE, 1), _transfer(PAYEE, 5))),
            abi.encodeWithSelector(GlauxPqPolicyModule.CallFailed.selector, uint256(1))
        );
        assertEq(PAYEE.balance, 0, "earlier call reverted with the bundle");
        assertEq(_windowTotal(address(0), PAYEE), 0, "window reverted with the bundle");
    }
}

// ================================================================================================== queue

/// @notice Delay queue for spends above the caps, the emergency freeze, and the reserve routes that bypass both.
contract GlauxPqPolicyModuleProdQueueTest is PolicyProdFixture {
    function test_proposalRejectsQueueWindowOverflow() public {
        vm.warp(uint256(type(uint48).max) - DELAY - EXPIRY + 1);
        bytes memory proposal = _proposeData(_one(_native(PAYEE, 1.5 ether)));
        _expectRun(_signed(1, proposal), _err(G.Overflow.selector));
    }

    function test_largeSpendDelayQueueLifecycle() public {
        PolicyCall[] memory calls = _one(_native(PAYEE, 1.5 ether));
        _expectRun(_signedSpend(1, calls), _err(GlauxPqPolicyModule.WindowCapExceeded.selector));

        PackedUserOperation memory op = _signed(7, _proposeData(calls));
        uint256 eta = block.timestamp + DELAY;
        bytes32 callsHash = keccak256(abi.encode(calls));
        vm.expectEmit(true, true, false, true, address(core));
        emit LargeSpendProposed(EPOCH, 7, callsHash, eta);
        ep.run(op, 0);
        (bytes32 queued, uint256 queuedEta) = _largeSpend(7);
        assertEq(queued, callsHash);
        assertEq(queuedEta, eta);
        assertEq(PAYEE.balance, 0);

        vm.warp(eta - 1);
        _expectRun(_signed(8, _executeData(7, calls)), _err(GlauxPqPolicyModule.NotExecutable.selector));
        bytes memory unknown = _err(GlauxPqPolicyModule.UnknownSpend.selector);
        _expectRun(_signed(8, _executeData(7, _one(_native(PAYEE, 1.6 ether)))), unknown);
        _expectRun(_signed(8, _executeData(6, calls)), unknown);

        vm.warp(eta);
        op = _signed(8, _executeData(7, calls));
        vm.expectEmit(true, true, false, true, address(core));
        emit LargeSpendExecuted(EPOCH, 7);
        ep.run(op, 0);
        assertEq(PAYEE.balance, 1.5 ether);
        (queued, queuedEta) = _largeSpend(7);
        assertEq(queued, bytes32(0));
        assertEq(queuedEta, 0);
        assertEq(_windowTotal(address(0), PAYEE), 0, "a queued spend is not charged to the windows");

        ep.run(_signedSpend(9, _one(_native(PAYEE, 1 ether))), 0);
        _expectRun(_signed(10, _executeData(7, calls)), unknown);
    }

    function test_largeSpendExecutionWindowBounds() public {
        PolicyCall[] memory calls = _one(_transfer(PAYEE, 500));
        ep.run(_signed(1, _proposeData(calls)), 0);
        ep.run(_signed(2, _proposeData(calls)), 0);
        uint256 eta = block.timestamp + DELAY;

        vm.warp(eta + EXPIRY);
        ep.run(_signed(3, _executeData(1, calls)), 0);
        assertEq(token.balanceOf(PAYEE), 500, "last second of the window");

        vm.warp(eta + EXPIRY + 1);
        _expectRun(_signed(4, _executeData(2, calls)), _err(GlauxPqPolicyModule.NotExecutable.selector));
        ep.run(_signed(4, _cancelData(2)), 0);
    }

    function test_proposalShape() public {
        bytes memory invalid = _err(GlauxPqPolicyModule.InvalidCalls.selector);
        bytes memory unsupported = _err(GlauxPqPolicyModule.UnsupportedCall.selector);
        _expectRun(_signed(1, _proposeData(new PolicyCall[](0))), invalid);
        _expectRun(_signed(1, _proposeData(_many(_native(PAYEE, 1), 9))), invalid);
        _expectRun(_signed(1, _proposeData(_one(_native(address(core), 1)))), unsupported);
        _expectRun(_signed(1, _proposeData(_two(_native(PAYEE, 1), _native(address(0), 1)))), unsupported);
        ep.run(_signed(1, _proposeData(_many(_transfer(PAYEE, 200), 8))), 0);
        (bytes32 queued,) = _largeSpend(1);
        assertEq(queued, keccak256(abi.encode(_many(_transfer(PAYEE, 200), 8))));
    }

    function test_largeSpendRequiresListedTransfersAtProposalAndExecution() public {
        PolicyCall memory unlisted = _transfer(PAYEE, 1);
        unlisted.target = vm.deployCode(string.concat(FILE, "PolicyProdToken"));
        _rejectLarge(unlisted, GlauxPqPolicyModule.NotAllowed.selector);
        _rejectLarge(_transfer(STRANGER, 1), GlauxPqPolicyModule.NotAllowed.selector);
        _rejectLarge(_native(STRANGER, 1), GlauxPqPolicyModule.NotAllowed.selector);
        _rejectLarge(_approve(SPENDER, type(uint256).max), GlauxPqPolicyModule.UnsupportedCall.selector);
        _rejectLarge(_approve(SPENDER, 0), GlauxPqPolicyModule.UnsupportedCall.selector);
    }

    function _rejectLarge(PolicyCall memory item, bytes4 reason) private {
        PolicyCall[] memory calls = _one(item);
        _expectRun(_signed(1, _proposeData(calls)), _err(reason));
        // Seed an otherwise unreachable queued commitment to exercise the independent execution check.
        bytes32 base = _queue(EPOCH, 1, 1);
        vm.store(address(core), base, keccak256(abi.encode(calls)));
        vm.store(address(core), bytes32(uint256(base) + 1), bytes32(block.timestamp));
        _expectRun(_signed(2, _executeData(1, calls)), _err(reason));
    }

    function test_cancelLargeSpend() public {
        PolicyCall[] memory calls = _one(_native(PAYEE, 1.5 ether));
        bytes memory unknown = _err(GlauxPqPolicyModule.UnknownSpend.selector);
        ep.run(_signed(1, _proposeData(calls)), 0);
        ep.run(_signed(2, _proposeData(calls)), 0);

        PackedUserOperation memory op = _signed(3, _cancelData(1));
        vm.expectEmit(true, true, false, true, address(core));
        emit LargeSpendCancelled(EPOCH, 1);
        ep.run(op, 0);
        _expectRun(_signed(4, _cancelData(1)), unknown);
        _expectRun(_signed(4, _cancelData(99)), unknown);

        vm.expectEmit(true, true, false, true, address(core));
        emit LargeSpendCancelled(EPOCH, 2);
        _reserve(abi.encodeCall(GlauxPqPolicyModule.cancelLargeSpend, (2)));
        vm.expectRevert(unknown);
        _reserve(abi.encodeCall(GlauxPqPolicyModule.cancelLargeSpend, (2)));

        vm.warp(block.timestamp + DELAY);
        _expectRun(_signed(4, _executeData(1, calls)), unknown);
        _expectRun(_signed(4, _executeData(2, calls)), unknown);
        assertEq(PAYEE.balance, 0);
    }

    function test_emergencyFreezeBlocksSpendsButNotReserve() public {
        PolicyCall[] memory big = _one(_native(PAYEE, 1.5 ether));
        ep.run(_signed(1, _proposeData(big)), 0);
        ep.run(_signed(2, _proposeData(big)), 0);
        uint256 eta = block.timestamp + DELAY;

        PackedUserOperation memory op = _signed(3, _freezeData());
        vm.expectEmit(true, false, false, true, address(core));
        emit FreezeSet(EPOCH, true);
        ep.run(op, 0);
        (,,, bool frozen) = _state();
        assertTrue(frozen);

        vm.warp(eta);
        bytes memory blocked = _err(GlauxPqPolicyModule.Frozen.selector);
        _expectValidate(_op(4, _spendData(_one(_native(PAYEE, 1)))), blocked);
        _expectValidate(_op(4, _proposeData(big)), blocked);
        _expectValidate(_op(4, _executeData(1, big)), blocked);

        _expectValidate(_signed(4, _freezeData()), blocked);
        ep.run(_signed(5, _cancelData(2)), 0);
        (bytes32 queued,) = _largeSpend(2);
        assertEq(queued, bytes32(0));

        // The reserve spends above every cap while frozen: the policy is not on its route.
        core.reserveCall(PAYEE_TWO, 3 ether, "");
        assertEq(PAYEE_TWO.balance, 3 ether);

        vm.expectEmit(true, false, false, true, address(core));
        emit FreezeSet(EPOCH, false);
        _reserve(abi.encodeCall(GlauxPqPolicyModule.unfreeze, ()));
        ep.run(_signed(6, _executeData(1, big)), 0);
        assertEq(PAYEE.balance, 1.5 ether);

        _reserve(abi.encodeCall(GlauxPqPolicyModule.emergencyFreeze, ()));
        (,,, frozen) = _state();
        assertTrue(frozen, "reserve freeze");
    }

    function test_freezeBetweenValidationAndExecution() public {
        this.frozenProbe(_signedSpend(1, _one(_native(PAYEE, 1))));
        assertEq(PAYEE.balance, 0);
    }

    /// @dev One external call, so the ticket survives `isolate = true`.
    function frozenProbe(PackedUserOperation memory op) external {
        require(msg.sender == address(this), "self only");
        vm.prank(G.ENTRYPOINT);
        assertEq(GlauxPqPolicyModule(address(core)).validateUserOp(op, bytes32(0), 0), _accepted());
        _reserve(abi.encodeCall(GlauxPqPolicyModule.emergencyFreeze, ()));
        vm.prank(G.ENTRYPOINT);
        (bool ok, bytes memory ret) =
            address(core).call(abi.encodeCall(GlauxPqPolicyModule.executeUserOp, (op, bytes32(0))));
        assertFalse(ok, "frozen at execution");
        assertEq(ret, _err(GlauxPqPolicyModule.Frozen.selector));
    }

    /// @dev Models the reserve's SEL_PQ_MODULE: the module record moves to the next epoch.
    function test_moduleEpochBumpDropsKeyQueueWindowsAndFreeze() public {
        ep.run(_signedSpend(1, _one(_transfer(PAYEE, 100))), 0);
        PolicyCall[] memory big = _one(_native(PAYEE, 1.5 ether));
        ep.run(_signed(2, _proposeData(big)), 0);
        PackedUserOperation memory stale = _signedSpend(3, _one(_transfer(PAYEE, 100)));
        ep.run(_signed(3, _freezeData()), 0);

        core.configure(address(policy), EPOCH + 1, G.ANCHORED | G.MODE_PQ);
        (uint32 epoch, uint64 generation, bytes32 authority, bool frozen) = _state();
        assertEq(epoch, EPOCH + 1);
        assertEq(generation, 0);
        assertEq(authority, bytes32(0));
        assertFalse(frozen, "freeze dropped");
        _expectValidate(stale, _err(GlauxPqPolicyModule.NotConfigured.selector));

        _setAuthority(AUTH);
        assertEq(ep.validate(stale, 0), 1, "an operation signed under the old epoch");
        (bytes32 queued, uint256 eta) = _largeSpend(2);
        assertEq(queued, bytes32(0), "queue dropped");
        assertEq(eta, 0);

        // Same second as the epoch-1 spend that filled the PAYEE row: the new epoch has fresh windows.
        ep.run(_signedSpend(4, _one(_transfer(PAYEE, 100))), 0);
        assertEq(token.balanceOf(PAYEE), 200, "fresh windows under the new epoch");

        vm.warp(block.timestamp + DELAY);
        _expectRun(_signed(5, _executeData(2, big)), _err(GlauxPqPolicyModule.UnknownSpend.selector));

        // The reserve route is independent of the module record.
        core.configure(address(token), EPOCH + 2, G.ANCHORED | G.MODE_PQ);
        core.reserveCall(PAYEE_TWO, 3 ether, "");
        assertEq(PAYEE_TWO.balance, 3 ether);
    }

    function test_authorityRotationDropsQueueAndTicketsButKeepsFreeze() public {
        PolicyCall[] memory big = _one(_native(PAYEE, 1.5 ether));
        ep.run(_signed(1, _proposeData(big)), 0);
        PackedUserOperation memory stale = _signedSpend(2, _one(_native(PAYEE, 1)));

        _setAuthority(AUTH_TWO);
        signingKey = AUTH_TWO;
        assertEq(ep.validate(stale, 0), 1, "an operation of the old generation");
        (bytes32 queued,) = _largeSpend(1);
        assertEq(queued, bytes32(0), "queue dropped");
        vm.warp(block.timestamp + DELAY);
        _expectRun(_signed(2, _executeData(1, big)), _err(GlauxPqPolicyModule.UnknownSpend.selector));
        ep.run(_signedSpend(2, _one(_native(PAYEE, 1))), 0);

        ep.run(_signed(3, _freezeData()), 0);
        _setAuthority(AUTH);
        (,,, bool frozen) = _state();
        assertTrue(frozen, "a new key does not lift a freeze");
    }
}

// ================================================================================================== account

/// @notice The policy module behind a real frozen clone in PQ mode and the real EntryPoint v0.7 runtime. The
/// reserve installs the operating key and freezes through real SEL_PQ_SPEND self-calls, spends past the freeze,
/// and bumps the module epoch through a real SEL_PQ_MODULE. Each SLH-DSA verdict of the reserve is a declared test
/// double for one exact (key, digest) input.
contract GlauxPqPolicyModuleAccountTest is UpgradedKit {
    bytes4 private constant VERIFY_PURE = bytes4(keccak256("verifyPure(bytes,bytes,bytes,bytes)"));
    bytes32 private constant PQ_SPEND_TYPEHASH =
        keccak256("GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
    uint32 private constant RESERVE_EPOCH = 1;
    address private constant POLICY_PAYEE = address(0x1001);
    bytes32 private constant POLICY_AUTH = keccak256("glaux.test.pqPolicy.authority");
    bytes32 private constant POLICY_OPENING = keccak256("glaux.test.pqPolicy.opening");
    string private constant POLICY_FILE = "GlauxPqPolicyModule.t.sol:";

    PolicyProdVerifier private policyVerifier;
    GlauxPqPolicyModule private policyModule;
    GlauxPqPolicyModule private policyModuleNext;

    function setUp() public override {
        super.setUp();
        policyVerifier = PolicyProdVerifier(vm.deployCode(string.concat(POLICY_FILE, "PolicyProdVerifier")));
        PolicyRule[] memory rules = new PolicyRule[](2);
        rules[0] = PolicyRule(address(0), address(0), 1 ether);
        rules[1] = PolicyRule(address(0), POLICY_PAYEE, 1 ether);
        bytes memory args = abi.encode(PolicyConfig(address(policyVerifier), 1 ether, 8 ether, 1 days, 1 days), rules);
        policyModule = GlauxPqPolicyModule(vm.deployCode("GlauxPqPolicyModule.sol:GlauxPqPolicyModule", args));
        policyModuleNext = GlauxPqPolicyModule(vm.deployCode("GlauxPqPolicyModule.sol:GlauxPqPolicyModule", args));
    }

    function test_reserveRoutesFreezeBypassAndModuleEpochBump() public {
        (address account, EPqOpening memory reserve) = _polAccount();
        uint256 paid = POLICY_PAYEE.balance;

        bytes memory install = abi.encodeCall(GlauxPqPolicyModule.setAuthority, (POLICY_AUTH));
        _reserveSpend(account, reserve, _selfCall(account, install));
        (uint32 epoch, uint64 generation, bytes32 authority, bool frozen) = GlauxPqPolicyModule(account).policyState();
        assertEq(epoch, 1);
        assertEq(generation, 1);
        assertEq(authority, POLICY_AUTH);
        assertFalse(frozen);

        // A capped spend through the real EntryPoint, leaving the core frame intact.
        bytes32 frame = _coreFrame(account);
        (bool ok, bytes memory ret) = flowHandleOps(_polOp(account, 0.25 ether));
        assertTrue(ok, "handleOps");
        assertEq(POLICY_PAYEE.balance, paid + 0.25 ether, "policy spend");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(account, 0), 1);
        assertEq(_coreFrame(account), frame, "core frame after a policy operation");

        // Reserve freeze: the next policy operation fails validation.
        _reserveSpend(account, reserve, _selfCall(account, abi.encodeCall(GlauxPqPolicyModule.emergencyFreeze, ())));
        (,,, frozen) = GlauxPqPolicyModule(account).policyState();
        assertTrue(frozen);
        (ok, ret) = flowHandleOps(_polOp(account, 0.25 ether));
        assertFalse(ok, "frozen operation accepted");
        assertEq(ret, _polRejected(GlauxPqPolicyModule.Frozen.selector));

        // The reserve spends above the cap while frozen.
        _reserveSpend(account, reserve, ECall(POLICY_PAYEE, 2 ether, 50_000, ""));
        assertEq(POLICY_PAYEE.balance, paid + 2.25 ether, "reserve spend past the freeze");

        // SEL_PQ_MODULE to the next epoch drops the key and the freeze.
        _polModuleSwap(account, reserve, address(policyModuleNext), 2);
        assertEq(moduleEpochOf(account), 2);
        (epoch, generation, authority, frozen) = GlauxPqPolicyModule(account).policyState();
        assertEq(epoch, 2);
        assertEq(generation, 0);
        assertEq(authority, bytes32(0));
        assertFalse(frozen);
        (ok, ret) = flowHandleOps(_polOp(account, 0.25 ether));
        assertFalse(ok, "operation without a key accepted");
        assertEq(ret, _polRejected(GlauxPqPolicyModule.NotConfigured.selector));

        // The reserve route stays open after the swap.
        _reserveSpend(account, reserve, ECall(POLICY_PAYEE, 1 ether, 50_000, ""));
        assertEq(POLICY_PAYEE.balance, paid + 3.25 ether);
    }

    function test_entryPointEnforcesQueuedPolicyBounds() public {
        (address account, EPqOpening memory reserve) = _polAccount();
        _reserveSpend(
            account, reserve, _selfCall(account, abi.encodeCall(GlauxPqPolicyModule.setAuthority, (POLICY_AUTH)))
        );
        PolicyCall[] memory calls = _policyCalls(2 ether);
        AAUserOp memory op = _polOp(account, 2 ether);
        op.gasFees = bytes32(uint256(1 gwei));
        op.callData = abi.encodePacked(
            GlauxPqPolicyModule.executeUserOp.selector, abi.encodeCall(IGlauxPqPolicyActions.proposeLargeSpend, (calls))
        );
        _signPolOp(op);
        (bool ok, bytes memory reason) = flowHandleOps(op);
        assertTrue(ok);
        (, uint256 eta) = GlauxPqPolicyModule(account).largeSpend(0);
        assertEq(eta, block.timestamp + 1 days);

        op.nonce = 1;
        op.callData = abi.encodePacked(
            GlauxPqPolicyModule.executeUserOp.selector,
            abi.encodeCall(IGlauxPqPolicyActions.executeLargeSpend, (0, calls))
        );
        _signPolOp(op, uint48(eta + 2 days));
        bytes memory timeError = abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due");
        vm.warp(eta - 1);
        (ok, reason) = flowHandleOps(op);
        assertFalse(ok);
        assertEq(reason, timeError);
        uint256 snapshot = vm.snapshotState();
        vm.warp(eta + 1 days + 1);
        (ok, reason) = flowHandleOps(op);
        assertFalse(ok);
        assertEq(reason, timeError);
        assertTrue(vm.revertToStateAndDelete(snapshot));
        vm.warp(eta + 1 days);
        (ok,) = flowHandleOps(op);
        assertTrue(ok);
        assertEq(POLICY_PAYEE.balance, 2 ether);
    }

    function test_sponsoredSpendThroughEntryPoint() public {
        (address account, EPqOpening memory reserve) = _polAccount();
        _reserveSpend(
            account, reserve, _selfCall(account, abi.encodeCall(GlauxPqPolicyModule.setAuthority, (POLICY_AUTH)))
        );
        IEntryPoint entry = IEntryPoint(ENTRYPOINT);
        TestPqPaymaster sponsor = new TestPqPaymaster();
        entry.depositTo{value: 1 ether}(address(sponsor));
        uint256 accountBalance = account.balance;
        uint256 accountDeposit = entry.balanceOf(account);
        AAUserOp memory op = _polOp(account, 0.25 ether);
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(1 gwei));
        op.paymasterAndData = abi.encodePacked(address(sponsor), uint128(50_000), uint128(0), hex"01");
        _signPolOp(op);
        (bool ok,) = flowHandleOps(op);
        assertTrue(ok);
        assertEq(POLICY_PAYEE.balance, 0.25 ether);
        assertEq(account.balance, accountBalance - 0.25 ether);
        assertEq(entry.balanceOf(account), accountDeposit);
        assertLt(entry.balanceOf(address(sponsor)), 1 ether);
    }

    // ------------------------------------------------------------------------------------------ helpers

    function _polAccount() private returns (address account, EPqOpening memory reserve) {
        account = migratedAccount();
        reserve.pqEpoch = RESERVE_EPOCH;
        for (uint8 i; i < 3; ++i) {
            reserve.keyIds[i] = keccak256(abi.encodePacked(_reserveKey(i)));
        }
        vm.store(account, bytes32(PQ_ROOT_SLOT), _root(reserve));
        installModule(account, address(policyModule), 1);
        vm.store(
            account,
            bytes32(G.INIT_POLICY_SLOT),
            keccak256(abi.encode("glaux.module.activation.v1", block.chainid, account, POLICY_OPENING))
        );
        GlauxPqPolicyModule(account).activate(POLICY_OPENING);
    }

    function _policyCalls(uint256 amount) private pure returns (PolicyCall[] memory calls) {
        calls = new PolicyCall[](1);
        calls[0] = PolicyCall(POLICY_PAYEE, amount, "");
    }

    function _polOp(address account, uint256 amount) private view returns (AAUserOp memory op) {
        PolicyCall[] memory calls = _policyCalls(amount);
        op.sender = account;
        op.nonce = IEntryPoint(ENTRYPOINT).getNonce(account, 0);
        op.callData = abi.encodePacked(
            GlauxPqPolicyModule.executeUserOp.selector, abi.encodeCall(IGlauxPqPolicyActions.spend, (calls))
        );
        op.accountGasLimits = bytes32((uint256(1_000_000) << 128) | 1_000_000);
        _signPolOp(op);
    }

    function _signPolOp(AAUserOp memory op) private view {
        _signPolOp(op, uint48(block.timestamp + 1 days));
    }

    function _signPolOp(AAUserOp memory op, uint48 validUntil) private view {
        bytes32 digest = GlauxPqPolicyModule(op.sender)
            .operationDigest(
                op.nonce,
                op.callData,
                op.accountGasLimits,
                op.preVerificationGas,
                op.gasFees,
                op.paymasterAndData,
                validUntil
            );
        op.signature = abi.encodePacked(validUntil, policyVerifier.proofFor(digest, POLICY_AUTH));
    }

    function _selfCall(address account, bytes memory data) private pure returns (ECall memory) {
        return ECall(account, 0, 300_000, data);
    }

    function _polRejected(bytes4 reason) private pure returns (bytes memory) {
        return abi.encodeWithSignature(
            "FailedOpWithRevert(uint256,string,bytes)", 0, "AA23 reverted", abi.encodeWithSelector(reason)
        );
    }

    function _coreFrame(address account) private view returns (bytes32) {
        Photo memory p = photo(account);
        return keccak256(abi.encode(p.slots, p.pqScheme, p.pqSchemeHash, p.published, p.initPolicy));
    }

    function _reserveSpend(address account, EPqOpening memory reserve, ECall memory c) private {
        ECall[] memory cs = new ECall[](1);
        cs[0] = c;
        uint64 nonce = _nativeNonce(account);
        uint40 validUntil = uint40(block.timestamp + 1 days);
        bytes32 digest = wrapFor(
            account,
            keccak256(
                abi.encode(PQ_SPEND_TYPEHASH, _root(reserve), block.chainid, nonce, validUntil, GlauxRef.callsHash(cs))
            )
        );
        bytes memory wire =
            GlauxEncoder.opPqSpend(validUntil, reserve, _reserveSig(0, digest), _reserveSig(2, digest), cs);
        callOkValue(account, 0, wire);
        assertEq(_nativeNonce(account), nonce + 1, "reserve spend nonce");
    }

    function _polModuleSwap(address account, EPqOpening memory reserve, address module, uint32 nextEpoch) private {
        bytes32 codeHash = module.codehash;
        bytes32 opening = keccak256(abi.encode(POLICY_OPENING, nextEpoch));
        bytes32 initPolicy = keccak256(abi.encode("glaux.module.activation.v1", block.chainid, account, opening));
        bytes32 digest = wrapFor(
            account, keccak256(abi.encode(G.PQMODULE_TYPEHASH, _root(reserve), nextEpoch, module, codeHash, initPolicy))
        );
        bytes memory wire = GlauxEncoder.opPqModule(
            reserve, module, codeHash, initPolicy, _reserveSig(0, digest), _reserveSig(2, digest)
        );
        callOkValue(account, 0, wire);
        GlauxPqPolicyModule(account).activate(opening);
    }

    function _reserveSig(uint8 index, bytes32 digest) private returns (EPqSig memory sig) {
        sig = EPqSig(index, _reserveKey(index), new bytes(GlauxEncoder.SLH_SIG_BYTES));
        bytes memory input =
            abi.encodeWithSelector(VERIFY_PURE, abi.encodePacked(sig.pk), bytes(""), abi.encodePacked(digest), sig.sig);
        vm.mockCall(SLH_VERIFIER_ADDR, input, abi.encode(uint256(1)));
    }

    function _reserveKey(uint8 index) private pure returns (bytes32) {
        return keccak256(abi.encode("glaux.test.pqPolicy.reserve", index));
    }

    function _root(EPqOpening memory reserve) private pure returns (bytes32) {
        return GlauxRef.pqRoot(reserve.pqEpoch, reserve.keyIds);
    }

    function _nativeNonce(address account) private view returns (uint64) {
        return uint64(stateOf(account) & (2 ** 40 - 1));
    }
}
