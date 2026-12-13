// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxAccount} from "../../src/GlauxAccount.sol";
import {
    Execution,
    IERC7579Account,
    IHook,
    IModule,
    IUserOpExecution,
    IValidator
} from "../../src/interfaces/IERC7579Account.sol";
import {
    IGlauxInstallContext,
    IGlauxNamespaceAware,
    IGlauxValidatorContext
} from "../../src/interfaces/IGlauxNamespaceAware.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {Glaux7579Adapter, GlauxExecution} from "../../src/modules/Glaux7579Adapter.sol";
import {CoreTestBase} from "../GlauxV060Core.t.sol";

/// @dev The one-of-one EOA case of the OwnableValidator pattern.
contract OwnableValidatorReference is IValidator {
    error InvalidOwnerConfig();

    bytes4 internal constant VALID = 0x1626ba7e;
    bytes4 internal constant INVALID = 0xffffffff;
    uint256 private constant MAX_LOW_S = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    mapping(address account => address owner) public ownerOf;

    function isModuleType(uint256 typeId) external pure returns (bool) {
        return typeId == 1;
    }

    function onInstall(bytes calldata data) external payable virtual {
        if (ownerOf[msg.sender] != address(0)) revert InvalidOwnerConfig();
        ownerOf[msg.sender] = _decodeOwner(data);
    }

    function onUninstall(bytes calldata) external payable virtual {
        delete ownerOf[msg.sender];
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 hash) external view returns (uint256) {
        if (op.sender != msg.sender) return 1;
        bytes32 digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", hash));
        return _validSignature(digest, op.signature) ? 0 : 1;
    }

    function isValidSignatureWithSender(address, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        return _validSignature(hash, signature) ? VALID : INVALID;
    }

    function _decodeOwner(bytes calldata data) internal pure returns (address) {
        (uint256 threshold, address[] memory owners) = abi.decode(data, (uint256, address[]));
        if (threshold != 1 || owners.length != 1 || owners[0] == address(0)) revert InvalidOwnerConfig();
        return owners[0];
    }

    function _validSignature(bytes32 digest, bytes calldata signature) internal view virtual returns (bool) {
        return _signedBy(ownerOf[msg.sender], digest, signature);
    }

    function _signedBy(address owner, bytes32 digest, bytes calldata sig) internal pure returns (bool) {
        if (owner == address(0) || sig.length != 65) return false;
        bytes32 r = bytes32(sig[:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        return uint256(s) <= MAX_LOW_S && ecrecover(digest, v, r, s) == owner;
    }
}

/// @dev The same ECDSA check with authorization scoped to a Glaux installation.
contract NamespaceAwareValidatorReference is OwnableValidatorReference, IGlauxNamespaceAware {
    struct Context {
        bytes32 namespace;
        uint64 generation;
    }

    mapping(address account => mapping(bytes32 namespace => mapping(uint64 generation => address owner))) public
        scopedOwner;
    mapping(address account => Context) private installedContext;

    function supportsGlauxNamespace() external pure returns (bool) {
        return true;
    }

    function onInstall(bytes calldata data) external payable override {
        (address adapter,, bytes32 codeHash) = GlauxAccount(payable(msg.sender)).module();
        if (adapter.codehash != codeHash) revert InvalidOwnerConfig();
        (bytes32 namespace, uint64 generation) = IGlauxInstallContext(adapter).installContext(msg.sender, address(this));
        if (generation == 0 || scopedOwner[msg.sender][namespace][generation] != address(0)) {
            revert InvalidOwnerConfig();
        }
        scopedOwner[msg.sender][namespace][generation] = _decodeOwner(data);
        installedContext[msg.sender] = Context(namespace, generation);
    }

    function onUninstall(bytes calldata) external payable override {
        Context memory context = installedContext[msg.sender];
        delete scopedOwner[msg.sender][context.namespace][context.generation];
        delete installedContext[msg.sender];
    }

    function contextDigest(address account, bytes32 namespace, uint64 generation, bytes32 digest)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(block.chainid, account, address(this), namespace, generation, digest));
    }

    function _validSignature(bytes32 digest, bytes calldata signature) internal view override returns (bool) {
        (bytes32 namespace, uint64 generation) = IGlauxValidatorContext(msg.sender).validatorContext(address(this));
        return _signedBy(
            scopedOwner[msg.sender][namespace][generation],
            contextDigest(msg.sender, namespace, generation, digest),
            signature
        );
    }
}

/// @dev The single-owner case of the OwnableExecutor pattern.
contract OwnableExecutorReference is IModule {
    error UnauthorizedOwner();
    error InvalidOwnerConfig();

    mapping(address account => address owner) public ownerOf;

    function isModuleType(uint256 typeId) external pure returns (bool) {
        return typeId == 2;
    }

    function onInstall(bytes calldata data) external payable {
        address owner = address(bytes20(data[:20]));
        if (owner == address(0) || ownerOf[msg.sender] != address(0)) revert InvalidOwnerConfig();
        ownerOf[msg.sender] = owner;
    }

    function onUninstall(bytes calldata) external payable {
        delete ownerOf[msg.sender];
    }

    function executeOnOwnedAccount(address account, bytes calldata data) external payable {
        _execute(account, bytes32(0), data);
    }

    function executeBatchOnOwnedAccount(address account, bytes calldata data) external payable {
        _execute(account, bytes32(bytes1(0x01)), data);
    }

    function _execute(address account, bytes32 mode, bytes calldata data) private {
        if (ownerOf[account] != msg.sender) revert UnauthorizedOwner();
        IERC7579Account(account).executeFromExecutor{value: msg.value}(mode, data);
    }
}

/// @dev A ColdStorage-style execution policy with target filtering and a post-execution ETH reserve.
contract ColdStoragePolicyReference is IHook {
    struct Policy {
        address blockedTarget;
        uint256 minimumBalance;
        bool rejectUninstall;
    }

    struct Checks {
        uint256 preCalls;
        uint256 postCalls;
        address sender;
        uint256 value;
        bytes32 dataHash;
        uint256 balanceBefore;
        uint256 balanceAfter;
    }

    error BlockedTarget(address target);
    error ReserveTooLow(uint256 balance, uint256 minimumBalance);
    error UninstallRejected();
    error UnsupportedExecution();

    mapping(address account => Policy) public policyOf;
    mapping(address account => Checks) private observations;

    function isModuleType(uint256 typeId) external pure returns (bool) {
        return typeId == 4;
    }

    function onInstall(bytes calldata data) external payable {
        policyOf[msg.sender] = abi.decode(data, (Policy));
    }

    function onUninstall(bytes calldata) external payable {
        if (policyOf[msg.sender].rejectUninstall) revert UninstallRejected();
        delete policyOf[msg.sender];
    }

    function checksOf(address account) external view returns (Checks memory) {
        return observations[account];
    }

    function preCheck(address sender, uint256 value, bytes calldata data) external returns (bytes memory) {
        bytes4 selector = bytes4(data);
        if (selector != IERC7579Account.execute.selector && selector != IERC7579Account.executeFromExecutor.selector) {
            revert UnsupportedExecution();
        }
        (bytes32 mode, bytes memory execution) = abi.decode(data[4:], (bytes32, bytes));
        Checks storage observed = observations[msg.sender];
        ++observed.preCalls;
        observed.sender = sender;
        observed.value = value;
        observed.dataHash = keccak256(data);
        observed.balanceBefore = msg.sender.balance;

        Policy storage policy = policyOf[msg.sender];
        address blocked = policy.blockedTarget;
        if (mode[0] == 0) {
            if (address(bytes20(execution)) == blocked) revert BlockedTarget(blocked);
        } else {
            Execution[] memory calls = abi.decode(execution, (Execution[]));
            for (uint256 i; i < calls.length; ++i) {
                if (calls[i].target == blocked) revert BlockedTarget(blocked);
            }
        }
        return abi.encode(policy.minimumBalance);
    }

    function postCheck(bytes calldata hookData) external {
        uint256 minimumBalance = abi.decode(hookData, (uint256));
        Checks storage observed = observations[msg.sender];
        ++observed.postCalls;
        uint256 balance = msg.sender.balance;
        observed.balanceAfter = balance;
        if (balance < minimumBalance) revert ReserveTooLow(balance, minimumBalance);
    }
}

contract InteropTarget {
    uint256 public calls;
    address public lastCaller;
    uint256 public lastValue;
    uint256 public total;

    function record(uint256 amount) external payable {
        ++calls;
        lastCaller = msg.sender;
        lastValue = msg.value;
        total += amount;
    }
}

/// @dev Calls the account from the pinned EntryPoint address within one transaction.
contract InteropEntryPoint {
    error ValidationFailed(uint256 result);

    function run(PackedUserOperation calldata op, bytes32 hash) public {
        uint256 result = GlauxAccount(payable(op.sender)).validateUserOp(op, hash, 0);
        if (result != 0) revert ValidationFailed(result);
        IUserOpExecution(op.sender).executeUserOp(op, hash);
    }

    function runAndReplay(PackedUserOperation calldata op, bytes32 hash) external returns (bool, bytes memory) {
        run(op, hash);
        return op.sender.call(abi.encodeCall(IUserOpExecution.executeUserOp, (op, hash)));
    }
}

abstract contract ThirdPartyInteropFixture is CoreTestBase {
    bytes32 internal constant SINGLE = bytes32(0);
    bytes32 internal constant BATCH = bytes32(bytes1(0x01));
    uint256 internal constant OWNER_KEY = 11;
    uint256 internal constant OTHER_KEY = 12;
    bytes4 internal constant VALID = 0x1626ba7e;
    bytes4 internal constant INVALID = 0xffffffff;

    GlauxAccount internal cloneAccount;
    IERC7579Account internal account;
    Glaux7579Adapter internal adapter;
    InteropTarget internal target;
    address internal owner;

    bytes32[4] private rootKeyHashes;
    bytes32 private configSalt;

    function setUp() public virtual override {
        super.setUp();
        cloneAccount = GlauxAccount(payable(_birth()));
        account = IERC7579Account(address(cloneAccount));
        adapter = Glaux7579Adapter(payable(vm.deployCode("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(C))));
        target = new InteropTarget();
        owner = vm.addr(OWNER_KEY);
        vm.deal(address(account), 10 ether);
        vm.deal(owner, 1 ether);
        vm.etch(G.ENTRYPOINT, vm.getDeployedCode("ThirdPartyInterop.t.sol:InteropEntryPoint"));
        _setAdapter();
    }

    function _birth() private returns (address predicted) {
        for (uint8 i; i < 3; ++i) {
            rootKeyHashes[i] = keccak256(_rootKey(i));
        }
        bytes32 commitment = GlauxCommit.commitC(3, rootKeyHashes, GlauxCommit.commitX(0, 0));
        predicted = vm.computeCreate2Address(commitment, GlauxAccount(payable(IMPL)).initHash(), G.NICK);
        bytes memory body =
            abi.encodePacked(uint8(3), rootKeyHashes[0], rootKeyHashes[1], rootKeyHashes[2], uint32(0), new bytes(160));
        for (uint8 i; i < 3; ++i) {
            bytes32 proof = GlauxDigest.birthStructHash(commitment, i, rootKeyHashes[i]);
            body = bytes.concat(body, _rootKey(i), _rootVote(predicted, i, proof));
        }
        assertEq(
            abi.decode(invoke(ENTRY, abi.encodePacked(commitment, uint16(body.length), body)), (address)), predicted
        );
        assertTrue(GlauxAccount(payable(predicted)).state() & G.ANCHORED != 0);
    }

    // Both initial opt-in and namespace changes go through the checked, signed CONFIG path.
    function _setAdapter() internal {
        uint16 next = uint16(GlauxState.updateNonceOf(cloneAccount.state())) + 1;
        bytes32 salt = keccak256(abi.encode("configuration", next));
        bytes32 policy = keccak256("interop policy");
        bytes memory votes;
        for (uint8 i; i < 2; ++i) {
            bytes32 vote = keccak256(
                abi.encode(
                    G.MODULE_CONFIG_VOTE_TYPEHASH,
                    next,
                    address(adapter),
                    address(adapter).codehash,
                    policy,
                    salt,
                    i,
                    rootKeyHashes[i]
                )
            );
            votes = bytes.concat(votes, _rootVote(address(account), i, vote));
        }
        invoke(
            address(account),
            bytes.concat(
                G.SEL_CONFIG,
                _opening(),
                votes,
                abi.encodePacked(
                    G.OP_SET_MODULE, uint8(0), bytes32(0), configSalt, salt, adapter, address(adapter).codehash, policy
                )
            )
        );
        configSalt = salt;
        moduleRecord(address(account), address(adapter), next, address(adapter).codehash, policy);
    }

    function _rootCall(bytes memory data) internal {
        invoke(address(account), _rootPayload(data));
    }

    function _rootPayload(bytes memory data) internal view returns (bytes memory) {
        uint32 gasLimit = 1_000_000;
        uint40 expiry = type(uint40).max;
        uint64 nonce = uint64(GlauxState.nonceOf(cloneAccount.state()));
        bytes32 callHash =
            keccak256(abi.encode(G.CALL_TYPEHASH, address(account), uint256(0), gasLimit, keccak256(data)));
        bytes32 callsHash = keccak256(abi.encodePacked(callHash));
        bytes memory votes;
        for (uint8 i; i < 2; ++i) {
            bytes32 vote = GlauxDigest.spendVoteStructHash(block.chainid, nonce, expiry, callsHash, i, rootKeyHashes[i]);
            votes = bytes.concat(votes, _rootVote(address(account), i, vote));
        }
        bytes memory calls = abi.encodePacked(uint8(1), address(account), uint8(0), gasLimit, uint24(data.length), data);
        return abi.encodePacked(G.SEL_SPEND, expiry, _opening(), votes, calls);
    }

    function _rootKey(uint8 index) private pure returns (bytes memory) {
        return abi.encodePacked(G.KIND_SECP256K1_EIP712, vm.addr(uint256(index) + 1));
    }

    function _rootVote(address accountAddress, uint8 index, bytes32 vote) private pure returns (bytes memory) {
        (bytes32 r, bytes32 vs) =
            vm.signCompact(uint256(index) + 1, GlauxDigest.eip712TypedDigestFor(accountAddress, vote));
        return abi.encodePacked(r, vs);
    }

    function _opening() private view returns (bytes memory) {
        // Three seats, revealing seats 0 and 1, with no PQ reserve.
        return
            abi.encodePacked(uint8(4), _rootKey(0), _rootKey(1), rootKeyHashes[2], GlauxCommit.commitX(0, configSalt));
    }

    function _install(uint256 typeId, address module, bytes memory data) internal {
        _rootCall(abi.encodeCall(IERC7579Account.installModule, (typeId, module, data)));
    }

    function _uninstall(uint256 typeId, address module) internal {
        _rootCall(abi.encodeCall(IERC7579Account.uninstallModule, (typeId, module, bytes(""))));
    }

    function _single(address recipient, uint256 value, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodePacked(recipient, value, abi.encodeCall(InteropTarget.record, (amount)));
    }

    function _twoCalls(address second, uint256 value) internal view returns (bytes memory) {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(target), 1 wei, abi.encodeCall(InteropTarget.record, (2)));
        calls[1] = Execution(second, value, abi.encodeCall(InteropTarget.record, (3)));
        return abi.encode(calls);
    }
}

abstract contract ThirdPartyValidatorFixture is ThirdPartyInteropFixture {
    bytes32 internal constant MESSAGE = keccak256("module interoperability");

    function _owners(address signer) internal pure returns (bytes memory) {
        address[] memory owners = new address[](1);
        owners[0] = signer;
        return abi.encode(uint256(1), owners);
    }

    function _context(address module) internal view returns (bytes32, uint64) {
        return IGlauxValidatorContext(address(account)).validatorContext(module);
    }

    function _operation(address module) internal view returns (PackedUserOperation memory op) {
        op.sender = address(account);
        op.nonce = (uint256(uint160(module)) << 96) | 7;
        op.callData = abi.encodePacked(
            IUserOpExecution.executeUserOp.selector,
            abi.encodeCall(IERC7579Account.execute, (SINGLE, _single(address(target), 1 wei, 1)))
        );
    }

    function _hash(PackedUserOperation memory op) internal view returns (bytes32) {
        bytes32 packedHash = keccak256(
            abi.encode(
                op.sender,
                op.nonce,
                keccak256(op.initCode),
                keccak256(op.callData),
                op.accountGasLimits,
                op.preVerificationGas,
                op.gasFees,
                keccak256(op.paymasterAndData)
            )
        );
        return keccak256(abi.encode(packedHash, G.ENTRYPOINT, block.chainid));
    }

    function _validate(PackedUserOperation memory op) internal returns (uint256) {
        bytes32 hash = _hash(op);
        vm.prank(G.ENTRYPOINT);
        return cloneAccount.validateUserOp(op, hash, 0);
    }

    function _erc1271(address module, bytes memory signature) internal returns (bytes4) {
        return cloneAccount.isValidSignature(MESSAGE, abi.encodePacked(module, signature));
    }

    function _envelope(address module, bytes32 namespace, uint64 generation, bytes memory signature)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(module, namespace, generation, signature);
    }

    function _sign(uint256 signer, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signer, digest);
        return abi.encodePacked(r, s, v);
    }

    function _personal(bytes32 hash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", hash));
    }
}

abstract contract ThirdPartyGenericValidatorFixture is ThirdPartyValidatorFixture {
    OwnableValidatorReference internal validator;

    function setUp() public override {
        super.setUp();
        validator = OwnableValidatorReference(vm.deployCode("ThirdPartyInterop.t.sol:OwnableValidatorReference"));
        _install(1, address(validator), _owners(owner));
    }
}

contract ThirdPartyGenericValidatorInteropTest is ThirdPartyGenericValidatorFixture {
    function testGenericOwnerValidatesExecutesAndSignsMessages() public {
        assertTrue(account.isModuleInstalled(1, address(validator), ""));
        assertEq(validator.ownerOf(address(account)), owner);
        (bytes32 namespace, uint64 generation) = _context(address(validator));
        assertEq(generation, 1);

        PackedUserOperation memory op = _operation(address(validator));
        bytes32 hash = _hash(op);
        op.signature = _envelope(address(validator), namespace, generation, _sign(OWNER_KEY, _personal(hash)));
        (bool replayed, bytes memory reason) = InteropEntryPoint(G.ENTRYPOINT).runAndReplay(op, hash);
        assertFalse(replayed);
        assertEq(reason, abi.encodeWithSelector(Glaux7579Adapter.InvalidTicket.selector));
        assertEq(target.calls(), 1);
        assertEq(target.lastCaller(), address(account));
        assertEq(target.lastValue(), 1 wei);

        bytes memory innerSig = _sign(OWNER_KEY, MESSAGE);
        assertEq(_erc1271(address(validator), innerSig), VALID);
        assertEq(
            cloneAccount.isValidSignature(MESSAGE, _envelope(address(validator), namespace, generation, innerSig)),
            INVALID
        );
    }

    function testGenericRejectsWrongSignerAndMalformedSignature() public {
        (bytes32 namespace, uint64 generation) = _context(address(validator));
        PackedUserOperation memory op = _operation(address(validator));
        bytes32 hash = _hash(op);
        op.signature = _envelope(address(validator), namespace, generation, _sign(OTHER_KEY, _personal(hash)));
        assertEq(_validate(op), 1);
        op.signature = _envelope(address(validator), namespace, generation, hex"0102");
        assertEq(_validate(op), 1);
        op.signature = abi.encodePacked(address(validator), namespace);
        assertEq(_validate(op), 1);
        assertEq(_erc1271(address(validator), _sign(OTHER_KEY, MESSAGE)), INVALID);
        assertEq(_erc1271(address(validator), hex"0102"), INVALID);
    }

    function testGenericRejectsWrongNamespaceAndUpperNonceBits() public {
        (bytes32 namespace, uint64 generation) = _context(address(validator));
        PackedUserOperation memory op = _operation(address(validator));
        bytes memory innerSig = _sign(OWNER_KEY, _personal(_hash(op)));
        op.signature = _envelope(address(validator), namespace, generation, innerSig);
        assertEq(_validate(op), 0);
        op.signature = _envelope(address(validator), namespace ^ bytes32(uint256(1)), generation, innerSig);
        assertEq(_validate(op), 1);

        // Bits 64..95 are free key space, so only the validator address field is constrained.
        op.nonce ^= uint256(1) << 64;
        op.signature = _envelope(address(validator), namespace, generation, _sign(OWNER_KEY, _personal(_hash(op))));
        assertEq(_validate(op), 0);

        op.nonce ^= uint256(1) << 96;
        // Sign the changed operation so the nonce binding is the only failing check.
        op.signature = _envelope(address(validator), namespace, generation, _sign(OWNER_KEY, _personal(_hash(op))));
        assertEq(_validate(op), 1);
    }
}

contract ThirdPartyGenericValidatorLifecycleTest is ThirdPartyGenericValidatorFixture {
    function testGenericUninstallImmediatelyRevokesUserOpAndERC1271() public {
        (bytes32 namespace, uint64 generation) = _context(address(validator));
        PackedUserOperation memory op = _operation(address(validator));
        op.signature = _envelope(address(validator), namespace, generation, _sign(OWNER_KEY, _personal(_hash(op))));
        bytes memory messageSig = _sign(OWNER_KEY, MESSAGE);
        assertEq(_validate(op), 0);
        assertEq(_erc1271(address(validator), messageSig), VALID);

        _uninstall(1, address(validator));
        assertFalse(account.isModuleInstalled(1, address(validator), ""));
        assertEq(validator.ownerOf(address(account)), address(0));
        assertEq(_validate(op), 1);
        assertEq(_erc1271(address(validator), messageSig), INVALID);
        _rejectGenericReinstall();
    }

    function testForcedValidatorUninstallRevokesDespiteRetainedOwner() public {
        (bytes32 namespace, uint64 generation) = _context(address(validator));
        PackedUserOperation memory op = _operation(address(validator));
        op.signature = _envelope(address(validator), namespace, generation, _sign(OWNER_KEY, _personal(_hash(op))));
        bytes memory messageSig = _sign(OWNER_KEY, MESSAGE);
        assertEq(_validate(op), 0);
        assertEq(_erc1271(address(validator), messageSig), VALID);

        // Forced removal skips onUninstall, so the external owner record survives.
        vm.expectCall(address(validator), abi.encodeCall(IModule.onUninstall, (bytes(""))), 0);
        _rootCall(abi.encodeCall(Glaux7579Adapter.forceUninstallModule, (1, address(validator), bytes(""))));
        assertFalse(account.isModuleInstalled(1, address(validator), ""));
        assertEq(validator.ownerOf(address(account)), owner, "the external owner is retained");
        assertEq(_validate(op), 1);
        assertEq(_erc1271(address(validator), messageSig), INVALID);
    }

    function testGenericCannotBeReusedAfterSignedNamespaceChange() public {
        (bytes32 namespace, uint64 generation) = _context(address(validator));
        PackedUserOperation memory op = _operation(address(validator));
        op.signature = _envelope(address(validator), namespace, generation, _sign(OWNER_KEY, _personal(_hash(op))));
        assertEq(_validate(op), 0);

        _setAdapter();
        assertFalse(account.isModuleInstalled(1, address(validator), ""));
        assertEq(validator.ownerOf(address(account)), owner, "the old external owner still exists");
        _rejectGenericReinstall();
        assertFalse(account.isModuleInstalled(1, address(validator), ""));
        assertEq(_validate(op), 1);
        assertEq(_erc1271(address(validator), _sign(OWNER_KEY, MESSAGE)), INVALID);
    }

    function _rejectGenericReinstall() private {
        bytes memory input = abi.encodeCall(IERC7579Account.installModule, (1, address(validator), _owners(owner)));
        failed(address(account), _rootPayload(input), Glaux7579Adapter.InvalidModule.selector);
    }
}

contract ThirdPartyNamespaceAwareInteropTest is ThirdPartyValidatorFixture {
    NamespaceAwareValidatorReference private scoped;

    function setUp() public override {
        super.setUp();
        scoped =
            NamespaceAwareValidatorReference(vm.deployCode("ThirdPartyInterop.t.sol:NamespaceAwareValidatorReference"));
        _install(1, address(scoped), _owners(owner));
    }

    function testNamespaceAwareReinstallRejectsStaleGenerationWithSameOwner() public {
        (bytes32 namespace, uint64 first) = _context(address(scoped));
        PackedUserOperation memory op = _operation(address(scoped));
        bytes32 hash = _hash(op);
        bytes memory oldInner =
            _sign(OWNER_KEY, scoped.contextDigest(address(account), namespace, first, _personal(hash)));
        op.signature = _envelope(address(scoped), namespace, first, oldInner);
        assertEq(_validate(op), 0);

        _uninstall(1, address(scoped));
        assertEq(scoped.scopedOwner(address(account), namespace, first), address(0));
        _install(1, address(scoped), _owners(owner));
        (bytes32 liveNamespace, uint64 live) = _context(address(scoped));
        assertEq(liveNamespace, namespace);
        assertEq(live, first + 1);
        assertEq(_validate(op), 1);

        bytes memory freshInner =
            _sign(OWNER_KEY, scoped.contextDigest(address(account), namespace, live, _personal(hash)));
        op.signature = _envelope(address(scoped), namespace, first, freshInner);
        assertEq(_validate(op), 1);
        op.signature = _envelope(address(scoped), namespace, live, oldInner);
        assertEq(_validate(op), 1);
        op.signature = _envelope(address(scoped), namespace, live, freshInner);
        InteropEntryPoint(G.ENTRYPOINT).run(op, hash);
        assertEq(target.calls(), 1);
    }

    function testNamespaceAwareReinstallIsolatesOldAndNewOwners() public {
        (bytes32 oldNamespace, uint64 oldGeneration) = _context(address(scoped));
        PackedUserOperation memory op = _operation(address(scoped));
        bytes32 hash = _hash(op);
        bytes memory oldInner =
            _sign(OWNER_KEY, scoped.contextDigest(address(account), oldNamespace, oldGeneration, _personal(hash)));
        bytes memory oldMessage =
            _sign(OWNER_KEY, scoped.contextDigest(address(account), oldNamespace, oldGeneration, MESSAGE));
        op.signature = _envelope(address(scoped), oldNamespace, oldGeneration, oldInner);
        assertEq(_validate(op), 0);
        assertEq(_erc1271(address(scoped), oldMessage), VALID);

        _setAdapter();
        assertFalse(account.isModuleInstalled(1, address(scoped), ""));
        assertEq(_validate(op), 1);
        _install(1, address(scoped), _owners(vm.addr(OTHER_KEY)));
        assertTrue(account.isModuleInstalled(1, address(scoped), ""));
        (bytes32 namespace, uint64 generation) = _context(address(scoped));
        assertNotEq(namespace, oldNamespace);
        assertEq(generation, oldGeneration);
        assertEq(scoped.scopedOwner(address(account), oldNamespace, oldGeneration), owner);
        assertEq(scoped.scopedOwner(address(account), namespace, generation), vm.addr(OTHER_KEY));
        assertEq(_validate(op), 1);
        assertEq(_erc1271(address(scoped), oldMessage), INVALID);

        bytes32 digest = scoped.contextDigest(address(account), namespace, generation, _personal(hash));
        op.signature = _envelope(address(scoped), namespace, generation, _sign(OWNER_KEY, digest));
        assertEq(_validate(op), 1);
        op.signature = _envelope(address(scoped), namespace, generation, _sign(OTHER_KEY, digest));
        InteropEntryPoint(G.ENTRYPOINT).run(op, hash);
        assertEq(target.calls(), 1);
        assertEq(
            _erc1271(
                address(scoped),
                _sign(OTHER_KEY, scoped.contextDigest(address(account), namespace, generation, MESSAGE))
            ),
            VALID
        );
    }
}

abstract contract ThirdPartyExecutorFixture is ThirdPartyValidatorFixture {
    OwnableExecutorReference internal executor;

    function setUp() public virtual override {
        super.setUp();
        executor = OwnableExecutorReference(vm.deployCode("ThirdPartyInterop.t.sol:OwnableExecutorReference"));
        _install(2, address(executor), abi.encodePacked(owner));
    }
}

contract ThirdPartyExecutorInteropTest is ThirdPartyExecutorFixture {
    function testOwnerExecutesSingleAndBatch() public {
        assertTrue(account.isModuleInstalled(2, address(executor), ""));
        assertEq(executor.ownerOf(address(account)), owner);
        vm.prank(owner);
        executor.executeOnOwnedAccount(address(account), _single(address(target), 2 wei, 1));
        assertEq(target.calls(), 1);
        assertEq(target.lastCaller(), address(account));
        assertEq(target.lastValue(), 2 wei);

        bytes memory batch = _twoCalls(address(target), 3 wei);
        vm.prank(owner);
        executor.executeBatchOnOwnedAccount(address(account), batch);
        assertEq(target.calls(), 3);
        assertEq(target.total(), 6);
        assertEq(address(target).balance, 6 wei);
    }

    function testExecutorRejectsUnauthorizedCallerAndDirectExecution() public {
        bytes memory data = _single(address(target), 0, 1);
        vm.expectRevert(OwnableExecutorReference.UnauthorizedOwner.selector);
        executor.executeOnOwnedAccount(address(account), data);

        vm.prank(owner);
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        account.executeFromExecutor(SINGLE, data);
        assertEq(target.calls(), 0);
    }

    function testExecutorCannotTargetAccountOrLifecycleSelectors() public {
        bytes memory selfCall = _single(address(account), 0, 1);
        vm.prank(owner);
        vm.expectRevert(GlauxExecution.SelfTarget.selector);
        executor.executeOnOwnedAccount(address(account), selfCall);

        bytes[3] memory calls = [
            abi.encodeCall(IModule.onInstall, (abi.encodePacked(owner))),
            abi.encodeCall(IModule.onUninstall, (bytes(""))),
            abi.encodeCall(IGlauxInstallContext.setInstallContext, (address(executor), bytes32(0), uint64(0)))
        ];
        for (uint256 i; i < calls.length; ++i) {
            bytes memory data = abi.encodePacked(address(executor), uint256(0), calls[i]);
            vm.prank(owner);
            vm.expectRevert(GlauxExecution.BadExecution.selector);
            executor.executeOnOwnedAccount(address(account), data);
        }
        // The guard is selector-based, so it also applies to a target that is not an installed module.
        for (uint256 i; i < calls.length; ++i) {
            bytes memory data = abi.encodePacked(address(target), uint256(0), calls[i]);
            vm.prank(owner);
            vm.expectRevert(GlauxExecution.BadExecution.selector);
            executor.executeOnOwnedAccount(address(account), data);
        }
        assertEq(executor.ownerOf(address(account)), owner);
        assertEq(target.calls(), 0);
    }

    function testExecutorUninstallImmediatelyRevokesExecution() public {
        _uninstall(2, address(executor));
        assertFalse(account.isModuleInstalled(2, address(executor), ""));
        assertEq(executor.ownerOf(address(account)), address(0));

        bytes memory data = _single(address(target), 0, 1);
        vm.prank(owner);
        vm.expectRevert(OwnableExecutorReference.UnauthorizedOwner.selector);
        executor.executeOnOwnedAccount(address(account), data);

        vm.prank(address(executor));
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        account.executeFromExecutor(SINGLE, data);
        assertEq(target.calls(), 0);
    }
}

abstract contract ThirdPartyHookFixture is ThirdPartyExecutorFixture {
    uint256 internal constant RESERVE = 9 ether;
    ColdStoragePolicyReference internal hook;
    InteropTarget internal blocked;

    function setUp() public override {
        super.setUp();
        hook = ColdStoragePolicyReference(vm.deployCode("ThirdPartyInterop.t.sol:ColdStoragePolicyReference"));
        blocked = new InteropTarget();
    }

    function _installHook(bool rejectUninstall) internal {
        ColdStoragePolicyReference.Policy memory policy =
            ColdStoragePolicyReference.Policy(address(blocked), RESERVE, rejectUninstall);
        _install(4, address(hook), abi.encode(policy));
        assertTrue(account.isModuleInstalled(4, address(hook), ""));
    }
}

contract ThirdPartyHookInteropTest is ThirdPartyHookFixture {
    function testGlobalHookReceivesExecutorAndExecutionDataAroundCall() public {
        _installHook(false);
        bytes memory data = _single(address(target), 2 wei, 1);
        vm.prank(owner);
        executor.executeOnOwnedAccount{value: 1 wei}(address(account), data);

        ColdStoragePolicyReference.Checks memory seen = hook.checksOf(address(account));
        assertEq(seen.preCalls, 1);
        assertEq(seen.postCalls, 1);
        assertEq(seen.sender, address(executor));
        assertEq(seen.value, 1 wei);
        assertEq(seen.dataHash, keccak256(abi.encodeCall(IERC7579Account.executeFromExecutor, (SINGLE, data))));
        assertEq(seen.balanceBefore, 10 ether + 1 wei);
        assertEq(seen.balanceAfter, 10 ether - 1 wei);
        assertEq(target.calls(), 1);
        assertEq(target.lastValue(), 2 wei);
    }

    function testPreCheckRevertsEntireBatchBeforeAnyCall() public {
        _installHook(false);
        bytes memory data = _twoCalls(address(blocked), 2 wei);
        uint256 ownerBalance = owner.balance;
        vm.expectCall(address(target), abi.encodeCall(InteropTarget.record, (2)), 0);
        vm.expectCall(address(blocked), abi.encodeCall(InteropTarget.record, (3)), 0);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(ColdStoragePolicyReference.BlockedTarget.selector, address(blocked)));
        executor.executeBatchOnOwnedAccount{value: 1 wei}(address(account), data);
        _assertRolledBack(ownerBalance);
    }

    function testPostCheckRevertsEntireBatchAfterCallsRan() public {
        _installHook(false);
        bytes memory data = _twoCalls(address(target), 2 ether);
        uint256 ownerBalance = owner.balance;
        vm.expectCall(address(target), 1 wei, abi.encodeCall(InteropTarget.record, (2)), 1);
        vm.expectCall(address(target), 2 ether, abi.encodeCall(InteropTarget.record, (3)), 1);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(ColdStoragePolicyReference.ReserveTooLow.selector, 8 ether, RESERVE));
        executor.executeBatchOnOwnedAccount{value: 1 wei}(address(account), data);
        _assertRolledBack(ownerBalance);
    }

    function _assertRolledBack(uint256 ownerBalance) private view {
        assertEq(owner.balance, ownerBalance);
        assertEq(address(executor).balance, 0);
        assertEq(address(account).balance, 10 ether);
        assertEq(target.calls(), 0);
        assertEq(target.total(), 0);
        assertEq(address(target).balance, 0);
        assertEq(blocked.calls(), 0);
        assertEq(address(blocked).balance, 0);
        ColdStoragePolicyReference.Checks memory empty;
        assertEq(abi.encode(hook.checksOf(address(account))), abi.encode(empty));
    }
}

contract ThirdPartyHookUninstallTest is ThirdPartyHookFixture {
    function testOrdinaryHookUninstallCleansUpAndStopsCallbacks() public {
        _installHook(false);
        _uninstall(4, address(hook));
        assertFalse(account.isModuleInstalled(4, address(hook), ""));
        (address blockedTarget, uint256 minimumBalance,) = hook.policyOf(address(account));
        assertEq(blockedTarget, address(0));
        assertEq(minimumBalance, 0);
        _executeWithoutHook();
    }

    function testForcedHookUninstallSkipsBrokenCallbackAndStopsChecks() public {
        _installHook(true);
        bytes memory uninstall = abi.encodeCall(IERC7579Account.uninstallModule, (4, address(hook), bytes("")));
        failed(address(account), _rootPayload(uninstall), ColdStoragePolicyReference.UninstallRejected.selector);
        assertTrue(account.isModuleInstalled(4, address(hook), ""));

        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        Glaux7579Adapter(payable(address(account))).forceUninstallModule(4, address(hook), "");

        vm.expectCall(address(hook), abi.encodeCall(IModule.onUninstall, (bytes(""))), 0);
        _rootCall(abi.encodeCall(Glaux7579Adapter.forceUninstallModule, (4, address(hook), bytes(""))));
        assertFalse(account.isModuleInstalled(4, address(hook), ""));
        (address blockedTarget,, bool rejectUninstall) = hook.policyOf(address(account));
        assertEq(blockedTarget, address(blocked));
        assertTrue(rejectUninstall);
        _executeWithoutHook();
    }

    function _executeWithoutHook() private {
        bytes memory data = _single(address(blocked), 2 ether, 1);
        vm.prank(owner);
        executor.executeOnOwnedAccount(address(account), data);
        assertEq(blocked.calls(), 1);
        ColdStoragePolicyReference.Checks memory seen = hook.checksOf(address(account));
        assertEq(seen.preCalls, 0);
        assertEq(seen.postCalls, 0);
    }
}

contract ThirdPartyHookUserOpInteropTest is ThirdPartyHookFixture {
    function testGlobalHookReceivesEntryPointAndNormalizedExecuteOnWrappedUserOp() public {
        OwnableValidatorReference validator =
            OwnableValidatorReference(vm.deployCode("ThirdPartyInterop.t.sol:OwnableValidatorReference"));
        _install(1, address(validator), _owners(owner));
        _installHook(false);

        (bytes32 namespace, uint64 generation) = _context(address(validator));
        PackedUserOperation memory op = _operation(address(validator));
        bytes32 hash = _hash(op);
        op.signature = _envelope(address(validator), namespace, generation, _sign(OWNER_KEY, _personal(hash)));
        bytes memory payload = abi.encodeCall(IERC7579Account.execute, (SINGLE, _single(address(target), 1 wei, 1)));
        vm.expectCall(address(hook), abi.encodeCall(IHook.preCheck, (G.ENTRYPOINT, uint256(0), payload)), 1);
        vm.expectCall(address(hook), abi.encodeCall(IHook.postCheck, (abi.encode(RESERVE))), 1);
        InteropEntryPoint(G.ENTRYPOINT).run(op, hash);

        ColdStoragePolicyReference.Checks memory seen = hook.checksOf(address(account));
        assertEq(seen.preCalls, 1);
        assertEq(seen.postCalls, 1);
        assertEq(seen.sender, G.ENTRYPOINT);
        assertEq(seen.value, 0);
        assertEq(seen.dataHash, keccak256(payload));
        assertEq(seen.balanceBefore, 10 ether);
        assertEq(seen.balanceAfter, 10 ether - 1 wei);
        assertEq(target.calls(), 1);
        assertEq(target.lastCaller(), address(account));
        assertEq(target.lastValue(), 1 wei);
    }
}
