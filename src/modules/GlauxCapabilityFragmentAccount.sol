// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";
import {LeanSphincs160} from "./GlauxLeanSphincs160Verifier.sol";
import {GlauxCalendarShrincsVerifier as Calendar} from "./GlauxCalendarShrincsVerifier.sol";

interface IERC20Fragment {
    function balanceOf(address owner) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @notice Experimental opt-in ERC-4337 v0.7 transfer account. Unaudited. Do not use with real funds.
/// @dev One class signer can spend within its immutable policy. Two of three guardians can rotate or
/// revoke the signer. Unsupported assets cannot be recovered. The trusted EntryPoint enforces the
/// returned interval, nonce sequence and exact execution calldata. Fast signers must durably reserve
/// each leaf before signing, even if the operation never reaches the chain.
contract GlauxCapabilityFragmentAccount {
    struct Key {
        bytes20 p;
        bytes20 root;
    }

    struct FragmentKey {
        bytes20 calendarP;
        uint48 calendarStart;
        bytes20 calendarRoot;
        Key leanSphincsPk;
    }

    struct Limits {
        uint128 maxPerTx;
        uint128 epochCap;
    }

    struct Policy {
        address asset; // zero for ETH
        uint48 epochDuration;
        bytes32 allowedTargetsRoot;
        Limits spend; // asset base units, including fees for ETH
        Limits gas; // wei, also applies to token classes
    }

    struct Class {
        FragmentKey key;
        bytes20 master; // cached Calendar commitment, packed with classEpoch
        uint64 classEpoch;
        uint48 windowStart;
        Policy policy;
        uint128 spent; // current window
        uint128 prevSpent;
        uint128 fees; // current window
        uint128 prevFees;
    }

    struct Transfer {
        uint72 lane; // classEpoch << 8 | classId
        uint48 windowStart;
        uint128 maxFee; // exact maximum prefund, carried into execute for the combined ETH limit
        address target;
        uint256 value;
        bytes data;
        bytes32[] proof;
    }

    struct Endorsement {
        uint8 signer;
        bytes signature;
    }

    uint256 public constant SIG_VALIDATION_FAILED = 1;
    bytes8 public constant ROTATE_TAG = "CFRG4KEY";
    address public immutable entryPoint;
    Key[3] public guardians;
    mapping(uint8 => Class) private classes;
    // Each root belongs to one role and cannot be reinstalled after retirement.
    mapping(bytes20 => bool) private usedRoots;

    // lane | calendar epoch | replica | leaf / 256, one bit per leaf.
    mapping(uint256 => uint256) private usedLeaves;

    error LeafAlreadyUsed(uint16 epoch, uint8 replica, uint16 leaf);
    error InvalidConfig();
    error OnlyEntryPoint();
    error BadOperation();
    error StaleEpoch();
    error ClassDisabled();
    error BadWindow();
    error BadTarget();
    error BadFee();
    error OverTxCap();
    error OverEpochCap();
    error TransferFailed();
    error InvalidQuorum();

    event RootRotated(uint8 indexed id, uint64 epoch, bytes20 calendarRoot, bytes20 fallbackRoot);
    event FeeReserved(uint8 indexed id, uint256 maxFee, uint256 prefund);
    event Transferred(uint8 indexed id, address indexed recipient, uint256 amount);

    constructor(address ep, Key[3] memory sovereign, FragmentKey[] memory roots, Policy[] memory policies) {
        if (ep == address(0) || roots.length == 0 || roots.length > 256 || roots.length != policies.length) {
            revert InvalidConfig();
        }
        entryPoint = ep;
        for (uint256 i; i < 3; ++i) {
            register(sovereign[i].root);
            guardians[i] = sovereign[i];
        }
        for (uint256 i; i < roots.length; ++i) {
            Policy memory policy = policies[i];
            if (
                policy.epochDuration == 0 || policy.allowedTargetsRoot == 0
                    || (policy.asset != address(0) && policy.asset.code.length == 0)
            ) revert InvalidConfig();
            classes[uint8(i)].master = registerFragment(roots[i]);
            classes[uint8(i)].key = roots[i];
            classes[uint8(i)].policy = policy;
        }
    }

    receive() external payable {}

    function getClass(uint8 id) external view returns (Class memory) {
        return classes[id];
    }

    // Zero denotes a revoked class and cannot identify an active root or commitment.
    function requireNonzero(bytes20 value) private pure {
        if (value == 0) revert InvalidConfig();
    }

    function register(bytes20 root) private {
        requireNonzero(root);
        if (usedRoots[root]) revert InvalidConfig();
        usedRoots[root] = true;
    }

    function registerFragment(FragmentKey memory key) private returns (bytes20 commitment) {
        if (
            key.calendarP == 0 || key.leanSphincsPk.p == 0 || !Calendar.enabled(key.calendarRoot)
                || key.calendarStart > type(uint48).max - 8192 * 6 hours - 10 minutes
        ) revert InvalidConfig();
        register(key.calendarRoot);
        register(key.leanSphincsPk.root);
        bytes20 pkHash = bytes20(keccak256(abi.encodePacked(key.leanSphincsPk.p, key.leanSphincsPk.root)));
        commitment = Calendar.master(key.calendarRoot, pkHash);
        requireNonzero(commitment);
    }

    function signed(Key memory key, bytes32 digest, bytes8 tag, bytes calldata signature) private pure returns (bool) {
        (bool valid, uint256 index) = LeanSphincs160.verify(key.p, key.root, digest, tag, signature);
        (bool inProfile,) = LeanSphincs160.classOf(index, LeanSphincs160.STANDARD, 0);
        return valid && inProfile;
    }

    function rotationDigest(uint8 id, FragmentKey calldata next) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), id, classes[id].classEpoch, next));
    }

    /// Permissionless relay of two distinct guardian signatures. A zero key revokes the class.
    /// Key changes never replenish the current spending window.
    function rotateClassRoot(uint8 id, FragmentKey calldata next, Endorsement calldata a, Endorsement calldata b)
        external
    {
        Class storage c = classes[id];
        if (c.policy.epochDuration == 0) revert InvalidConfig();
        bytes32 digest = rotationDigest(id, next);
        if (
            a.signer >= 3 || b.signer >= 3 || a.signer == b.signer
                || !signed(guardians[a.signer], digest, ROTATE_TAG, a.signature)
                || !signed(guardians[b.signer], digest, ROTATE_TAG, b.signature)
        ) revert InvalidQuorum();
        bytes20 commitment;
        if (next.calendarRoot != 0) {
            commitment = registerFragment(next);
        } else if (
            next.calendarP != 0 || next.calendarStart != 0 || next.leanSphincsPk.p != 0 || next.leanSphincsPk.root != 0
        ) {
            revert InvalidConfig();
        }
        c.master = commitment;
        c.key = next;
        emit RootRotated(id, ++c.classEpoch, next.calendarRoot, next.leanSphincsPk.root);
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256)
    {
        if (msg.sender != entryPoint) revert OnlyEntryPoint();
        if (
            op.sender != address(this) || op.initCode.length != 0 || op.paymasterAndData.length != 0
                || bytes4(op.callData) != this.execute.selector
        ) revert BadOperation();
        Transfer memory t = abi.decode(op.callData[4:], (Transfer));
        if (op.nonce >> 64 != t.lane || keccak256(op.callData) != keccak256(abi.encodeCall(this.execute, (t)))) {
            revert BadOperation();
        }
        Class storage c = classes[uint8(t.lane)];
        checkTransfer(c, t);
        uint256 gasLimit = uint256(op.accountGasLimits);
        uint256 totalGas = (gasLimit >> 128) + uint256(uint128(gasLimit)) + op.preVerificationGas;
        if (t.maxFee != totalGas * uint128(uint256(op.gasFees)) || missingAccountFunds > t.maxFee) revert BadFee();
        uint256 interval = authenticate(c, t, userOpHash, op.signature);
        if (interval == SIG_VALIDATION_FAILED) return interval;
        reserve(c, t, missingAccountFunds);
        return interval;
    }

    function location(uint72 lane, uint16 epoch, uint8 replica, uint16 leaf)
        private
        pure
        returns (uint256 word, uint256 mask)
    {
        uint256 slot = (uint256(lane) << 16) | (uint256(epoch) << 3) | replica;
        return ((slot << 7) | (leaf >> 8), uint256(1) << uint8(leaf));
    }

    function isLeafUsed(uint72 lane, uint16 epoch, uint8 replica, uint16 leaf) external view returns (bool) {
        if (epoch >= 8192 || replica >= 8 || leaf >= 32768) return false;
        (uint256 word, uint256 mask) = location(lane, epoch, replica, leaf);
        return usedLeaves[word] & mask != 0;
    }

    // The outer mode byte leaves both Rust wire formats (including their inner tags) intact.
    function authenticate(Class storage c, Transfer memory t, bytes32 digest, bytes calldata sig)
        private
        returns (uint256)
    {
        uint48 start = t.windowStart;
        uint48 duration = c.policy.epochDuration;
        uint48 until = start + (duration - 1);
        if (until == 0) revert BadWindow(); // zero means unbounded
        if (sig.length == 2261 && sig[0] == 0x01) {
            uint48 afterTime = consume(c, t.lane, digest, sig[1:]);
            if (afterTime == type(uint48).max) return SIG_VALIDATION_FAILED;
            if (start < afterTime) start = afterTime;
            uint48 end = afterTime + 6 hours + 10 minutes;
            if (until > end) until = end;
            if (start > until) revert BadWindow();
        } else if (sig.length != 6834 || sig[0] != 0x02 || !validFallback(c.master, digest, sig[1:])) {
            return SIG_VALIDATION_FAILED;
        }
        return (uint256(until) << 160) | (uint256(start) << 208);
    }

    function consume(Class storage c, uint72 lane, bytes32 digest, bytes calldata sig) private returns (uint48) {
        (bool valid, uint16 epoch, uint8 replica, uint16 leaf) = Calendar.verify(c.key.calendarP, c.master, digest, sig);
        if (!valid) return type(uint48).max;
        (uint256 word, uint256 mask) = location(lane, epoch, replica, leaf);
        uint256 bits = usedLeaves[word];
        if (bits & mask != 0) revert LeafAlreadyUsed(epoch, replica, leaf);
        usedLeaves[word] = bits | mask;
        return c.key.calendarStart + uint48(epoch) * 6 hours;
    }

    function validFallback(bytes20 commitment, bytes32 digest, bytes calldata sig) private pure returns (bool) {
        if (sig[0] != 0x01 || Calendar.master(bytes20(sig[41:61]), bytes20(keccak256(sig[1:41]))) != commitment) {
            return false;
        }
        Key memory pk = Key(bytes20(sig[1:21]), bytes20(sig[21:41]));
        // Calendar signs "CALSHR01" || userOpHash. The leanSPHINCS verifier accepts two words of 32 + 8 bytes.
        return signed(pk, bytes32(bytes8("CALSHR01")) | (digest >> 64), bytes8(digest << 192), sig[61:]);
    }

    function reserve(Class storage c, Transfer memory t, uint256 missingAccountFunds) private {
        // Stored starts are aligned by construction, including the initial zero.
        uint48 current = c.windowStart;
        if (current != t.windowStart) {
            if (t.windowStart < current || t.windowStart % c.policy.epochDuration != 0) revert BadWindow();
            // The signed, aligned interval is checked by EntryPoint. Any sliding
            // period of this length intersects at most two adjacent windows.
            bool adjacent = t.windowStart - c.windowStart == c.policy.epochDuration;
            c.prevSpent = adjacent ? c.spent : 0;
            c.prevFees = adjacent ? c.fees : 0;
            c.windowStart = t.windowStart;
            c.spent = 0;
            c.fees = 0;
        }
        // Gas remains chargeable even if execution reverts. Include any existing deposit exactly once.
        c.fees = debit(c.policy.gas, c.prevFees, c.fees, t.maxFee, 0);
        if (c.policy.asset == address(0)) c.spent = debit(c.policy.spend, c.prevSpent, c.spent, t.maxFee, 0);
        if (missingAccountFunds != 0) {
            (bool ok,) = payable(entryPoint).call{value: missingAccountFunds}("");
            if (!ok) revert BadFee();
        }
        emit FeeReserved(uint8(t.lane), t.maxFee, missingAccountFunds);
    }

    /// Only plain ETH or canonical transfer(recipient, amount) on the configured token.
    /// No approval, arbitrary selector, self-call or multicall path.
    function checkTransfer(Class storage c, Transfer memory t) private view returns (address recipient) {
        if (c.master == 0) revert ClassDisabled();
        if (c.classEpoch != t.lane >> 8) revert StaleEpoch();
        address asset = c.policy.asset;
        if (asset == address(0)) {
            if (t.data.length != 0) revert BadOperation();
            recipient = t.target;
        } else {
            if (
                t.target != asset || t.value != 0 || t.data.length != 68
                    || bytes4(t.data) != IERC20Fragment.transfer.selector
            ) revert BadOperation();
            bytes memory data = t.data;
            uint256 word;
            assembly ("memory-safe") {
                word := mload(add(data, 36))
            }
            if (word > type(uint160).max) revert BadOperation();
            recipient = address(uint160(word));
        }
        if (recipient == address(0) || recipient == address(this) || recipient == entryPoint || t.proof.length > 8) {
            revert BadTarget();
        }
        bytes32 node = keccak256(abi.encodePacked(asset, recipient));
        for (uint256 i; i < t.proof.length; ++i) {
            bytes32 sibling = t.proof[i];
            node = node < sibling ? keccak256(abi.encode(node, sibling)) : keccak256(abi.encode(sibling, node));
        }
        if (node != c.policy.allowedTargetsRoot) revert BadTarget();
    }

    function execute(Transfer calldata t) external {
        if (msg.sender != entryPoint) revert OnlyEntryPoint();
        Class storage c = classes[uint8(t.lane)];
        address recipient = checkTransfer(c, t);
        if (c.windowStart != t.windowStart) revert BadWindow();
        IERC20Fragment token = IERC20Fragment(c.policy.asset);
        bool native = address(token) == address(0);
        uint256 ethBefore = address(this).balance;
        uint256 tokenBefore = native ? 0 : token.balanceOf(address(this));
        (bool ok, bytes memory result) = t.target.call{value: t.value}(t.data);
        if (!ok || (!native && (result.length != 32 || !abi.decode(result, (bool))))) revert TransferFailed();
        uint256 amount = decrease(ethBefore, address(this).balance);
        if (!native) {
            if (amount != 0) revert TransferFailed();
            amount = decrease(tokenBefore, token.balanceOf(address(this)));
        }
        // The signed amount is the minimum charge. Otherwise a recipient could trigger an unrelated payment to this
        // account during the call and hide the spend from both limits. checkTransfer fixed the token data at 68 bytes.
        amount = larger(amount, native ? t.value : uint256(bytes32(t.data[36:])));
        c.spent = debit(c.policy.spend, c.prevSpent, c.spent, amount, native ? t.maxFee : 0);
        emit Transferred(uint8(t.lane), recipient, amount);
    }

    function decrease(uint256 beforeBalance, uint256 afterBalance) private pure returns (uint256) {
        return beforeBalance > afterBalance ? beforeBalance - afterBalance : 0;
    }

    function larger(uint256 a, uint256 b) private pure returns (uint256) {
        return a > b ? a : b;
    }

    // alreadyCharged counts toward the per-op limit but is already included in spent.
    function debit(Limits storage limits, uint128 previous, uint128 spent, uint256 amount, uint128 alreadyCharged)
        private
        view
        returns (uint128)
    {
        if (amount > limits.maxPerTx || amount + alreadyCharged > limits.maxPerTx) revert OverTxCap();
        if (amount + spent + previous > limits.epochCap) revert OverEpochCap();
        return spent + uint128(amount);
    }
}
