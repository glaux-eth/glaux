// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Photo, UpgradedKit} from "../account/UpgradedKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {ECall, EPqOpening, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";

/// @dev Minimal ERC-20 with checked balances and allowances.
contract SubAccountTestToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address owner, uint256 amount) external {
        balanceOf[owner] += amount;
    }

    function transfer(address recipient, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[recipient] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transferFrom(address owner, address recipient, uint256 amount) external returns (bool) {
        allowance[owner][msg.sender] -= amount;
        balanceOf[owner] -= amount;
        balanceOf[recipient] += amount;
        return true;
    }
}

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
/// @dev The worst case of the daily authority on a spending account: the attacker holds every daily signer key and
/// the policy imposes no cap. Validation accepts any operation from EntryPoint, and `sweep` moves the whole native
/// and token balance of the account it runs in.
contract CompromisedDailyModule {
    address private immutable ENTRY_POINT;

    error SweepFailed();

    constructor(address entryPoint) {
        ENTRY_POINT = entryPoint;
    }

    function validateUserOp(PackedUserOperation calldata, bytes32, uint256) external view returns (uint256) {
        return msg.sender == ENTRY_POINT ? 0 : 1;
    }

    function sweep(SubAccountTestToken token, address payable recipient) external {
        if (!token.transfer(recipient, token.balanceOf(address(this)))) revert SweepFailed();
        (bool ok,) = recipient.call{value: address(this).balance}("");
        if (!ok) revert SweepFailed();
    }
}

/// @notice Capped spending sub-account isolation across two real frozen Glaux clones and EntryPoint v0.7.
/// @dev The Main Vault is a frozen account in PQ mode with no module. Its reserve is a 2-of-3 or 2-of-4 SLH-DSA
/// quorum: the fixture writes the PQ root over the enrolled fingerprints, and each verdict of the pinned SLH-DSA
/// verifier is a declared test double for one exact (key, digest) input that the test expects exactly once. The
/// Daily Sub-Account is a second frozen account in PQ mode whose fixture-installed module is fully compromised.
contract GlauxPqSubAccountTest is UpgradedKit {
    uint256 private constant VAULT_ETHER = 100 ether;
    uint256 private constant VAULT_TOKENS = 10_000;
    uint256 private constant DAILY_ETHER = 0.5 ether;
    uint256 private constant DAILY_TOKENS = 500;
    uint32 private constant RESERVE_EPOCH = 1;
    uint32 private constant NATIVE_CALL_GAS = 50_000;
    uint32 private constant TOKEN_CALL_GAS = 100_000;
    bytes4 private constant VERIFY_PURE = bytes4(keccak256("verifyPure(bytes,bytes,bytes,bytes)"));
    bytes32 private constant PQ_SPEND_TYPEHASH =
        keccak256("GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
    address payable private constant ATTACKER = payable(address(0xA77AC4));

    SubAccountTestToken private token;
    CompromisedDailyModule private dailyModule;

    function setUp() public override {
        super.setUp();
        token = new SubAccountTestToken();
        dailyModule = new CompromisedDailyModule(ENTRYPOINT);
    }

    function test_twoOfThreeVaultSurvivesFullDailyCompromise() public {
        _runIsolation(3);
    }

    function test_twoOfFourVaultSurvivesFullDailyCompromise() public {
        _runIsolation(4);
    }

    function _runIsolation(uint8 enrolled) private {
        (address vault, EPqOpening memory reserve) = _newVault(enrolled);
        address daily = _newDailySubAccount();

        // The reserve quorum funds the Daily Sub-Account with a strict cap and grants it nothing else.
        bytes memory funding = _reserveSpend(vault, reserve, 0, enrolled - 1, _fundingCalls(daily));
        assertEq(vault.balance, VAULT_ETHER - DAILY_ETHER, "vault ether after funding");
        assertEq(token.balanceOf(vault), VAULT_TOKENS - DAILY_TOKENS, "vault tokens after funding");
        assertEq(daily.balance, DAILY_ETHER, "daily ether");
        assertEq(token.balanceOf(daily), DAILY_TOKENS, "daily tokens");
        assertEq(token.allowance(vault, daily), 0, "vault allowance to daily");

        bytes32 vaultFrame = _coreFrame(vault);
        uint64 vaultNonce = _nativeNonce(vault);

        // Full compromise of the daily authority drains 100% of the Daily Sub-Account through EntryPoint.
        _drain(daily);
        assertEq(daily.balance, 0, "daily ether after drain");
        assertEq(token.balanceOf(daily), 0, "daily tokens after drain");
        assertEq(ATTACKER.balance, DAILY_ETHER, "attacker ether");
        assertEq(token.balanceOf(ATTACKER), DAILY_TOKENS, "attacker tokens");

        _assertVaultRefusesDailyAuthority(vault, daily, funding);

        // The Main Vault keeps every asset and its sovereign reserve configuration.
        assertEq(vault.balance, 99.5 ether, "vault ether after compromise");
        assertEq(token.balanceOf(vault), 9_500, "vault tokens after compromise");
        assertEq(_coreFrame(vault), vaultFrame, "vault core frame");
        assertEq(_nativeNonce(vault), vaultNonce, "vault native nonce");
        assertEq(pqRootOf(vault), _root(reserve), "vault PQ root");
        assertEq(moduleWordOf(vault), 0, "vault module");
        assertTrue(IGlauxAccount(vault).isPqMode(), "vault PQ mode");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(vault, 0), 0, "vault EntryPoint nonce");

        // A different reserve pair still controls the vault and funds a fresh capped sub-account.
        address replacement = _newDailySubAccount();
        _reserveSpend(vault, reserve, 1, enrolled - 1, _fundingCalls(replacement));
        assertEq(vault.balance, 99 ether, "vault ether after replenishment");
        assertEq(token.balanceOf(vault), 9_000, "vault tokens after replenishment");
        assertEq(replacement.balance, DAILY_ETHER, "replacement ether");
        assertEq(token.balanceOf(replacement), DAILY_TOKENS, "replacement tokens");
        assertEq(ATTACKER.balance, DAILY_ETHER, "attacker ether is bounded by the cap");
        assertEq(token.balanceOf(ATTACKER), DAILY_TOKENS, "attacker tokens are bounded by the cap");
    }

    /// @dev Every route from the compromised daily authority to the vault fails and leaves the vault unchanged.
    function _assertVaultRefusesDailyAuthority(address vault, address daily, bytes memory funding) private {
        _assertNoAllowance(vault, daily);
        _assertNoVaultModule(vault);
        (bool forgedOk, bytes memory forgedRet) = _forgedReserveSpend(vault);
        assertFalse(forgedOk, "forged reserve opening accepted");
        assertEq(forgedRet, errBadConfig(), "forged reserve revert");
        // The reserve's funding authorization was single-use: its nonce is spent.
        (bool ok,) = vault.call(funding);
        assertFalse(ok, "funding authorization replayed");
    }

    /// @dev The vault granted no allowance, so neither the sub-account nor the attacker can pull reserve tokens.
    function _assertNoAllowance(address vault, address daily) private {
        bytes memory underflow = abi.encodeWithSignature("Panic(uint256)", uint256(0x11));
        vm.expectRevert(underflow);
        vm.prank(daily);
        token.transferFrom(vault, ATTACKER, 1);
        vm.expectRevert(underflow);
        vm.prank(ATTACKER);
        token.transferFrom(vault, ATTACKER, 1);
    }

    /// @dev The vault routes no module: an operation that daily signers authorize fails validation, and the
    /// compromised module code cannot run in the vault's frame.
    function _assertNoVaultModule(address vault) private {
        bytes memory sweep = abi.encodeCall(CompromisedDailyModule.sweep, (token, ATTACKER));
        PackedUserOperation memory op = _op(vault, sweep);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);

        (bool ok, bytes memory ret) = vault.call(sweep);
        assertFalse(ok, "sweep ran in the vault");
        assertEq(ret, errNoModule(), "sweep revert");
    }

    /// @dev Keys outside the reserve root try to open a PQ spend of every vault asset.
    function _forgedReserveSpend(address vault) private returns (bool ok, bytes memory ret) {
        EPqOpening memory forged;
        forged.pqEpoch = RESERVE_EPOCH;
        forged.keyIds[0] = keccak256(abi.encodePacked(_attackerKey(0)));
        forged.keyIds[1] = keccak256(abi.encodePacked(_attackerKey(1)));
        bytes memory wire = GlauxEncoder.opPqSpend(
            uint40(block.timestamp + 1 days), forged, _attackerSig(0), _attackerSig(1), _stealCalls(vault)
        );
        (ok, ret) = vault.call(wire);
    }

    function _stealCalls(address vault) private view returns (ECall[] memory cs) {
        uint256 amount = token.balanceOf(vault);
        cs = new ECall[](2);
        cs[0] = ECall(ATTACKER, vault.balance, NATIVE_CALL_GAS, "");
        cs[1] =
            ECall(address(token), 0, TOKEN_CALL_GAS, abi.encodeCall(SubAccountTestToken.transfer, (ATTACKER, amount)));
    }

    function _attackerSig(uint8 index) private pure returns (EPqSig memory) {
        return EPqSig(index, _attackerKey(index), new bytes(GlauxEncoder.SLH_SIG_BYTES));
    }

    // ------------------------------------------------------------------------------------------------ accounts

    /// @dev Main Vault: a frozen account in PQ mode with no module, holding 100 ether and 10,000 tokens under a
    /// 2-of-`enrolled` SLH-DSA reserve whose fingerprints occupy positions 0 to `enrolled - 1`.
    function _newVault(uint8 enrolled) private returns (address vault, EPqOpening memory reserve) {
        vault = migratedAccount();
        reserve.pqEpoch = RESERVE_EPOCH;
        for (uint8 i; i < enrolled; ++i) {
            reserve.keyIds[i] = keccak256(abi.encodePacked(_reserveKey(i)));
        }
        vm.store(vault, bytes32(PQ_ROOT_SLOT), _root(reserve));
        vm.deal(vault, VAULT_ETHER);
        token.mint(vault, VAULT_TOKENS);
        assertEq(moduleWordOf(vault), 0, "vault has a module");
    }

    /// @dev Daily Sub-Account: a frozen account in PQ mode with no assets, routing the compromised daily module.
    function _newDailySubAccount() private returns (address daily) {
        daily = migratedAccount();
        vm.deal(daily, 0);
        installModule(daily, address(dailyModule), 1);
    }

    function _fundingCalls(address daily) private view returns (ECall[] memory cs) {
        cs = new ECall[](2);
        cs[0] = ECall(daily, DAILY_ETHER, NATIVE_CALL_GAS, "");
        cs[1] = ECall(
            address(token), 0, TOKEN_CALL_GAS, abi.encodeCall(SubAccountTestToken.transfer, (daily, DAILY_TOKENS))
        );
    }

    // ------------------------------------------------------------------------------------------- reserve spends

    /// @dev SEL_PQ_SPEND on the vault signed by the reserve keys at positions `i0` < `i1`. Returns the calldata.
    function _reserveSpend(address vault, EPqOpening memory reserve, uint8 i0, uint8 i1, ECall[] memory cs)
        private
        returns (bytes memory wire)
    {
        uint64 nonce = _nativeNonce(vault);
        uint40 validUntil = uint40(block.timestamp + 1 days);
        bytes32 digest = _pqSpendDigest(vault, _root(reserve), nonce, validUntil, GlauxRef.callsHash(cs));
        wire = GlauxEncoder.opPqSpend(validUntil, reserve, _reserveSig(i0, digest), _reserveSig(i1, digest), cs);
        callOkValue(vault, 0, wire);
        assertEq(_nativeNonce(vault), nonce + 1, "reserve spend nonce");
    }

    /// @dev The digest that the checks contract authenticates for SEL_PQ_SPEND.
    function _pqSpendDigest(address vault, bytes32 root, uint64 nonce, uint40 validUntil, bytes32 callsHash)
        private
        view
        returns (bytes32)
    {
        return wrapFor(
            vault, keccak256(abi.encode(PQ_SPEND_TYPEHASH, root, block.chainid, nonce, validUntil, callsHash))
        );
    }

    /// @dev Declared test double for one SLH-DSA verdict: the pinned verifier accepts exactly this key over exactly
    /// this digest, and the test expects that verification once.
    function _reserveSig(uint8 index, bytes32 digest) private returns (EPqSig memory sig) {
        sig = EPqSig(index, _reserveKey(index), new bytes(GlauxEncoder.SLH_SIG_BYTES));
        bytes memory input =
            abi.encodeWithSelector(VERIFY_PURE, abi.encodePacked(sig.pk), bytes(""), abi.encodePacked(digest), sig.sig);
        vm.mockCall(SLH_VERIFIER_ADDR, input, abi.encode(uint256(1)));
        vm.expectCall(SLH_VERIFIER_ADDR, input, 1);
    }

    function _reserveKey(uint8 index) private pure returns (bytes32) {
        return keccak256(abi.encode("glaux.pqSubAccount.reserve", index));
    }

    function _attackerKey(uint8 index) private pure returns (bytes32) {
        return keccak256(abi.encode("glaux.pqSubAccount.daily", index));
    }

    function _root(EPqOpening memory reserve) private pure returns (bytes32) {
        return GlauxRef.pqRoot(reserve.pqEpoch, reserve.keyIds);
    }

    // ---------------------------------------------------------------------------------------------- EntryPoint

    /// @dev The attacker signs whatever the compromised module accepts. Fees are zero, so no prefund moves and every
    /// wei that leaves the sub-account appears in the balances.
    function _drain(address daily) private {
        _handle(_op(daily, abi.encodeCall(CompromisedDailyModule.sweep, (token, ATTACKER))));
    }

    function _op(address sender, bytes memory callData) private view returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.nonce = IEntryPoint(ENTRYPOINT).getNonce(sender, 0);
        op.callData = callData;
        op.accountGasLimits = bytes32((uint256(1_000_000) << 128) | 1_000_000);
        op.signature = hex"01";
    }

    function _handle(PackedUserOperation memory op) private {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(ORIGIN, ORIGIN);
        IEntryPoint(ENTRYPOINT).handleOps(ops, payable(COINBASE));
    }

    // ------------------------------------------------------------------------------------------------- frames

    function _nativeNonce(address account) private view returns (uint64) {
        return uint64(stateOf(account) & (2 ** 40 - 1));
    }

    function _coreFrame(address account) private view returns (bytes32) {
        Photo memory p = photo(account);
        return keccak256(abi.encode(p.slots, p.pqScheme, p.pqSchemeHash, p.published, p.initPolicy));
    }
}
