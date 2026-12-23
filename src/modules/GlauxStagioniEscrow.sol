// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

interface IStagioniToken {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
}

/// @notice Opt-in escrow. The owner account authenticates its own keys and quorums.
/// @dev The account calls this contract directly and retains control of its keys.
contract GlauxStagioniEscrow {
    enum Status {
        Unused,
        Configured,
        Funded,
        Closed
    }

    struct Config {
        uint256 id;
        bytes32 commitment;
    }

    struct Tranche {
        bytes32 commitment;
        uint256 reserve;
        address asset;
        uint64 anchor;
        Status status;
    }

    struct Claim {
        address beneficiary;
        uint64 openedAt;
        uint256 amount;
    }

    error InvalidConfig();
    error InvalidState();
    error InvalidFunding();
    error InvalidOpening();
    error NotMature();
    error Pending();
    error NoClaim();
    error ContestedPeriod();
    error PaymentFailed();
    error Reentrant();

    event Configured(address indexed account, uint256 indexed id, bytes32 commitment);
    event Funded(address indexed account, uint256 indexed id, address asset, uint256 reserve);
    event Renewed(address indexed account);
    event Revoked(address indexed account, uint256 indexed id, uint256 returned);
    event Opened(address indexed account, uint256 indexed id, address beneficiary, uint256 amount);
    event Vetoed(address indexed account, uint256 indexed id);
    event Paid(address indexed account, uint256 indexed id, address beneficiary, uint256 amount);

    uint64 public immutable window;
    mapping(address => uint64) public lastHeartbeatAt;
    mapping(address => mapping(uint256 => Tranche)) public tranches;
    mapping(address => mapping(uint256 => Claim)) private claims;
    // Both states are nonzero so entering the guard updates an existing slot.
    uint256 private constant READY = 1;
    uint256 private constant ENTERED = 2;
    uint256 private guard = READY;

    constructor(uint64 windowSeconds) {
        if (windowSeconds == 0) revert InvalidConfig();
        window = windowSeconds;
    }

    modifier guarded() {
        if (guard == ENTERED) revert Reentrant();
        guard = ENTERED;
        _;
        guard = READY;
    }

    /// @dev IDs are single-use, including after revocation. Replace with a fresh ID.
    function configureTranches(Config[] calldata configs) external {
        if (configs.length == 0) revert InvalidConfig();
        for (uint256 i; i < configs.length; ++i) {
            Config calldata c = configs[i];
            Tranche storage t = tranches[msg.sender][c.id];
            if (t.status != Status.Unused || c.commitment == bytes32(0)) revert InvalidConfig();
            t.commitment = c.commitment;
            t.status = Status.Configured;
            emit Configured(msg.sender, c.id, c.commitment);
        }
        if (lastHeartbeatAt[msg.sender] == 0) lastHeartbeatAt[msg.sender] = uint64(block.timestamp);
    }

    /// @notice Deposit a public ceiling. The committed payout may be smaller.
    /// @dev For tokens, approve only this deposit. Supports exact-transfer tokens with optional bool returns.
    function fundTranche(uint256 id, address asset, uint256 reserve) external payable guarded {
        Tranche storage t = tranches[msg.sender][id];
        if (t.status != Status.Configured) revert InvalidState();
        if (reserve == 0 || msg.value != (asset == address(0) ? reserve : 0)) revert InvalidFunding();
        if (asset != address(0)) {
            if (asset.code.length == 0) revert InvalidFunding();
            IStagioniToken token = IStagioniToken(asset);
            uint256 beforeBalance = token.balanceOf(address(this));
            (bool ok, bytes memory result) =
                asset.call(abi.encodeCall(IStagioniToken.transferFrom, (msg.sender, address(this), reserve)));
            if (!ok || token.balanceOf(address(this)) != beforeBalance + reserve) revert InvalidFunding();
            // The length check guards the cast to one ABI word.
            // forge-lint: disable-next-line(unsafe-typecast)
            if (result.length != 0 && (result.length != 32 || uint256(bytes32(result)) != 1)) revert InvalidFunding();
        }
        t.asset = asset;
        t.reserve = reserve;
        t.anchor = uint64(block.timestamp);
        t.status = Status.Funded;
        emit Funded(msg.sender, id, asset, reserve);
    }

    /// @notice One write. Also invalidates every pending claim, even after its window.
    function heartbeatRenewAll() external {
        lastHeartbeatAt[msg.sender] = uint64(block.timestamp);
        emit Renewed(msg.sender);
    }

    /// @notice Reclaim one whole reserve, or the unused padding after payment.
    function revokeOrReclaimTranche(uint256 id) external guarded {
        Tranche storage t = tranches[msg.sender][id];
        uint256 amount = t.reserve;
        if (t.status != Status.Configured && amount == 0) revert InvalidState();
        t.status = Status.Closed;
        t.reserve = 0;
        delete claims[msg.sender][id];
        emit Revoked(msg.sender, id, amount);
        if (amount != 0) _pay(t.asset, msg.sender, amount);
    }

    /// @notice Compute a commitment for this chain and escrow deployment.
    function commitmentOf(
        address account,
        uint256 id,
        address asset,
        uint256 amount,
        uint64 maturity,
        address beneficiaryGlauxId,
        bytes32 salt
    ) external view returns (bytes32) {
        return _commitmentOf(account, id, asset, amount, maturity, beneficiaryGlauxId, salt);
    }

    function _commitmentOf(
        address account,
        uint256 id,
        address asset,
        uint256 amount,
        uint64 maturity,
        address beneficiaryGlauxId,
        bytes32 salt
    ) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                "STAGIONI", block.chainid, address(this), account, id, asset, amount, maturity, beneficiaryGlauxId, salt
            )
        );
    }

    /// @param maturity Positive inactivity duration in seconds, relative to funding, veto or heartbeat.
    /// @param beneficiaryGlauxId Precomputed Glaux account address, including before deployment.
    function openClaim(
        address account,
        uint256 id,
        uint256 amount,
        uint64 maturity,
        address beneficiaryGlauxId,
        bytes32 salt
    ) external {
        Tranche storage t = tranches[account][id];
        if (t.status != Status.Funded) revert InvalidState();
        if (
            amount == 0 || amount > t.reserve || maturity == 0 || beneficiaryGlauxId == address(0)
                || beneficiaryGlauxId == address(this)
                || t.commitment != _commitmentOf(account, id, t.asset, amount, maturity, beneficiaryGlauxId, salt)
        ) revert InvalidOpening();
        uint64 heartbeat = lastHeartbeatAt[account];
        uint256 start = t.anchor > heartbeat ? t.anchor : heartbeat;
        // Inactivity is measured in seconds from the latest on-chain renewal.
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < start + maturity) revert NotMature();
        if (_isLive(claims[account][id], heartbeat)) revert Pending();
        claims[account][id] = Claim(beneficiaryGlauxId, uint64(block.timestamp), amount);
        emit Opened(account, id, beneficiaryGlauxId, amount);
    }

    function vetoClaim(uint256 id) external {
        if (!_isLive(claims[msg.sender][id], lastHeartbeatAt[msg.sender])) revert NoClaim();
        delete claims[msg.sender][id];
        tranches[msg.sender][id].anchor = uint64(block.timestamp);
        emit Vetoed(msg.sender, id);
    }

    function finalizeClaim(address account, uint256 id) external guarded {
        Claim memory c = pendingClaim(account, id);
        if (c.beneficiary == address(0)) revert NoClaim();
        // The contest window uses the same block clock as the claim opening.
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < uint256(c.openedAt) + window) revert ContestedPeriod();
        Tranche storage t = tranches[account][id];
        t.status = Status.Closed;
        t.reserve -= c.amount;
        delete claims[account][id];
        emit Paid(account, id, c.beneficiary, c.amount);
        _pay(t.asset, c.beneficiary, c.amount);
    }

    function pendingClaim(address account, uint256 id) public view returns (Claim memory c) {
        Claim storage stored = claims[account][id];
        if (_isLive(stored, lastHeartbeatAt[account])) c = stored;
    }

    // Equality is stale too. A positive duration precludes opening at the heartbeat timestamp.
    function _isLive(Claim storage c, uint64 heartbeat) private view returns (bool) {
        return c.openedAt > heartbeat;
    }

    /// @dev Some tokens return nothing from transfer.
    function _pay(address asset, address to, uint256 amount) private {
        if (asset == address(0)) {
            (bool ok,) = payable(to).call{value: amount}("");
            if (!ok) revert PaymentFailed();
        } else {
            (bool ok, bytes memory result) = asset.call(abi.encodeCall(IStagioniToken.transfer, (to, amount)));
            // Empty return data also comes from an address without code: that is not a payment.
            if (!ok || (result.length == 0 ? asset.code.length == 0 : !abi.decode(result, (bool)))) {
                revert PaymentFailed();
            }
        }
    }
}
