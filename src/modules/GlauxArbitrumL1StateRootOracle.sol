// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IL1StateRootOracle} from "./GlauxL2KeystoreAdapter.sol";
import {GlauxL1Header} from "./GlauxL1Header.sol";

interface IArbSys {
    function arbChainID() external view returns (uint256);
}

interface IArbitrumInbox {
    function createRetryableTicket(
        address to,
        uint256 l2CallValue,
        uint256 maxSubmissionCost,
        address excessFeeRefundAddress,
        address callValueRefundAddress,
        uint256 gasLimit,
        uint256 maxFeePerGas,
        bytes calldata data
    ) external payable returns (uint256);
}

interface IL1BlockHashReceiver {
    function receiveL1BlockHash(uint256 l1BlockNumber, bytes32 l1BlockHash) external;
}

/// @notice L1 execution state roots authenticated by retryables from the pinned Ethereum pusher.
/// @dev Consumers rely on finalized destination blocks that include the delayed-inbox message.
contract GlauxArbitrumL1StateRootOracle is IL1StateRootOracle, IL1BlockHashReceiver {
    address public constant ARB_SYS = address(0x64);
    uint160 private constant ALIAS_OFFSET = uint160(0x1111000000000000000000000000000000001111);

    address public immutable L1_BLOCK_HASH_PUSHER;
    address public immutable L1_PUSHER_ALIAS;

    mapping(uint256 => bytes32) public l1BlockHashes;
    mapping(uint256 => bytes32) private roots;

    event L1BlockHashReceived(uint256 indexed l1BlockNumber, bytes32 indexed l1BlockHash);
    event L1StateRootCached(
        uint64 indexed l1BlockNumber, bytes32 indexed l1BlockHash, bytes32 stateRoot, uint64 l1Timestamp
    );

    error InvalidConfig();
    error NotArbitrum();
    error UnauthorizedSender();
    error InvalidBlockHash();
    error HashConflict();
    error UnknownL1BlockHash();
    error HeaderHashMismatch();

    constructor(address l1Pusher) {
        if (l1Pusher == address(0)) revert InvalidConfig();
        if (_arbChainId() != block.chainid) revert NotArbitrum();
        L1_BLOCK_HASH_PUSHER = l1Pusher;
        unchecked {
            L1_PUSHER_ALIAS = address(uint160(l1Pusher) + ALIAS_OFFSET);
        }
    }

    /// @notice Record the L1 block hash carried by a retryable from the pinned pusher.
    function receiveL1BlockHash(uint256 l1BlockNumber, bytes32 l1BlockHash) external {
        if (msg.sender != L1_PUSHER_ALIAS) revert UnauthorizedSender();
        if (l1BlockHash == 0 || l1BlockNumber > type(uint64).max) revert InvalidBlockHash();
        bytes32 known = l1BlockHashes[l1BlockNumber];
        if (known == l1BlockHash) return;
        if (known != 0) revert HashConflict();
        l1BlockHashes[l1BlockNumber] = l1BlockHash;
        emit L1BlockHashReceived(l1BlockNumber, l1BlockHash);
    }

    /// @notice Open a recorded hash with its RLP header and cache the state root.
    function cacheL1Header(bytes calldata header) external returns (uint64 number, bytes32 stateRoot) {
        uint64 timestamp;
        (stateRoot, number, timestamp) = GlauxL1Header.read(header);
        bytes32 blockHash = l1BlockHashes[number];
        if (blockHash == 0) revert UnknownL1BlockHash();
        if (keccak256(header) != blockHash) revert HeaderHashMismatch();
        if (roots[number] == 0) {
            roots[number] = stateRoot;
            emit L1StateRootCached(number, blockHash, stateRoot, timestamp);
        }
    }

    function l1StateRoot(uint256 l1BlockNumber) external view returns (bytes32) {
        return roots[l1BlockNumber];
    }

    function _arbChainId() private view returns (uint256 id) {
        bytes4 selector = IArbSys.arbChainID.selector;
        address arbSys = ARB_SYS;
        bool ok;
        assembly ("memory-safe") {
            mstore(0, selector)
            ok := staticcall(gas(), arbSys, 0, 4, 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            id := mload(0)
        }
        if (!ok) revert NotArbitrum();
    }
}

/// @notice Permissionless Ethereum sender of recent execution block hashes to a pinned Arbitrum Inbox.
contract GlauxArbitrumL1BlockHashPusher {
    IArbitrumInbox public immutable INBOX;

    event L1BlockHashPushed(
        address indexed l2Oracle, uint256 indexed l1BlockNumber, bytes32 l1BlockHash, uint256 ticketId
    );

    error InvalidConfig();
    error UnavailableBlockHash();

    constructor(IArbitrumInbox inbox) {
        if (address(inbox).code.length == 0) revert InvalidConfig();
        INBOX = inbox;
    }

    function pushL1BlockHash(
        address l2Oracle,
        address refundTo,
        uint256 l1BlockNumber,
        uint256 maxSubmissionCost,
        uint256 gasLimit,
        uint256 maxFeePerGas
    ) external payable returns (uint256 ticketId) {
        if (l2Oracle == address(0) || refundTo == address(0)) revert InvalidConfig();
        bytes32 blockHash = blockhash(l1BlockNumber);
        if (blockHash == 0) revert UnavailableBlockHash();
        ticketId = INBOX.createRetryableTicket{value: msg.value}(
            l2Oracle,
            0,
            maxSubmissionCost,
            refundTo,
            refundTo,
            gasLimit,
            maxFeePerGas,
            abi.encodeCall(IL1BlockHashReceiver.receiveL1BlockHash, (l1BlockNumber, blockHash))
        );
        emit L1BlockHashPushed(l2Oracle, l1BlockNumber, blockHash, ticketId);
    }
}
