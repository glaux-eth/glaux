// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Strict reader of one RLP Ethereum execution header. The caller authenticates its Keccak-256 hash.
library GlauxL1Header {
    uint256 internal constant MAX_HEADER_BYTES = 1024;
    uint256 internal constant MIN_FIELDS = 15;

    error InvalidHeader();

    function read(bytes calldata header) internal pure returns (bytes32 stateRoot, uint64 number, uint64 timestamp) {
        uint256 end = header.length;
        // A 256..1021-byte payload uses the 0xf9 prefix and a two-byte length.
        if (
            end > MAX_HEADER_BYTES || end < 259 || uint8(header[0]) != 0xf9
                || ((uint256(uint8(header[1])) << 8) | uint8(header[2])) + 3 != end
        ) revert InvalidHeader();
        uint256 pos = 3;
        uint256 field;
        while (pos < end) {
            (uint256 start, uint256 len) = _string(header, pos, end);
            if (field == 3) {
                if (len != 32) revert InvalidHeader();
                stateRoot = bytes32(header[start:start + 32]);
            } else if (field == 8) {
                number = _uint64(header, start, len);
            } else if (field == 11) {
                timestamp = _uint64(header, start, len);
            }
            pos = start + len;
            ++field;
        }
        if (field < MIN_FIELDS || stateRoot == bytes32(0)) revert InvalidHeader();
    }

    /// @dev A canonical byte string. No field can use more than two length bytes under the header cap.
    function _string(bytes calldata data, uint256 pos, uint256 end) private pure returns (uint256 start, uint256 len) {
        uint256 prefix = uint8(data[pos]);
        if (prefix < 0x80) return (pos, 1);
        if (prefix > 0xb9) revert InvalidHeader();
        start = pos + 1;
        len = prefix - 0x80;
        if (len > 55) {
            uint256 lenBytes = len - 55;
            if (start + lenBytes > end || uint8(data[start]) == 0) revert InvalidHeader();
            len = uint8(data[start]);
            if (lenBytes == 2) len = (len << 8) | uint8(data[start + 1]);
            start += lenBytes;
            if (len < 56) revert InvalidHeader();
        }
        if (start + len > end || (len == 1 && uint8(data[start]) < 0x80)) revert InvalidHeader();
    }

    /// @dev Canonical RLP integer: at most eight bytes and no leading zero. Zero is the empty string.
    function _uint64(bytes calldata data, uint256 start, uint256 len) private pure returns (uint64 value) {
        if (len > 8 || (len != 0 && uint8(data[start]) == 0)) revert InvalidHeader();
        for (uint256 i; i < len; ++i) {
            value = (value << 8) | uint8(data[start + i]);
        }
    }
}
