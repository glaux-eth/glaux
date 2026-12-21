// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @dev Replace every TIMESTAMP instruction with STOP, preserving jump offsets and PUSH data.
/// Any validation path that reads the clock will then fail to return its packed validationData.
function stopAtTimestamp(address module) view returns (bytes memory code) {
    code = module.code;
    uint256 found;
    for (uint256 pc; pc < code.length; ++pc) {
        uint8 op = uint8(code[pc]);
        if (op >= 0x60 && op <= 0x7f) {
            pc += op - 0x5f;
        } else if (op == 0x42) {
            code[pc] = 0x00;
            ++found;
        }
    }
    require(found != 0, "missing execution timestamps");
}
