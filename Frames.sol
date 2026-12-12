// SPDX-License-Identifier: CC0-1.0
pragma solidity >=0.8.24;

/// What a wallet needs from frame transactions (EIP-8141) and EIP-7851: the constants
/// and the new instructions. Solidity cannot emit the instructions, so they are
/// declared without a body. The Yul files emit them as raw bytes.
abstract contract Frames {
    /// The caller of a VERIFY frame.
    address constant ENTRY_POINT = address(0xaa);

    /// Frame mode.
    uint256 constant VERIFY = 1;

    /// TXPARAM fields.
    uint256 constant TX_SIG_HASH = 0x08;
    uint256 constant TX_CURRENT_FRAME_INDEX = 0x0a;

    /// FRAMEPARAM fields.
    uint256 constant FRAME_MODE = 0x02;
    uint256 constant FRAME_ALLOWED_SCOPE = 0x06;

    /// TXPARAM (0xb0): a field of the transaction.
    function txparam(uint256 param) internal view virtual returns (uint256);

    /// FRAMEPARAM (0xb3): a field of one frame.
    function frameparam(uint256 frameIndex, uint256 param) internal view virtual returns (uint256);

    /// HASCLAIM (0xb4): whether a proof frame proves (verifier, key, message).
    function hasclaim(address verifier, bytes32 key, bytes32 message) internal view virtual returns (bool);

    /// APPROVE (0xaa): approve with the given scope. Ends the frame.
    function approve(uint256 scope) internal virtual;

    /// SETSELFDELEGATE (0xa7): make 0xef0101 || delegate the account's code when the
    /// frame ends. Ends the call.
    function setselfdelegate(address delegate) internal virtual;
}
