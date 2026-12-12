// SPDX-License-Identifier: CC0-1.0
pragma solidity >=0.8.24;

// The simplest wallet for frame transactions (EIP-8141), written in Solidity.
//
// Solidity cannot emit the new instructions, so they are declared without a body and
// the contracts are abstract. This file is for reading. SimpleWallet.yul is the same
// logic with the instructions as raw bytes.

/// The new instructions of EIP-8141 that the wallet uses.
abstract contract FrameInstructions {
    /// TXPARAM (0xb0): a field of the transaction.
    function txparam(uint256 param) internal view virtual returns (uint256);

    /// FRAMEPARAM (0xb3): a field of one frame.
    function frameparam(uint256 frameIndex, uint256 param) internal view virtual returns (uint256);

    /// HASCLAIM (0xb4): whether a proof frame proves (verifier, key, message).
    function hasclaim(address verifier, bytes32 key, bytes32 message) internal view virtual returns (bool);

    /// APPROVE (0xaa): approve with the given scope. Ends the frame.
    function approve(uint256 scope) internal virtual;
}

/// It behaves like an account without code, with another key: it approves in a VERIFY
/// frame when its owner signed, and every other call succeeds and does nothing. The
/// owner is a verifier and a key, fixed in the code when the wallet is deployed. There
/// is no storage, no function, no way to change the owner and no way to change the code.
///
/// Each account deploys its own instance, then delegates to it with the set-delegate
/// operation of EIP-8141.
abstract contract SimpleWallet is FrameInstructions {
    uint256 constant TX_SIG_HASH = 0x08;
    uint256 constant TX_CURRENT_FRAME_INDEX = 0x0a;
    uint256 constant FRAME_MODE = 0x02;
    uint256 constant FRAME_ALLOWED_SCOPE = 0x06;
    uint256 constant VERIFY = 1;

    address constant ENTRY_POINT = address(0xaa);

    /// The owner: whoever can prove (VERIFIER, KEY, signature hash) in a proof frame.
    address immutable VERIFIER;
    bytes32 immutable KEY;

    /// The transaction that deploys the wallet has to prove the owner's claim, so a
    /// wallet whose owner cannot sign never exists.
    constructor(address verifier, bytes32 key) {
        if (!hasclaim(verifier, key, bytes32(txparam(TX_SIG_HASH)))) revert();
        VERIFIER = verifier;
        KEY = key;
    }

    fallback() external payable {
        // A VERIFY frame of the account. ENTRY_POINT is the caller of a VERIFY frame,
        // and nothing else can call as ENTRY_POINT. The frame instructions exist only
        // in frame transactions, so the caller is tested first.
        if (msg.sender == ENTRY_POINT) {
            uint256 frame = txparam(TX_CURRENT_FRAME_INDEX);
            if (frameparam(frame, FRAME_MODE) == VERIFY) {
                // Approve what the frame allows, if the frame's data is empty and the
                // transaction proves the owner's claim over the signature hash.
                if (msg.data.length != 0) revert();
                if (!hasclaim(VERIFIER, KEY, bytes32(txparam(TX_SIG_HASH)))) revert();
                approve(frameparam(frame, FRAME_ALLOWED_SCOPE));
            }
        }
        // Every other call succeeds and does nothing, like a call to an account
        // without code. This is also how the account receives ETH.
    }
}
