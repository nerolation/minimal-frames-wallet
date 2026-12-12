// SPDX-License-Identifier: CC0-1.0
pragma solidity >=0.8.24;

// A minimal wallet for frame transactions (EIP-8141), written in Solidity.
// This file is for reading. Wallet.yul is the same logic and compiles to bytecode.

import {Frames} from "./Frames.sol";

/// An account delegates to this code with the set-delegate operation of EIP-8141. Its
/// code becomes 0xef0101 || this contract, and its ECDSA key is switched off. The code
/// then runs as the account: address(this) is the account, and its storage is the
/// account's storage.
///
/// The account has one owner: a verifier and a key. Whoever can prove
/// (verifier, key, signature hash) in a proof frame controls the account. The verifier
/// can be a protocol verifier such as LEANSPHINCS_VERIFIER, or any contract verifier.
abstract contract Wallet is Frames {
    /// keccak256("eip8141.wallet.verifier") and keccak256("eip8141.wallet.key").
    /// Not slots 0 and 1: an earlier EIP-7702 delegation of the account may have left
    /// storage behind.
    bytes32 constant VERIFIER_SLOT = 0x545958544a9ea8b8f3ad4d7bb054732b7f69fe1e64916058976490e4754a154f;
    bytes32 constant KEY_SLOT = 0xd59a9881660a70db2e19f3b78ea755d3416225e4094bb8524bcc50b3eaaad99b;

    /// Only the account itself may call: a SENDER frame to the account, which runs only
    /// after an approval.
    modifier onlySelf() {
        if (msg.sender != address(this)) revert();
        _;
    }

    /// Every call that is not one of the two functions below.
    fallback() external payable {
        // A VERIFY frame of the account. ENTRY_POINT is the caller of a VERIFY frame,
        // and nothing else can call as ENTRY_POINT. The frame instructions exist only
        // in frame transactions, so the caller is tested first.
        if (msg.sender == ENTRY_POINT) {
            uint256 frame = txparam(TX_CURRENT_FRAME_INDEX);
            if (frameparam(frame, FRAME_MODE) == VERIFY) {
                validate(frame);
            }
        }
        // Otherwise only empty data is accepted: a plain ETH transfer.
        if (msg.data.length != 0) revert();
    }

    /// Approve what the frame allows, if the frame's data is empty and the transaction
    /// proves the owner's claim over the signature hash.
    function validate(uint256 frame) private {
        if (msg.data.length != 0) revert();
        (address verifier, bytes32 key) = owner();
        if (!hasclaim(verifier, key, bytes32(txparam(TX_SIG_HASH)))) revert();
        approve(frameparam(frame, FRAME_ALLOWED_SCOPE));
    }

    /// Set the owner: first in the migration transaction, right after the set-delegate
    /// operation, and later to change it. The transaction has to prove the new claim
    /// too, so a key that cannot sign and a zero key are never stored.
    function transferOwnership(address verifier, bytes32 key) external onlySelf {
        if (!hasclaim(verifier, key, bytes32(txparam(TX_SIG_HASH)))) revert();
        assembly {
            sstore(VERIFIER_SLOT, verifier)
            sstore(KEY_SLOT, key)
        }
    }

    /// Move the account to other wallet code. The account's code changes when the frame
    /// ends, so the next frame already runs the new code and can set it up.
    function upgradeTo(address newImplementation) external onlySelf {
        // Not before an owner is set: the account would be left with ECDSA off and
        // nobody in control.
        (address verifier,) = owner();
        if (verifier == address(0)) revert();
        // The new code must not be a delegation indicator, or the account can never act
        // again. No deployed code starts with 0xef (EIP-3541); every delegation indicator
        // does.
        bytes memory code = newImplementation.code;
        if (code.length == 0 || code[0] == 0xef) revert();
        setselfdelegate(newImplementation);
    }

    function owner() private view returns (address verifier, bytes32 key) {
        assembly {
            verifier := sload(VERIFIER_SLOT)
            key := sload(KEY_SLOT)
        }
    }
}
