// SPDX-License-Identifier: CC0-1.0
pragma solidity >=0.8.24;

// A minimal wallet for frame transactions (EIP-8141), written in Solidity.
//
// Solidity cannot emit the new instructions, so they are declared without a body and
// the contracts are abstract. This file is for reading. Wallet.yul is the same logic
// with the instructions as raw bytes.

/// The new instructions of EIP-8141 and EIP-7851 that the wallet uses.
abstract contract WalletInstructions {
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

/// An account delegates to this code with the set-delegate operation of EIP-8141. Its
/// code becomes 0xef0101 || this contract, and its ECDSA key is switched off. The code
/// then runs as the account: address(this) is the account, and its storage is the
/// account's storage.
///
/// The account has one owner: a verifier and a key. Whoever can prove
/// (verifier, key, signature hash) in a proof frame controls the account. The verifier
/// can be a protocol verifier such as LEANSPHINCS_VERIFIER, or any contract verifier.
abstract contract Wallet is WalletInstructions {
    uint256 constant TX_SIG_HASH = 0x08;
    uint256 constant TX_CURRENT_FRAME_INDEX = 0x0a;
    uint256 constant FRAME_ALLOWED_SCOPE = 0x06;

    address constant ENTRY_POINT = address(0xaa);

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

    /// The account itself, and only once an owner is set. Before that, the one thing the
    /// account can do is initialize.
    modifier onlyOwner() {
        if (msg.sender != address(this)) revert();
        (address verifier,) = owner();
        if (verifier == address(0)) revert();
        _;
    }

    receive() external payable {}

    /// VERIFY frame: approve if the transaction proves the owner's claim over the
    /// signature hash. Approves what the frame allows.
    function validateTransaction() external {
        if (msg.sender != ENTRY_POINT) revert();
        if (!hasOwnerClaim(bytes32(txparam(TX_SIG_HASH)))) revert();
        uint256 frame = txparam(TX_CURRENT_FRAME_INDEX);
        approve(frameparam(frame, FRAME_ALLOWED_SCOPE));
    }

    /// Set the first owner. Called once, in the migration transaction, right after the
    /// set-delegate operation.
    function initialize(address verifier, bytes32 key) external onlySelf {
        (address current,) = owner();
        if (current != address(0)) revert(); // already initialized
        setOwner(verifier, key);
    }

    /// Change the owner.
    function transferOwnership(address verifier, bytes32 key) external onlyOwner {
        setOwner(verifier, key);
    }

    /// Move the account to other wallet code. If data is not empty, the new code first
    /// runs it as the account, with DELEGATECALL, for example to set itself up. The
    /// account's code changes when the frame ends.
    function upgradeToAndCall(address newImplementation, bytes calldata data) external onlyOwner {
        // The new code must not be a delegation indicator, or the account can never act
        // again. No deployed code starts with 0xef (EIP-3541); every delegation indicator
        // does.
        bytes memory code = newImplementation.code;
        if (code.length == 0 || code[0] == 0xef) revert();
        if (data.length > 0) {
            (bool ok, bytes memory result) = newImplementation.delegatecall(data);
            if (!ok) bubbleRevert(result);
        }
        setselfdelegate(newImplementation);
    }

    /// Store the verifier and the key. The transaction has to prove the new claim too,
    /// so a key that cannot sign and a zero key are never stored.
    function setOwner(address verifier, bytes32 key) private {
        if (!hasclaim(verifier, key, bytes32(txparam(TX_SIG_HASH)))) revert();
        assembly {
            sstore(VERIFIER_SLOT, verifier)
            sstore(KEY_SLOT, key)
        }
    }

    /// The claim (owner's verifier, owner's key, message). Never holds while no owner is
    /// set: no proof frame has a zero key.
    function hasOwnerClaim(bytes32 message) private view returns (bool) {
        (address verifier, bytes32 key) = owner();
        return hasclaim(verifier, key, message);
    }

    function owner() private view returns (address verifier, bytes32 key) {
        assembly {
            verifier := sload(VERIFIER_SLOT)
            key := sload(KEY_SLOT)
        }
    }

    function bubbleRevert(bytes memory result) private pure {
        assembly {
            revert(add(result, 0x20), mload(result))
        }
    }
}
