// SPDX-License-Identifier: CC0-1.0
pragma solidity >=0.8.25;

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

    /// keccak256("EIP-8151 vouch").
    bytes32 constant VOUCH_PREFIX = 0x0a49df071b52ad385cf3b868cfb9a22dcb15cf05316eb181a1c94a3b7ef68e19;

    bytes32 constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(uint256 chainId,address verifyingContract)");
    bytes32 constant MESSAGE_TYPEHASH = keccak256("WalletMessage(bytes32 hash)");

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

    /// Call a contract that only accepts ecRecover. With EIP-8151, ecRecover returns the
    /// account for the signature (hash, v, r, s) only while the account vouches for it in
    /// its transient storage. The vouch is cleared right after the call.
    function executeWithVouch(
        address target,
        uint256 value,
        bytes calldata data,
        bytes32 hash,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external onlyOwner {
        bytes32 slot = vouchSlot(hash, v, r, s);
        assembly {
            tstore(slot, 1)
        }
        (bool ok, bytes memory result) = target.call{value: value}(data);
        assembly {
            tstore(slot, 0)
        }
        if (!ok) bubbleRevert(result);
    }

    /// The transient storage slot that EIP-8151 reads for the signature (hash, v, r, s).
    function vouchSlot(bytes32 hash, uint8 v, bytes32 r, bytes32 s) private pure returns (bytes32) {
        return keccak256(abi.encode(VOUCH_PREFIX, hash, v, r, s));
    }

    /// ERC-1271. A hash is signed by the account if the transaction proves the owner's
    /// claim over replaySafeHash(hash). The signature argument is not read: the proof
    /// travels in a proof frame.
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        return hasOwnerClaim(replaySafeHash(hash)) ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }

    /// ERC-165: ERC-165 itself, and the ERC-721 and ERC-1155 token receivers.
    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7 || id == 0x150b7a02 || id == 0x4e2312e0;
    }

    // Token receiver hooks answer with their own selector.

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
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

    /// The EIP-712 hash of WalletMessage(hash) under this chain and this account.
    /// Signing it cannot approve a transaction or count for another account.
    function replaySafeHash(bytes32 hash) private view returns (bytes32) {
        bytes32 domainSeparator = keccak256(abi.encode(DOMAIN_TYPEHASH, block.chainid, address(this)));
        bytes32 structHash = keccak256(abi.encode(MESSAGE_TYPEHASH, hash));
        return keccak256(abi.encodePacked(hex"1901", domainSeparator, structHash));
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
