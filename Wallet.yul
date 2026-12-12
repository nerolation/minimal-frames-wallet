// A minimal wallet for frame transactions (EIP-8141), written as EVM code.
//
// An account delegates to this code with the set-delegate operation of EIP-8141. Its
// code becomes 0xef0101 || this contract, and its ECDSA key is switched off. The code
// then runs as the account: address() is the account, and its storage is the account's
// storage.
//
// The account has one owner: a verifier and a key. Whoever can prove
// (verifier, key, signature hash) in a proof frame controls the account. The verifier
// can be a protocol verifier such as LEANSPHINCS_VERIFIER, or any contract verifier.
//
// Unlike Wallet.sol, this code does not decode its arguments in full. Where that
// matters, it checks them by hand. See README.md.

object "Wallet" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            if iszero(calldatasize()) { stop() }           // receive ETH
            if callvalue() { revert(0, 0) }                // functions take no value

            switch shr(224, calldataload(0))
            case 0x5e280e4e { validateTransaction() }      // validateTransaction()
            case 0xbe13f47c { initialize() }               // initialize(address,bytes32)
            case 0x89e6b5fb { transferOwnership() }        // transferOwnership(address,bytes32)
            case 0x4f1ef286 { upgradeToAndCall() }         // upgradeToAndCall(address,bytes)
            default { revert(0, 0) }
            stop()

            // VERIFY frame: approve if the transaction proves the owner's claim over the
            // signature hash. Approves what the frame allows.
            function validateTransaction() {
                if iszero(eq(caller(), 0xaa)) { revert(0, 0) }          // ENTRY_POINT
                if iszero(hasOwnerClaim(txparam(0x08))) { revert(0, 0) }     // TXPARAM_SIG_HASH
                let frame := txparam(0x0a)                 // TXPARAM_CURRENT_FRAME_INDEX
                approve(0, 0, frameparam(frame, 0x06))     // FRAMEPARAM_ALLOWED_SCOPE; ends the frame
            }

            // Set the first owner. Called once, in the migration transaction, right after
            // the set-delegate operation.
            function initialize() {
                onlySelf()
                if sload(verifierSlot()) { revert(0, 0) }  // already initialized
                setOwner()
            }

            // Change the owner.
            function transferOwnership() {
                onlyOwner()
                setOwner()
            }

            // Store the verifier and the key from the arguments. The transaction has to
            // prove the new claim too, so a key that cannot sign, a zero key and a
            // malformed verifier are never stored.
            function setOwner() {
                let verifier := calldataload(4)
                let key := calldataload(0x24)
                if iszero(hasclaim(verifier, key, txparam(0x08))) { revert(0, 0) }
                sstore(verifierSlot(), verifier)
                sstore(keySlot(), key)
                stop()
            }

            // Move the account to other wallet code. If data is not empty, the new code
            // first runs it as the account, with DELEGATECALL, for example to set itself
            // up. The account's code changes when the frame ends.
            function upgradeToAndCall() {
                onlyOwner()
                if lt(calldatasize(), 0x44) { revert(0, 0) }
                let implementation := calldataload(4)
                if shr(160, implementation) { revert(0, 0) }
                // The new code must not be a delegation indicator, or the account can
                // never act again. No deployed code starts with 0xef (EIP-3541); every
                // delegation indicator does.
                if iszero(extcodesize(implementation)) { revert(0, 0) }
                mstore(0, 0)
                extcodecopy(implementation, 0, 0, 1)
                if eq(byte(0, mload(0)), 0xef) { revert(0, 0) }

                let position, length := bytesArgument(0x24)
                if length {
                    calldatacopy(0, position, length)
                    if iszero(delegatecall(gas(), implementation, 0, length, 0, 0)) { bubbleRevert() }
                }
                setselfdelegate(implementation)            // ends the call
            }

            // Only the account itself may call: a SENDER frame to the account, which runs
            // only after an approval.
            function onlySelf() {
                if iszero(eq(caller(), address())) { revert(0, 0) }
            }

            // The account itself, and only once an owner is set. Before that, the one
            // thing the account can do is initialize.
            function onlyOwner() {
                onlySelf()
                if iszero(sload(verifierSlot())) { revert(0, 0) }
            }

            // The claim (owner's verifier, owner's key, message). Never holds while no
            // owner is set: no proof frame has a zero key.
            function hasOwnerClaim(message) -> yes {
                yes := hasclaim(sload(verifierSlot()), sload(keySlot()), message)
            }

            // Where a bytes argument starts and how long it is, given the position of its
            // offset word. Reverts unless it lies inside the calldata.
            function bytesArgument(head) -> position, length {
                let offset := calldataload(head)
                if gt(offset, 0xffffffff) { revert(0, 0) }
                length := calldataload(add(4, offset))
                if gt(length, 0xffffffff) { revert(0, 0) }
                position := add(offset, 0x24)
                if gt(add(position, length), calldatasize()) { revert(0, 0) }
            }

            function bubbleRevert() {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }

            // keccak256("eip8141.wallet.verifier") and keccak256("eip8141.wallet.key").
            // Not slots 0 and 1: an earlier EIP-7702 delegation of the account may have
            // left storage behind.
            function verifierSlot() -> slot {
                slot := 0x545958544a9ea8b8f3ad4d7bb054732b7f69fe1e64916058976490e4754a154f
            }
            function keySlot() -> slot {
                slot := 0xd59a9881660a70db2e19f3b78ea755d3416225e4094bb8524bcc50b3eaaad99b
            }

            // New instructions. The first argument is the top of the stack.
            function txparam(param) -> value {
                value := verbatim_1i_1o(hex"b0", param)                 // TXPARAM
            }
            function frameparam(frameIndex, param) -> value {
                value := verbatim_2i_1o(hex"b3", frameIndex, param)     // FRAMEPARAM
            }
            function hasclaim(verifier, key, message) -> proven {
                proven := verbatim_3i_1o(hex"b4", verifier, key, message)   // HASCLAIM
            }
            function approve(offset, length, scope) {
                verbatim_3i_0o(hex"aa", offset, length, scope)          // APPROVE
            }
            function setselfdelegate(delegate) {
                verbatim_1i_0o(hex"a7", delegate)                       // SETSELFDELEGATE
            }
        }
    }
}
