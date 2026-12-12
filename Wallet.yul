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
// Unlike Wallet.sol, this code does not decode its arguments in full. See README.md.

object "Wallet" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            // A VERIFY frame of the account. ENTRY_POINT is the caller of a VERIFY frame,
            // and nothing else can call as ENTRY_POINT. The frame instructions exist only
            // in frame transactions, so the caller is tested first.
            if eq(caller(), 0xaa) {                        // ENTRY_POINT
                let frame := txparam(0x0a)                 // TXPARAM_CURRENT_FRAME_INDEX
                if eq(frameparam(frame, 0x02), 1) {        // FRAMEPARAM_MODE is VERIFY
                    validate(frame)
                }
            }

            if iszero(calldatasize()) { stop() }           // receive ETH
            if callvalue() { revert(0, 0) }                // functions take no value

            switch shr(224, calldataload(0))
            case 0x89e6b5fb { transferOwnership() }        // transferOwnership(address,bytes32)
            case 0x3659cfe6 { upgradeTo() }                // upgradeTo(address)
            default { revert(0, 0) }
            stop()

            // Approve what the frame allows, if the frame's data is empty and the
            // transaction proves the owner's claim over the signature hash.
            function validate(frame) {
                if calldatasize() { revert(0, 0) }
                let message := txparam(0x08)               // TXPARAM_SIG_HASH
                if iszero(hasclaim(sload(verifierSlot()), sload(keySlot()), message)) { revert(0, 0) }
                approve(0, 0, frameparam(frame, 0x06))     // FRAMEPARAM_ALLOWED_SCOPE; ends the frame
            }

            // Set the owner: first in the migration transaction, right after the
            // set-delegate operation, and later to change it. The transaction has to
            // prove the new claim too, so a key that cannot sign, a zero key and a
            // malformed verifier are never stored.
            function transferOwnership() {
                onlySelf()
                let verifier := calldataload(4)
                let key := calldataload(0x24)
                if iszero(hasclaim(verifier, key, txparam(0x08))) { revert(0, 0) }
                sstore(verifierSlot(), verifier)
                sstore(keySlot(), key)
                stop()
            }

            // Move the account to other wallet code. The account's code changes when the
            // frame ends, so the next frame already runs the new code and can set it up.
            function upgradeTo() {
                onlySelf()
                // Not before an owner is set: the account would be left with ECDSA off
                // and nobody in control.
                if iszero(sload(verifierSlot())) { revert(0, 0) }
                let implementation := calldataload(4)
                if shr(160, implementation) { revert(0, 0) }
                // The new code must not be a delegation indicator, or the account can
                // never act again. No deployed code starts with 0xef (EIP-3541); every
                // delegation indicator does.
                if iszero(extcodesize(implementation)) { revert(0, 0) }
                mstore(0, 0)
                extcodecopy(implementation, 0, 0, 1)
                if eq(byte(0, mload(0)), 0xef) { revert(0, 0) }
                setselfdelegate(implementation)            // ends the call
            }

            // Only the account itself may call: a SENDER frame to the account, which runs
            // only after an approval.
            function onlySelf() {
                if iszero(eq(caller(), address())) { revert(0, 0) }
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
