// The simplest wallet for frame transactions (EIP-8141), written as EVM code.
//
// It behaves like an account without code, with another key: it approves in a VERIFY
// frame when its owner signed, and every other call succeeds and does nothing. The
// owner is a verifier and a key, fixed in the code when the wallet is deployed. There
// is no storage, no function, no way to change the owner and no way to change the code.
//
// Each account deploys its own instance, then delegates to it with the set-delegate
// operation of EIP-8141. See README.md.

object "SimpleWallet" {
    // constructor(address verifier, bytes32 key). The two words follow the code.
    code {
        codecopy(0, sub(codesize(), 0x40), 0x40)
        let verifier := mload(0)
        let key := mload(0x20)

        // The transaction that deploys the wallet has to prove the owner's claim, so a
        // wallet whose owner cannot sign, or with a malformed verifier, never exists.
        let message := verbatim_1i_1o(hex"b0", 0x08)                       // TXPARAM_SIG_HASH
        if iszero(verbatim_3i_1o(hex"b4", verifier, key, message)) { revert(0, 0) }   // HASCLAIM

        let size := datasize("runtime")
        datacopy(0x40, dataoffset("runtime"), size)
        setimmutable(0x40, "verifier", verifier)
        setimmutable(0x40, "key", key)
        return(0x40, size)
    }
    object "runtime" {
        code {
            // A VERIFY frame of the account. ENTRY_POINT is the caller of a VERIFY frame,
            // and nothing else can call as ENTRY_POINT. The frame instructions exist only
            // in frame transactions, so the caller is tested first.
            if eq(caller(), 0xaa) {                        // ENTRY_POINT
                let frame := txparam(0x0a)                 // TXPARAM_CURRENT_FRAME_INDEX
                if eq(frameparam(frame, 0x02), 1) {        // FRAMEPARAM_MODE is VERIFY
                    // Approve what the frame allows, if the frame's data is empty and the
                    // transaction proves the owner's claim over the signature hash.
                    if calldatasize() { revert(0, 0) }
                    let message := txparam(0x08)           // TXPARAM_SIG_HASH
                    if iszero(hasclaim(loadimmutable("verifier"), loadimmutable("key"), message)) { revert(0, 0) }
                    approve(0, 0, frameparam(frame, 0x06)) // FRAMEPARAM_ALLOWED_SCOPE; ends the frame
                }
            }

            // Every other call succeeds and does nothing, like a call to an account
            // without code. This is also how the account receives ETH.
            stop()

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
        }
    }
}
