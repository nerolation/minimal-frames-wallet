// A wallet for frame transactions (EIP-8141) that another wallet can find and take
// over, written as EVM code. It is a minimal subset of the Portable Account Core
// (PACE, IAccountActors): rows, their event, the check, and the change of code.
//
// The account keeps rows. A row is a claim that controls the account: a key and the
// verifier it is proven at. Whoever can prove (verifier, key, signature hash) in a
// proof frame, for one of the rows, controls the account. Every row is an admin.
//
// Names. The external functions and the event keep the names of IAccountActors, or
// another wallet could not call them. Everything else uses the names of frame
// transactions: PACE's authenticator is a verifier here, and its actorId is a key.
//
// The rows are stored the way the PACE reference code stores them, and every write is
// logged, so a PACE wallet can find the account and read its rows. A row here names a
// frame verifier, not a PACE authenticator contract, so wallet code that does not use
// frames cannot check it: a move to such code has to write new rows in `setup`.
// See README.md.

object "PortableWallet" {
    // constructor(address migrator): the shared PACE contract that carries out a move.
    code {
        codecopy(0, sub(codesize(), 0x20), 0x20)
        let migrator := mload(0)
        if or(iszero(migrator), shr(160, migrator)) { revert(0, 0) }

        let size := datasize("runtime")
        datacopy(0x20, dataoffset("runtime"), size)
        setimmutable(0x20, "migrator", migrator)
        return(0x20, size)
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
            case 0x7bc62ad2 { setActors() }                // setActors((bytes32,(address,uint16))[])
            case 0x36440b17 { migrate() }                  // migrate(address,bytes32[],bytes)
            case 0xd1ef10be { getActorConfig() }           // getActorConfig(bytes32)
            case 0x0f71294e { getSignerConfig() }          // getSignerConfig(bytes32,bytes)
            case 0xb0b85db1 { actorStorage() }             // actorStorage()
            case 0x01ffc9a7 { supportsInterface() }        // supportsInterface(bytes4)
            default { revert(0, 0) }
            stop()

            // The frame's data names the row that signed: verifier (20 bytes) || key. Approve
            // what the frame allows, if the account has that row and the transaction proves
            // its claim over the signature hash.
            function validate(frame) {
                if iszero(eq(calldatasize(), 52)) { revert(0, 0) }
                let verifier := shr(96, calldataload(0))
                let key := calldataload(20)
                if iszero(verifier) { revert(0, 0) }
                // The stored word is the verifier alone: a row of another scope does not match.
                if iszero(eq(sload(rowSlot(key)), verifier)) { revert(0, 0) }
                if iszero(hasclaim(verifier, key, txparam(0x08))) { revert(0, 0) }   // TXPARAM_SIG_HASH
                approve(0, 0, frameparam(frame, 0x06))     // FRAMEPARAM_ALLOWED_SCOPE; ends the frame
            }

            // Write rows: add a key with its verifier, or remove a key with a zero verifier.
            // Also sets the first rows, in the migration transaction. The transaction has
            // to prove the claim of every row it adds, so a row that cannot sign is never
            // stored. Reverts if no admin row would be left.
            function setActors() {
                onlySelf()
                let position, count := arrayArgument(4, 0x60)
                let counts := sload(countSlot())
                let admins := and(counts, 0xffffffffffffffffffffffffffffffff)
                let total := shr(128, counts)

                for { let end := add(position, mul(count, 0x60)) } lt(position, end) { position := add(position, 0x60) } {
                    let key := calldataload(position)
                    let verifier := calldataload(add(position, 0x20))
                    let scope := calldataload(add(position, 0x40))
                    // A key is never zero, and this wallet writes admin rows only.
                    if or(iszero(key), or(shr(160, verifier), scope)) { revert(0, 0) }

                    let slot := rowSlot(key)
                    let old := sload(slot)
                    if and(old, 0xffffffffffffffffffffffffffffffffffffffff) {              // a row exists
                        total := sub(total, 1)
                        if iszero(shr(160, old)) { admins := sub(admins, 1) }
                    }
                    if verifier {
                        if iszero(hasclaim(verifier, key, txparam(0x08))) { revert(0, 0) }   // TXPARAM_SIG_HASH
                        total := add(total, 1)
                        admins := add(admins, 1)
                    }
                    sstore(slot, verifier)

                    mstore(0, 0)                           // scope
                    log3(0, 0x20, 0x86c7322e4ac3fcdf9f0d7077de31d03e65f9410211b8e8b6eb583c0a8dc985de, key, verifier)   // ActorSet
                }

                if iszero(admins) { revert(0, 0) }
                sstore(countSlot(), or(admins, shl(128, total)))
                stop()
            }

            // Move the account to other wallet code, the new delegate. If it stores rows
            // another way, the rows are taken out here and handed to it; `keys` then has to
            // name every row once, in rising order. The shared migrate contract checks the
            // new delegate, hands it the rows, runs `setup` as the account and runs
            // SETSELFDELEGATE.
            function migrate() {
                onlySelf()
                if lt(calldatasize(), 0x64) { revert(0, 0) }
                let delegate := calldataload(4)
                if shr(160, delegate) { revert(0, 0) }

                mstore(0, shl(224, 0xb0b85db1))            // actorStorage()
                if iszero(staticcall(gas(), delegate, 0, 4, 0, 0x20)) { revert(0, 0) }
                if lt(returndatasize(), 0x20) { revert(0, 0) }
                let sameStorage := eq(mload(0), rowsSlot())

                // The call migrate(delegate, rows, setup) to the shared contract, built at 0x80.
                let request := 0x80
                mstore(request, shl(224, 0x39a88e0f))         // migrate(address,(bytes32,(address,uint16))[],bytes)
                mstore(add(request, 0x04), delegate)
                mstore(add(request, 0x24), 0x60)              // where rows start
                let rows := add(request, 0x64)
                let count := 0
                if iszero(sameStorage) { count := takeRows(add(rows, 0x20)) }
                mstore(rows, count)

                let setup := add(add(rows, 0x20), mul(count, 0x60))
                mstore(add(request, 0x44), sub(setup, add(request, 0x04)))   // where setup starts
                let position, length := arrayArgument(0x44, 1)
                mstore(setup, length)
                calldatacopy(add(setup, 0x20), position, length)
                let end := add(add(setup, 0x20), and(add(length, 0x1f), not(0x1f)))

                // A call to an address without code succeeds and does nothing, which here
                // would lose the rows that were taken out.
                let migrator := loadimmutable("migrator")
                if iszero(extcodesize(migrator)) { revert(0, 0) }
                if iszero(delegatecall(gas(), migrator, request, sub(end, request), 0, 0)) {
                    returndatacopy(0, 0, returndatasize())
                    revert(0, returndatasize())
                }
                stop()
            }

            // Read every row into memory at `destination`, three words each (key, verifier,
            // scope), and delete it. `keys` has to name every row once, in rising order, so
            // none is left behind and none is taken twice.
            function takeRows(destination) -> count {
                let position
                position, count := arrayArgument(0x24, 0x20)
                if iszero(eq(count, shr(128, sload(countSlot())))) { revert(0, 0) }

                let last := 0
                for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                    let key := calldataload(add(position, mul(i, 0x20)))
                    let slot := rowSlot(key)
                    let row := sload(slot)
                    if or(iszero(gt(key, last)), iszero(and(row, 0xffffffffffffffffffffffffffffffffffffffff))) { revert(0, 0) }

                    let at := add(destination, mul(i, 0x60))
                    mstore(at, key)
                    mstore(add(at, 0x20), and(row, 0xffffffffffffffffffffffffffffffffffffffff))
                    mstore(add(at, 0x40), shr(160, row))
                    sstore(slot, 0)
                    last := key
                }
                sstore(countSlot(), 0)
            }

            // The row of a key: its verifier and its scope. All zero if there is none.
            function getActorConfig() {
                let row := sload(rowSlot(calldataload(4)))
                mstore(0, and(row, 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(0x20, shr(160, row))
                return(0, 0x40)
            }

            // The row that signed `hash`, or an all-zero row. `signature` names the row,
            // verifier (20 bytes) || key, and the transaction has to prove its claim over
            // `hash`. Only usable in a frame transaction: elsewhere HASCLAIM halts.
            function getSignerConfig() {
                let hash := calldataload(4)
                let position, length := arrayArgument(0x24, 1)
                let verifier := 0
                let scope := 0
                if eq(length, 52) {
                    let named := shr(96, calldataload(position))
                    let key := calldataload(add(position, 20))
                    let row := sload(rowSlot(key))
                    if named {
                        if eq(and(row, 0xffffffffffffffffffffffffffffffffffffffff), named) {
                            if hasclaim(named, key, hash) {
                                verifier := named
                                scope := shr(160, row)
                            }
                        }
                    }
                }
                mstore(0, verifier)
                mstore(0x20, scope)
                return(0, 0x40)
            }

            // An id for the way the rows are stored.
            function actorStorage() {
                mstore(0, rowsSlot())
                return(0, 0x20)
            }

            // ERC-165: ERC-165 itself and IAccountActors.
            function supportsInterface() {
                let id := shr(224, calldataload(4))
                mstore(0, or(eq(id, 0x01ffc9a7), eq(id, 0x23a44584)))
                return(0, 0x20)
            }

            // Only the account itself may call: a SENDER frame to the account, which runs
            // only after an approval.
            function onlySelf() {
                if iszero(eq(caller(), address())) { revert(0, 0) }
            }

            // Where an array argument starts and how many elements it has, given the
            // position of its offset word and the width of an element. A bytes argument is
            // an array of width 1. Reverts unless it lies inside the calldata.
            function arrayArgument(head, width) -> position, count {
                let offset := calldataload(head)
                if gt(offset, 0xffffffff) { revert(0, 0) }
                count := calldataload(add(4, offset))
                if gt(count, 0xffffffff) { revert(0, 0) }
                position := add(offset, 0x24)
                if gt(add(position, mul(count, width)), calldatasize()) { revert(0, 0) }
            }

            // The PACE reference layout (ERC-7201, "accountactors.main"): a mapping from key
            // to row at rowsSlot, then one word with the number of admin rows in its low half
            // and the number of all rows in its high half. A row is one word: the verifier in
            // the low 160 bits, the scope above it.
            function rowsSlot() -> slot {
                slot := 0xfd70d183c06ec19cf5ac007748af081ec4f312067fd78305f38f191183671200
            }
            function countSlot() -> slot {
                slot := 0xfd70d183c06ec19cf5ac007748af081ec4f312067fd78305f38f191183671201
            }
            function rowSlot(key) -> slot {
                mstore(0, key)
                mstore(0x20, rowsSlot())
                slot := keccak256(0, 0x40)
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
        }
    }
}
