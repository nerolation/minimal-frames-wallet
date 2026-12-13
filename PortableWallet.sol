// SPDX-License-Identifier: CC0-1.0
pragma solidity >=0.8.24;

// A wallet for frame transactions (EIP-8141) that another wallet can find and take
// over, written in Solidity. It is a minimal subset of the Portable Account Core
// (PACE, IAccountActors): rows, their event, the check, and the change of code.
// This file is for reading. PortableWallet.yul is the same logic and compiles to bytecode.

import {Frames} from "./Frames.sol";

/// A row: one claim that controls the account. PACE calls it ActorConfig, and its
/// verifier an authenticator.
struct Row {
    address verifier; // address(0) is no row
    uint16 scope; // 0 is an admin, the only scope this wallet writes
}

/// A row to write for a key. PACE calls it ActorUpdate, and the key an actorId.
struct RowUpdate {
    bytes32 key; // never 0
    Row row; // all zero removes the row
}

/// What `migrate` asks the new delegate.
interface IRowStorage {
    function actorStorage() external view returns (bytes32);
}

/// The account keeps rows. Whoever can prove (verifier, key, signature hash) in a proof
/// frame, for one of the rows, controls the account. Every row is an admin.
///
/// Names. The external functions and the event keep the names of IAccountActors, or
/// another wallet could not call them. Everything else uses the names of frame
/// transactions.
abstract contract PortableWallet is Frames {
    /// Logged for every row the account writes. A removed row has a zero verifier.
    event ActorSet(bytes32 indexed key, address indexed verifier, uint16 scope);

    /// The PACE reference layout (ERC-7201, "accountactors.main"), so a PACE wallet can
    /// read the rows. A row names a frame verifier, not a PACE authenticator contract:
    /// a move to code that does not use frames has to write new rows in `setup`.
    struct Rows {
        mapping(bytes32 key => Row) rows;
        uint128 admins; // rows of scope 0
        uint128 total; // all rows
    }

    bytes32 constant ROWS_SLOT = 0xfd70d183c06ec19cf5ac007748af081ec4f312067fd78305f38f191183671200;

    /// IAccountActors, and ActorMigrator.migrate(address,(bytes32,(address,uint16))[],bytes).
    bytes4 constant ACCOUNT_ACTORS_INTERFACE = 0x23a44584;
    bytes4 constant MIGRATOR_MIGRATE = 0x39a88e0f;

    /// The shared PACE contract that carries out a move.
    address immutable MIGRATOR;

    constructor(address migrator) {
        if (migrator == address(0)) revert();
        MIGRATOR = migrator;
    }

    /// Only the account itself may call: a SENDER frame to the account, which runs only
    /// after an approval.
    modifier onlySelf() {
        if (msg.sender != address(this)) revert();
        _;
    }

    /// Every call that is not one of the functions below. Solidity sends data that starts
    /// with a function's selector to that function; the Yul tests for a VERIFY frame first.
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

    /// The frame's data names the row that signed: verifier (20 bytes) || key. Approve
    /// what the frame allows, if the account has that row and the transaction proves its
    /// claim over the signature hash.
    function validate(uint256 frame) private {
        if (msg.data.length != 52) revert();
        address verifier = address(bytes20(msg.data[:20]));
        bytes32 key = bytes32(msg.data[20:52]);
        Row memory row = rows().rows[key];
        if (verifier == address(0) || row.verifier != verifier || row.scope != 0) revert();
        if (!hasclaim(verifier, key, bytes32(txparam(TX_SIG_HASH)))) revert();
        approve(frameparam(frame, FRAME_ALLOWED_SCOPE));
    }

    /// Write rows: add a key with its verifier, or remove a key with a zero verifier.
    /// Also sets the first rows, in the migration transaction. The transaction has to
    /// prove the claim of every row it adds, so a row that cannot sign is never stored.
    /// Reverts if no admin row would be left.
    function setActors(RowUpdate[] calldata updates) external onlySelf {
        Rows storage $ = rows();
        (uint256 admins, uint256 total) = ($.admins, $.total);
        for (uint256 i; i < updates.length; ++i) {
            bytes32 key = updates[i].key;
            Row calldata row = updates[i].row;
            // A key is never zero, and this wallet writes admin rows only.
            if (key == 0 || row.scope != 0) revert();

            Row memory old = $.rows[key];
            if (old.verifier != address(0)) {
                --total;
                if (old.scope == 0) --admins;
            }
            if (row.verifier != address(0)) {
                if (!hasclaim(row.verifier, key, bytes32(txparam(TX_SIG_HASH)))) revert();
                ++total;
                ++admins;
            }
            $.rows[key] = row;
            emit ActorSet(key, row.verifier, 0);
        }
        if (admins == 0) revert();
        ($.admins, $.total) = (uint128(admins), uint128(total));
    }

    /// Move the account to other wallet code. If the new delegate stores rows another way,
    /// the rows are taken out here and handed to it; `keys` then has to name every row
    /// once, in rising order. The shared migrate contract checks the new delegate, hands it
    /// the rows, runs `setup` as the account and switches the code.
    function migrate(address delegate, bytes32[] calldata keys, bytes calldata setup) external onlySelf {
        RowUpdate[] memory moved;
        if (IRowStorage(delegate).actorStorage() != ROWS_SLOT) moved = takeRows(keys);
        // A call to an address without code succeeds and does nothing, which here would
        // lose the rows that were taken out.
        if (MIGRATOR.code.length == 0) revert();
        (bool ok, bytes memory result) =
            MIGRATOR.delegatecall(abi.encodeWithSelector(MIGRATOR_MIGRATE, delegate, moved, setup));
        if (!ok) {
            assembly {
                revert(add(result, 0x20), mload(result))
            }
        }
    }

    /// Read every row and delete it. `keys` has to name every row once, in rising order,
    /// so none is left behind and none is taken twice.
    function takeRows(bytes32[] calldata keys) private returns (RowUpdate[] memory moved) {
        Rows storage $ = rows();
        if (keys.length != $.total) revert();
        moved = new RowUpdate[](keys.length);
        bytes32 last;
        for (uint256 i; i < keys.length; ++i) {
            bytes32 key = keys[i];
            Row memory row = $.rows[key];
            if (key <= last || row.verifier == address(0)) revert();
            moved[i] = RowUpdate(key, row);
            delete $.rows[key];
            last = key;
        }
        ($.admins, $.total) = (0, 0);
    }

    /// The row of a key. All zero if there is none.
    function getActorConfig(bytes32 key) external view returns (Row memory) {
        return rows().rows[key];
    }

    /// The row that signed `hash`, or an all-zero row. `signature` names the row,
    /// verifier (20 bytes) || key, and the transaction has to prove its claim over
    /// `hash`. Only usable in a frame transaction: elsewhere HASCLAIM halts.
    function getSignerConfig(bytes32 hash, bytes calldata signature) external view returns (Row memory signer) {
        if (signature.length != 52) return signer;
        address verifier = address(bytes20(signature[:20]));
        bytes32 key = bytes32(signature[20:52]);
        Row memory row = rows().rows[key];
        if (verifier != address(0) && row.verifier == verifier && hasclaim(verifier, key, hash)) signer = row;
    }

    /// An id for the way the rows are stored.
    function actorStorage() external pure returns (bytes32) {
        return ROWS_SLOT;
    }

    /// ERC-165: ERC-165 itself and IAccountActors.
    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7 || id == ACCOUNT_ACTORS_INTERFACE;
    }

    function rows() private pure returns (Rows storage $) {
        assembly {
            $.slot := ROWS_SLOT
        }
    }
}
