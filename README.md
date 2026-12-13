# Minimal frames wallet

Three minimal wallets for frame transactions ([EIP-8141](https://eips.ethereum.org/EIPS/eip-8141)). An existing account moves to one of them in one transaction and keeps its address. Afterwards its ECDSA key is switched off and the wallet's owner controls it, for example a post-quantum key.

- `Wallet` has an owner that can be changed, and can move to other wallet code.
- `SimpleWallet` has neither. Its owner is fixed for good, like the key of an account today.
- `PortableWallet` keeps several keys in a standard layout, so another wallet can find the account and move it to its own code.

> Based on the current drafts of EIP-8141 and [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851). Details may still change. The code is not audited, and no client runs it yet.

| File | What it is |
| --- | --- |
| `Wallet.yul` | The wallet as EVM code. The new instructions are emitted as raw bytes, so it compiles to bytecode. |
| `Wallet.sol` | The same logic for reading. |
| `SimpleWallet.yul` | The simple wallet as EVM code. |
| `SimpleWallet.sol` | The same logic for reading. |
| `PortableWallet.yul` | The portable wallet as EVM code. |
| `PortableWallet.sol` | The same logic for reading. |
| `SimpleWallet.lean` | A model of the simple wallet in Lean 4, with theorems on when it approves. Not yet checked by Lean. |
| `Frames.sol` | The constants and new instructions both Solidity files share. Solidity cannot emit the instructions, so they are declared without a body and the contracts are abstract. |

## Wallet

The account has one owner: a verifier and a key, stored as two words. Whoever can prove the claim `(verifier, key, signature hash)` in a proof frame controls the account.

The wallet does not know the signature scheme. The verifier can be `LEANSPHINCS_VERIFIER`, a later protocol verifier, or a contract verifier, for example one for P-256 or one that checks several signatures.

Frames do the rest. `SENDER` frames call their target directly, a batch is more frames, and the protocol handles nonce and fees. So the wallet has no `execute`, no nonce logic and no signature parsing. It does three things: approve transactions, set its owner, and move to other wallet code.

### What it does

| Call | Who may call | What it does |
| --- | --- | --- |
| a `VERIFY` frame, empty data | the protocol | Approves what the frame allows, if the transaction proves the owner's claim over the signature hash. |
| `transferOwnership(address verifier, bytes32 key)` | the account | Sets the owner, the first time and for every change. The transaction has to prove the new claim too. |
| `upgradeTo(address delegate)` | the account, once an owner is set | Moves the account to other wallet code with `SETSELFDELEGATE`. The next frame already runs the new delegate. |
| empty data | anyone | Receives ETH. |
| anything else | | Reverts. |

"The account" is a call from the account to itself: a `SENDER` frame, which runs only after an approval.

A `VERIFY` frame looks the same as for an account without code: empty data. The wallet approves on its owner's claim, where an account without code approves on its ECDSA key. The two function names follow ERC-173 and UUPS, as ERC-4337 accounts use them.

### Moving an account to the wallet

| Frame | Mode | Target | Data | What happens |
| --- | --- | --- | --- | --- |
| 0 | `PROOF` | `SECP256K1_VERIFIER` | address, zero `msg`, ECDSA signature | the old key signs |
| 1 | `PROOF` | the new verifier | new key, zero `msg`, proof | the new owner signs |
| 2 | `VERIFY` | sender | empty | the account, still without code, approves on the old key's signature |
| 3 | `SENDER` | sender | `SET_DELEGATE_SELECTOR`, wallet address | the account's code becomes `0xef0101 \|\| wallet` |
| 4 | `SENDER` | sender | `transferOwnership(verifier, key)` | the wallet stores the owner |

Frames 3 and 4 are an atomic batch. If `transferOwnership` fails, the delegation is undone. Without frame 4 the account would be left with ECDSA off and no owner.

### Upgrading

Put `upgradeTo` in a `SENDER` frame with `ATOMIC_BATCH_FLAG`, followed by a `SENDER` frame that calls the account, which then runs the new delegate, for example to set it up. If that call fails, the upgrade is undone.

### A transaction afterwards

| Frame | Mode | Target | Data |
| --- | --- | --- | --- |
| 0 | `PROOF` | the owner's verifier | key, zero `msg`, proof |
| 1 | `VERIFY` | sender | empty |
| 2 | `SENDER` | anything | the call |

### Things to know

- The wallet trusts the verifier it is given. A verifier that accepts every proof gives the account away.
- The wallet is meant for the set-delegate operation. Under a plain EIP-7702 delegation it cannot be set up: `transferOwnership` needs a frame transaction, and with that delegation no frame transaction of the account can be approved.
- Frame 4 of the migration is not optional. It also overwrites an owner that an earlier delegate of the account may have left in the two storage slots.
- `upgradeTo` checks that the delegate holds code that is not a delegation indicator. It cannot see that a delegate created in the same transaction may still be removed by `SELFDESTRUCT` (EIP-6780).
- Unlike an account without code, the wallet reverts on data it does not know. A mistyped call fails loudly instead of doing nothing, which matters most for `transferOwnership` in the migration.
- Not included, on purpose:
  - Token receiver hooks. The account has code now, so safe transfers of ERC-721 and ERC-1155 tokens to it fail. Plain transfers and ERC-20 work.
  - Signatures for contracts. With EIP-8151 active, `ecRecover` returns nothing for the account, and the wallet has no ERC-1271.
  - More than one owner, and recovery.
- All of these can be added with a contract verifier or with `upgradeTo`.

## SimpleWallet

`SimpleWallet` behaves like an account without code, with another key. The owner, a verifier and a key, is written into the code when the wallet is deployed. There is no storage and no function.

| Call | What it does |
| --- | --- |
| a `VERIFY` frame, empty data | Approves what the frame allows, if the transaction proves the owner's claim over the signature hash. |
| anything else | Succeeds and does nothing, like a call to an account without code. This is also how the account receives ETH. |

Each account deploys its own instance and delegates to it:

| Frame | Mode | Target | Data | What happens |
| --- | --- | --- | --- | --- |
| 0 | `PROOF` | `SECP256K1_VERIFIER` | address, zero `msg`, ECDSA signature | the old key signs |
| 1 | `PROOF` | the new verifier | new key, zero `msg`, proof | the new owner signs |
| 2 | `VERIFY` | sender | empty | the account, still without code, approves on the old key's signature |
| 3 | `SENDER` | a `CREATE2` factory | the wallet's code, `verifier`, `key` | the instance is deployed |
| 4 | `SENDER` | sender | `SET_DELEGATE_SELECTOR`, instance address | the account's code becomes `0xef0101 \|\| instance` |

Frames 3 and 4 are an atomic batch, and the factory has to revert when the deployment fails. Otherwise a failed frame 3 followed by frame 4 would leave the account with ECDSA off and a delegate without code.

The instance can only be deployed in a transaction that proves the owner's claim, here by frame 1. So an instance whose owner cannot sign never exists. There is no setup call: once frame 4 has run, the owner is in control.

Afterwards a transaction looks as for `Wallet`: a proof frame, a `VERIFY` frame with empty data, and the calls.

Things to know:

- Nothing can be changed afterwards. If the key is lost or its scheme breaks, the account is lost. Use `Wallet` if that should be fixable.
- The verifier is trusted in the same way as for `Wallet`, and for good. Do not use a contract verifier whose code could ever change.
- As for `Wallet`, the account has code, so safe transfers of ERC-721 and ERC-1155 tokens to it fail, and it cannot sign for contracts.

## PortableWallet

`PortableWallet` is a minimal subset of the Portable Account Core for Ethereum (PACE, `IAccountActors` in `ethlabs-org/portable-account-core-interface`), for frame transactions only. It has no ERC-4337 binding and writes admin rows only.

The account keeps rows. A row is a claim that controls the account: a key and the verifier it is proven at. PACE calls the key an `actorId` and the verifier an authenticator. The external functions and the event keep PACE's names, or another wallet could not call them. Everything else uses the names of frame transactions.

| Call | Who may call | What it does |
| --- | --- | --- |
| a `VERIFY` frame, data `verifier (20 bytes) \|\| key` | the protocol | Approves what the frame allows, if the account has that row and the transaction proves its claim over the signature hash. |
| `setActors(updates)` | the account | Adds rows, or removes them with a zero verifier. The transaction has to prove the claim of every row it adds. Reverts if no admin row would be left. |
| `migrate(delegate, keys, setup)` | the account | Moves the account to other wallet code. The shared PACE migrate contract checks the new delegate, runs `setup` as the account and runs `SETSELFDELEGATE`. |
| `getActorConfig(key)` | anyone | The row of a key. |
| `getSignerConfig(hash, signature)` | anyone | The row that signed `hash`. `signature` is `verifier \|\| key`; the proof travels in a proof frame. |
| `actorStorage()`, `supportsInterface(id)` | anyone | How the rows are stored, and ERC-165. |
| empty data | anyone | Receives ETH. |

Every write logs `ActorSet(key, verifier, scope)`. A wallet that holds the user's key computes the same key, for leanSPHINCS the Keccak-256 hash of the public key, and finds the account in the logs.

The migration is as for `Wallet`, with `setActors` in frame 4 in place of `transferOwnership`.

Where it differs from PACE:

- The check asks the protocol with `HASCLAIM`. It does not call `authenticate` on the verifier, and a protocol verifier could not be called.
- A row names a frame verifier, not a PACE authenticator contract. A PACE wallet can find the account and read its rows, but wallet code that does not use frames cannot check them. A move to such code has to write new rows in `setup`.
- `setActors` only writes rows of scope 0, and requires a proof for every row it adds. PACE requires neither.
- `getSignerConfig` only works inside a frame transaction. Elsewhere `HASCLAIM` halts.

Things to know:

- The address of the shared migrate contract is fixed when the wallet is deployed. `migrate` reverts if no code is there.
- The wallet trusts that contract with the account: it runs as the account during a move.
- As for the other wallets: no token receiver hooks, no ERC-1271.

## Compile

```sh
solc --strict-assembly --bin Wallet.yul
solc --strict-assembly --bin SimpleWallet.yul
solc --strict-assembly --bin PortableWallet.yul
solc Wallet.sol
solc SimpleWallet.sol
solc PortableWallet.sol
lean SimpleWallet.lean
```

The Solidity files only type-check.

## License

[CC0](https://creativecommons.org/publicdomain/zero/1.0/).
