# Minimal frames wallet

A minimal wallet for frame transactions ([EIP-8141](https://eips.ethereum.org/EIPS/eip-8141)). An existing account moves to it in one transaction and keeps its address. Afterwards its ECDSA key is switched off and the wallet's owner controls it, for example a post-quantum key.

> Based on the current drafts of EIP-8141 and [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851). Details may still change. The code is not audited, and no client runs it yet.

| File | What it is |
| --- | --- |
| `Wallet.yul` | The wallet as EVM code. The new instructions are emitted as raw bytes, so it compiles to bytecode. |
| `Wallet.sol` | The same logic for reading. Solidity cannot emit the new instructions, so they are declared without a body and the contract is abstract. |

## Design

The account has one owner: a verifier and a key, stored as two words. Whoever can prove the claim `(verifier, key, signature hash)` in a proof frame controls the account.

The wallet does not know the signature scheme. The verifier can be `LEANSPHINCS_VERIFIER`, a later protocol verifier, or a contract verifier, for example one for P-256 or one that checks several signatures.

Frames do the rest. `SENDER` frames call their target directly, a batch is more frames, and the protocol handles nonce and fees. So the wallet has no `execute`, no nonce logic and no signature parsing. It does three things: approve transactions, set its owner, and move to other wallet code.

## What it does

| Call | Who may call | What it does |
| --- | --- | --- |
| a `VERIFY` frame, empty data | the protocol | Approves what the frame allows, if the transaction proves the owner's claim over the signature hash. |
| `transferOwnership(address verifier, bytes32 key)` | the account | Sets the owner, the first time and for every change. The transaction has to prove the new claim too. |
| `upgradeTo(address newImplementation)` | the account, once an owner is set | Moves the account to other wallet code with `SETSELFDELEGATE`. The next frame already runs the new code. |
| empty data | anyone | Receives ETH. |
| anything else | | Reverts. |

"The account" is a call from the account to itself: a `SENDER` frame, which runs only after an approval.

A `VERIFY` frame looks the same as for an account without code: empty data. The wallet approves on its owner's claim, where an account without code approves on its ECDSA key. The two function names follow ERC-173 and UUPS, as ERC-4337 accounts use them.

## Moving an account to the wallet

| Frame | Mode | Target | Data | What happens |
| --- | --- | --- | --- | --- |
| 0 | `PROOF` | `SECP256K1_VERIFIER` | address, zero `msg`, ECDSA signature | the old key signs |
| 1 | `PROOF` | the new verifier | new key, zero `msg`, proof | the new owner signs |
| 2 | `VERIFY` | sender | empty | the account, still without code, approves on the old key's signature |
| 3 | `SENDER` | sender | `SET_DELEGATE_SELECTOR`, wallet address | the account's code becomes `0xef0101 \|\| wallet` |
| 4 | `SENDER` | sender | `transferOwnership(verifier, key)` | the wallet stores the owner |

Frames 3 and 4 are an atomic batch. If `transferOwnership` fails, the delegation is undone. Without frame 4 the account would be left with ECDSA off and no owner.

## Upgrading

Put `upgradeTo` in a `SENDER` frame with `ATOMIC_BATCH_FLAG`, followed by a `SENDER` frame that calls the new code, for example to set it up. If that call fails, the upgrade is undone.

## A transaction afterwards

| Frame | Mode | Target | Data |
| --- | --- | --- | --- |
| 0 | `PROOF` | the owner's verifier | key, zero `msg`, proof |
| 1 | `VERIFY` | sender | empty |
| 2 | `SENDER` | anything | the call |

## Things to know

- The wallet trusts the verifier it is given. A verifier that accepts every proof gives the account away.
- The wallet is meant for the set-delegate operation. Under a plain EIP-7702 delegation it cannot be set up: `transferOwnership` needs a frame transaction, and with that delegation no frame transaction of the account can be approved.
- Frame 4 of the migration is not optional. It also overwrites an owner that an earlier delegate of the account may have left in the two storage slots.
- `upgradeTo` checks that the new implementation holds code that is not a delegation indicator. It cannot see that an implementation created in the same transaction may still be removed by `SELFDESTRUCT` (EIP-6780).
- Unlike an account without code, the wallet reverts on data it does not know. A mistyped call fails loudly instead of doing nothing, which matters most for `transferOwnership` in the migration.
- Not included, on purpose:
  - Token receiver hooks. The account has code now, so safe transfers of ERC-721 and ERC-1155 tokens to it fail. Plain transfers and ERC-20 work.
  - Signatures for contracts. With EIP-8151 active, `ecRecover` returns nothing for the account, and the wallet has no ERC-1271.
  - More than one owner, and recovery.
- All of these can be added with a contract verifier or with `upgradeTo`.

## Compile

```sh
solc --strict-assembly --bin Wallet.yul
solc Wallet.sol
```

The Solidity file only type-checks.

## License

[CC0](https://creativecommons.org/publicdomain/zero/1.0/).
