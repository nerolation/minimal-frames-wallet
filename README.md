# Minimal frames wallet

A minimal wallet for frame transactions ([EIP-8141](https://eips.ethereum.org/EIPS/eip-8141)). An existing account moves to it in one transaction and keeps its address. Afterwards its ECDSA key is switched off and the wallet's owner controls it, for example a post-quantum key.

> Based on the current drafts of EIP-8141, [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851) and [EIP-8151](https://eips.ethereum.org/EIPS/eip-8151). Details may still change. The code is not audited, and no client runs it yet.

| File | What it is |
| --- | --- |
| `Wallet.yul` | The wallet as EVM code. The new instructions are emitted as raw bytes, so it compiles to bytecode. |
| `Wallet.sol` | The same logic for reading. Solidity cannot emit the new instructions, so they are declared without a body and the contract is abstract. |

## Design

The account has one owner: a verifier and a key, stored as two words. Whoever can prove the claim `(verifier, key, signature hash)` in a proof frame controls the account.

The wallet does not know the signature scheme. The verifier can be `LEANSPHINCS_VERIFIER`, a later protocol verifier, or a contract verifier, for example one for P-256 or one that checks several signatures.

Frames do the rest. `SENDER` frames call their target directly, a batch is more frames, and the protocol handles nonce and fees. So the wallet has no `execute`, no nonce logic and no signature parsing.

## Functions

The names follow ERC-4337 accounts and the standards they use.

| Function | Who may call | What it does |
| --- | --- | --- |
| `validateTransaction()` | `ENTRY_POINT`, in a `VERIFY` frame | Approves what the frame allows, if the transaction proves the owner's claim over the signature hash. |
| `initialize(address verifier, bytes32 key)` | the account, once | Sets the first owner. The transaction has to prove the new claim too. |
| `transferOwnership(address verifier, bytes32 key)` | the owner | Changes the owner, under the same condition. |
| `upgradeToAndCall(address newImplementation, bytes data)` | the owner | Moves the account to other wallet code with `SETSELFDELEGATE`. If `data` is not empty, the new code first runs it as the account. |
| `executeWithVouch(target, value, data, hash, v, r, s)` | the owner | Vouches for one ECDSA signature (EIP-8151), calls `target`, and clears the vouch. For contracts that only accept `ecRecover`. |
| `isValidSignature(bytes32 hash, bytes signature)` | anyone | ERC-1271. Valid if the transaction proves the owner's claim over the replay-safe hash of `hash`. |
| `supportsInterface(bytes4)` | anyone | ERC-165, for the token receivers. |
| `onERC721Received`, `onERC1155Received`, `onERC1155BatchReceived` | anyone | Accept token transfers. |
| empty data | anyone | Receives ETH. |

"The account" is a call from the account to itself: a `SENDER` frame, which runs only after an approval. "The owner" is the same, once an owner is set.

## Moving an account to the wallet

| Frame | Mode | Target | Data | What happens |
| --- | --- | --- | --- | --- |
| 0 | `PROOF` | `SECP256K1_VERIFIER` | address, zero `msg`, ECDSA signature | the old key signs |
| 1 | `PROOF` | the new verifier | new key, zero `msg`, proof | the new owner signs |
| 2 | `VERIFY` | sender | empty | the account, still without code, approves on the old key's signature |
| 3 | `SENDER` | sender | `SET_DELEGATE_SELECTOR`, wallet address | the account's code becomes `0xef0101 \|\| wallet` |
| 4 | `SENDER` | sender | `initialize(verifier, key)` | the wallet stores the owner |

Frames 3 and 4 are an atomic batch. If `initialize` fails, the delegation is undone. Without frame 4 the account would be left with ECDSA off and no owner.

## A transaction afterwards

| Frame | Mode | Target | Data |
| --- | --- | --- | --- |
| 0 | `PROOF` | the owner's verifier | key, zero `msg`, proof |
| 1 | `VERIFY` | sender | selector of `validateTransaction()` |
| 2 | `SENDER` | anything | the call |

The `VERIFY` frame has to carry the selector. With empty data the wallet only receives ETH and approves nothing.

## Signing for contracts

A contract that supports ERC-1271 calls `isValidSignature`. The proof travels in a proof frame of the same transaction, so the `signature` argument is not read. The owner does not sign `hash` itself. The proof frame's `msg` is

```
keccak256(0x1901 || domainSeparator || keccak256(abi.encode(keccak256("WalletMessage(bytes32 hash)"), hash)))
domainSeparator = keccak256(abi.encode(keccak256("EIP712Domain(uint256 chainId,address verifyingContract)"), chainid, account))
```

so a signature made for a contract cannot approve a transaction, and does not count for another account or chain with the same owner.

A contract that only accepts `ecRecover` gets nothing for the account once its ECDSA key is off. `executeWithVouch` makes one signature of the old key valid for the length of one call, authorized by the owner.

## Things to know

- The wallet trusts the verifier it is given. A verifier that accepts every proof gives the account away.
- The wallet is meant for the set-delegate operation. Under a plain EIP-7702 delegation it cannot be set up: `initialize` needs a frame transaction, and with that delegation no frame transaction of the account can be approved.
- `initialize` fails if an earlier delegate of the account left an owner in the two storage slots. Use `transferOwnership` in frame 4 then.
- `isValidSignature` only works inside a frame transaction that carries the proof. In any other transaction `HASCLAIM` halts, so the call fails and uses up the gas it was given.
- The `data` of `upgradeToAndCall` runs as the account and can do anything the account can, including setting a new owner. A call it makes to the account still reaches the old code, since the account's code only changes when the frame ends.
- `upgradeToAndCall` checks that the new implementation holds code that is not a delegation indicator. It cannot see that an implementation created in the same transaction may still be removed by `SELFDESTRUCT` (EIP-6780).
- Not included: more than one owner, and recovery. Both are a contract verifier or an upgrade.

## Compile

```sh
solc --strict-assembly --bin Wallet.yul
solc Wallet.sol
```

`Wallet.yul` uses `tstore`, which needs `solc` 0.8.25 or later. The Solidity file only type-checks.

## License

[CC0](https://creativecommons.org/publicdomain/zero/1.0/).
