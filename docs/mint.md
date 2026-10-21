# Mint

A mint adds new money to the ledger.

A mint is a regular transfer from an account to the same account.
The ledger treats it as a mint only when the account is a minter.

## Minters

The genesis setup gives the list of minter public keys.
Only these accounts can mint.

A minter can also send regular transfers to other accounts.

## Payload

Use a regular `TransactionPayload`:

| Field | Value |
|---|---|
| `sender` | The minter public key (32 bytes). |
| `recipient` | The same minter public key. |
| `amount` | The amount to add. It must be more than 0. |
| `nonce` | The last nonce of the minter plus 1. |
| `created_at_ms` | The Unix time in milliseconds. |

## Signature

Sign the mint with the minter key pair:

1. Encode the `TransactionPayload` to bytes.
2. Put the bytes in `SignedTransaction.payload`.
3. Put the Blake2b-256 hash of the bytes in `SignedTransaction.hash`.
4. Sign the bytes with the minter private key (Ed25519).
5. Put the signature in `SignedTransaction.signature`.

The ledger checks the signature against `sender`.
A signature from a different key pair is rejected.

## Result

The ledger adds `amount` to the minter balance.
The ledger stores the new nonce of the minter.

The money goes only to the minter account.
To give money to a different account, the minter sends a second, regular transfer.

## Errors

| Error | Cause |
|---|---|
| `SenderIsRecipient` | The sender is not a minter. |
| `InvalidSignature` | The minter key pair did not sign the payload. |
| `InvalidNonce` | The nonce is not the last nonce plus 1. A mint sent two times gets this error. |
| `BalanceOverflow` | The new balance is more than `u64::MAX`. |
| `ZeroAmount` | The amount is 0. |

A rejected mint does not change the balance or the nonce.
