# Mint

A mint adds new money to the ledger.

A mint is a `TransactionPayload` with the `Mint` kind.

## Admins

The genesis gives the first list of admin public keys. See [genesis.md](genesis.md).
The genesis also registers these accounts.
An admin can add or remove admins later. See [admin.md](admin.md).
Only an admin can mint.

An admin can mint to any registered account, and to its own account.
To add an account, see [account_registration.md](account_registration.md).
An admin can also send regular transfers.

## Payload

| Field | Value |
|---|---|
| `sender` | The admin public key (32 bytes). |
| `nonce` | The last nonce of the admin plus 1. |
| `created_at_ms` | The Unix time in milliseconds. |
| `kind` | A `Mint` message. |

The `Mint` message has these fields:

| Field | Value |
|---|---|
| `recipient` | The public key of the registered account that gets the money (32 bytes). |
| `amount` | The amount to add. It must be more than 0. |

## Signature

Sign the mint with the admin key pair:

1. Encode the `TransactionPayload` to bytes.
2. Put the bytes in `SignedTransaction.payload`.
3. Put the Blake2b-256 hash of the bytes in `SignedTransaction.hash`.
4. Sign the bytes with the admin private key (Ed25519).
5. Put the signature in `SignedTransaction.signature`.

The ledger checks the signature against `sender`.
The ledger rejects a signature from a different key pair.

## Result

The ledger adds `amount` to the recipient balance.
The ledger stores the new nonce of the admin.
The admin balance does not change, unless the admin is the recipient.

## Errors

| Error | Cause |
|---|---|
| `MissingKind` | The payload has no kind message. |
| `ZeroAmount` | The amount is 0. |
| `InvalidRecipient` | The recipient is not 32 bytes, or the recipient is not registered. |
| `InvalidSignature` | The admin key pair did not sign the payload. |
| `NotAdmin` | The sender is not an admin. |
| `InvalidSender` | The sender is not registered. |
| `InvalidNonce` | The nonce is not the last nonce plus 1. A mint sent two times gets this error. |
| `BalanceOverflow` | The new recipient balance is more than `u64::MAX`. |

A rejected mint does not change any balance or nonce.
