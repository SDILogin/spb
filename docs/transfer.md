# Transfer

A transfer moves money from one registered account to a different registered account.
To add an account, see [account_registration.md](account_registration.md).

## Payload

Use a `TransactionPayload` with the `Transfer` kind:

| Field | Value |
|---|---|
| `label` | The bytes of the text `iroha.transfer.v1.TransactionPayload`. |
| `sender` | The sender public key (32 bytes). |
| `nonce` | The last nonce of the sender plus 1. The first nonce of an account is 1. |
| `created_at_ms` | The Unix time in milliseconds. |
| `kind` | A `Transfer` message. |

The `Transfer` message has these fields:

| Field | Value |
|---|---|
| `recipient` | The recipient public key (32 bytes). It must be different from `sender`. |
| `amount` | The amount to move. It must be more than 0. |

To add new money, see [mint.md](mint.md).

## Signature

Sign the transfer with the sender key pair:

1. Encode the `TransactionPayload` to bytes.
2. Put the bytes in `SignedTransaction.payload`.
3. Put the Blake2b-256 hash of the bytes in `SignedTransaction.hash`.
4. Sign the bytes with the sender private key (Ed25519).
5. Put the signature in `SignedTransaction.signature`.

The ledger checks the hash and the signature against the payload bytes.
It does not encode the payload again.

## Result

The ledger subtracts `amount` from the sender balance.
The ledger adds `amount` to the recipient balance.
The ledger stores the new nonce of the sender.

The sender and the recipient must be registered accounts.

## Errors

The ledger checks a transfer in this order and stops at the first error:

| Error | Cause |
|---|---|
| `HashMismatch` | The hash is not the Blake2b-256 hash of the payload bytes. |
| `MalformedPayload` | The payload bytes are not a valid `TransactionPayload`. |
| `InvalidLabel` | The label is not `iroha.transfer.v1.TransactionPayload`. See [governance.md](governance.md#label). |
| `MissingKind` | The payload has no kind message. |
| `ZeroAmount` | The amount is 0. |
| `InvalidSender` | The sender is not 32 bytes. |
| `InvalidRecipient` | The recipient is not 32 bytes. |
| `SenderIsRecipient` | The sender and the recipient are the same. |
| `InvalidSignature` | The signature is not 64 bytes, or the sender key pair did not sign the payload. |
| `InvalidSender` | The sender is not registered. |
| `InvalidNonce` | The nonce is not the last nonce plus 1. A transfer sent two times gets this error. |
| `InsufficientBalance` | The sender balance is less than the amount. |
| `InvalidRecipient` | The recipient is not registered. |
| `BalanceOverflow` | The new recipient balance is more than `u64::MAX`. |

A rejected transfer does not change any balance or nonce.
