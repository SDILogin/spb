# Account registration

An account registration adds a new account to the ledger.

An account must be registered before it can send or receive money.
The genesis registers each admin account. See [genesis.md](genesis.md).
An `AddAdmin` proposal also registers the new admin account. See [admin.md](admin.md).

## Payload

Use a `TransactionPayload` with the `AccountRegistration` kind:

| Field | Value |
|---|---|
| `label` | The bytes of the text `iroha.transfer.v1.TransactionPayload`. |
| `sender` | The admin public key (32 bytes). |
| `nonce` | The last nonce of the admin plus 1. |
| `created_at_ms` | The Unix time in milliseconds. |
| `kind` | An `AccountRegistration` message. |

The `AccountRegistration` message has one field:

| Field | Value |
|---|---|
| `account` | The public key of the new account (32 bytes). |

## Signature

Sign the registration with the admin key pair.
The steps are the same as for a transfer. See [transfer.md](transfer.md).

## Result

The ledger adds the account with balance 0 and nonce 0.
The ledger stores the new nonce of the admin.

## Errors

| Error | Cause |
|---|---|
| `InvalidLabel` | The label is not `iroha.transfer.v1.TransactionPayload`. |
| `MissingKind` | The payload has no kind message. |
| `InvalidSender` | The sender is not 32 bytes, or the sender is not registered. |
| `InvalidAccount` | The new account is not 32 bytes. |
| `InvalidSignature` | The admin key pair did not sign the payload. |
| `NotAdmin` | The sender is not an admin. |
| `InvalidNonce` | The nonce is not the last nonce plus 1. A registration sent two times gets this error. |
| `AccountAlreadyRegistered` | The ledger already has this account. |

A rejected registration does not change any account.
