# Admins

An admin is an account with special permissions.
Only an admin can mint, register accounts, and change the admin list.

The genesis gives the first admin list. See [genesis.md](genesis.md).
After that, an admin changes the list with two transaction kinds: `AddAdmin` and `RemoveAdmin`.

## Payload

Use a `TransactionPayload` with the `AddAdmin` or the `RemoveAdmin` kind:

| Field | Value |
|---|---|
| `sender` | The public key of an admin (32 bytes). |
| `nonce` | The last nonce of the sender plus 1. |
| `created_at_ms` | The Unix time in milliseconds. |
| `kind` | An `AddAdmin` message or a `RemoveAdmin` message. |

The two messages have the same field:

| Field | Value |
|---|---|
| `admin_public_key` | The public key of the account to add or to remove (32 bytes). |

## Signature

Sign the transaction with the key pair of the sender.
The steps are the same as for a mint. See [mint.md](mint.md).

## Add an admin

The ledger adds the account to the admin list.
The account must be registered first. See [account_registration.md](account_registration.md).

If the account is already an admin, the admin list does not change.
The ledger accepts the transaction and stores the new nonce of the sender.

## Remove an admin

The ledger removes the account from the admin list.
The account stays registered. Its balance and its nonce do not change.
The account can still send and receive transfers.

An admin can remove its own account.

**The ledger does not protect the last admin.**
If the last admin is removed, the admin list is empty.
Then no account can mint, register accounts, or add admins.
The ledger has no transaction that can repair this.
Transfers between registered accounts continue to work.

## Errors

| Error | Cause |
|---|---|
| `MissingKind` | The payload has no kind message. |
| `InvalidSender` | The sender is not 32 bytes. |
| `InvalidAccount` | `admin_public_key` is not 32 bytes. For `AddAdmin`: the account is not registered. |
| `InvalidSignature` | The key pair of the sender did not sign the payload. |
| `NotAdmin` | The sender is not an admin. For `RemoveAdmin`: the account to remove is not an admin. |
| `InvalidNonce` | The nonce is not the last nonce plus 1. |

A rejected transaction does not change the admin list or any nonce.
