# Mint

A mint adds new money to the ledger.

A mint is a governance proposal. It is not a transaction.
The admins vote on it. See [governance.md](governance.md).

## Payload

Use a `GovernanceProposalPayload` with the `Mint` kind.
For the other fields, the signatures, and the votes, see [governance.md](governance.md).

The `Mint` message has these fields:

| Field | Value |
|---|---|
| `recipient` | The public key of the registered account that gets the money (32 bytes). |
| `amount` | The amount to add. It must be more than 0. |

The recipient can be any registered account, also an admin account.
To add an account, see [account_registration.md](account_registration.md).

## Result

The ledger adds `amount` to the recipient balance.
The ledger stores the new governance nonce.
No other balance and no account nonce change.

## Errors

| Error | Cause |
|---|---|
| `InvalidRecipient` | The recipient is not 32 bytes, or the recipient is not registered. |
| `ZeroAmount` | The amount is 0. |
| `BalanceOverflow` | The new recipient balance is more than `u64::MAX`. |

For the general proposal errors, see [governance.md](governance.md).
A mint sent two times gets `InvalidNonce`.
A rejected mint does not change any balance or the governance nonce.
