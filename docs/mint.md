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

The recipient can be any registered account, even an admin account.
To add an account, see [account_registration.md](account_registration.md).

## Result

The ledger adds `amount` to the balance of the recipient.
The ledger stores the new governance nonce.
No other balance changes. No account nonce changes.

## Errors

| Error | Cause |
|---|---|
| `InvalidRecipient` | The recipient is not 32 bytes, or the recipient is not registered. |
| `ZeroAmount` | The amount is 0. |
| `BalanceOverflow` | The new balance of the recipient is more than `u64::MAX`. |

These errors are change errors. The ledger stores the block and the new governance nonce.
The ledger returns `Ok(ProposalFailed(error))`. No balance changes.
To try the mint again, the admins sign a new proposal with the next governance nonce.

For the general proposal errors, see [governance.md](governance.md).
If a mint is sent two times, the second mint gets `InvalidNonce`.
