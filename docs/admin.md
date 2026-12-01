# Admins

An admin is a key with special permissions.
An admin can register accounts. See [account_registration.md](account_registration.md).
An admin can also vote on governance proposals. See [governance.md](governance.md).

The genesis gives the first admin list. See [genesis.md](genesis.md).
After that, the admins change the list with two proposal kinds: `AddAdmin` and `RemoveAdmin`.

## Payload

Use a `GovernanceProposalPayload` with the `AddAdmin` or the `RemoveAdmin` kind.
For the other fields, the signatures, and the votes, see [governance.md](governance.md).

The two messages have the same field:

| Field | Value |
|---|---|
| `admin_public_key` | The public key of the admin to add or to remove (32 bytes). |

## Add an admin

The ledger adds the key to the admin list.
The key does not need an account before the proposal.
If the key has no account, the ledger registers an account with balance 0 and account nonce 0.
If the key has an account, its balance and its account nonce do not change.

After the change, the new admin counts in the votes for the next proposal.

## Remove an admin

The ledger removes the key from the admin list.
The account stays registered. Its balance and its account nonce do not change.
The account can still send and receive transfers.

The admins can remove any admin, even an admin that signed the proposal.

**The ledger does not protect the last admin.**
If the admins remove the last admin, the admin list is empty.
Then no proposal can get enough votes, and no account can be registered.
The ledger has no way to repair this.
Transfers between registered accounts continue to work.

## Errors

| Error | Cause |
|---|---|
| `InvalidAdminKey` | `admin_public_key` is not 32 bytes. |
| `AdminAlreadyExists` | For `AddAdmin`: the key is already an admin. |
| `NotAdmin` | For `RemoveAdmin`: the key is not an admin. |

These errors are change errors. The ledger stores the block and the new governance nonce.
The ledger returns `Ok(ProposalFailed(error))`. The admin list does not change.

For the general proposal errors, see [governance.md](governance.md).
