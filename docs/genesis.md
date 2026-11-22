# Genesis

The genesis is the first element of the chain.
It gives the start state of the ledger.

The genesis is a `Genesis` message. It is not a `Block` and it is not a transaction.
The genesis has no sender and no signature.
The peer operators agree on the genesis bytes before the network starts.

## Fields

| Field | Value |
|---|---|
| `created_at_ms` | The Unix time in milliseconds. |
| `admins_public_keys` | The list of admin public keys (32 bytes each). |
| `peers_public_keys` | The list of peer public keys (32 bytes each). The list must have one or more keys. |

## Result

The ledger makes each key in the list an admin.
The ledger registers an account for each admin with balance 0 and nonce 0.
The ledger accepts a block only if the keys in the peer list signed it. See [block.md](block.md).
A peer key is not an account. A peer cannot send transactions unless its key is also registered.
The ledger stores the genesis bytes as the first element of the chain.
The ledger does not encode the genesis again.

The genesis has height 0.
The first block after the genesis has height 1. See [block.md](block.md).

A ledger cannot exist without a genesis.
A chain has only one genesis.

To change the admin list later, see [admin.md](admin.md).
The peer list cannot change after the genesis.

## Errors

| Error | Cause |
|---|---|
| `InvalidGenesis` | The bytes are not a valid `Genesis` message, or the peer list is empty. |
| `InvalidAccount` | An admin public key or a peer public key is not 32 bytes. |

If the genesis is rejected, the ledger is not created.
