# Block

Status: the ledger checks the height, the previous hash, and the transactions.
The ledger does not reject empty blocks yet.

A block is an ordered list of signed transactions.
Each block links to the block before it.
The first element of the chain is the genesis, not a block. See [genesis.md](genesis.md).

## Fields

| Field | Value |
|---|---|
| `height` | The position of the block in the chain. The genesis has height 0. The first block has height 1. |
| `previous_block_hash` | The hash of the previous block (32 bytes). The first block uses the hash of the genesis bytes. |
| `transactions` | The list of `SignedTransaction` messages, in order. |

## Block hash

The block hash is the Blake2b-256 hash of the encoded block bytes.
The ledger hashes the bytes as it receives them.
It does not encode the block again.

The ledger keeps the hash of the last block that it applied.

## Rules

The ledger accepts a block only if all these rules are true:

1. `height` is the last height plus 1.
2. `previous_block_hash` is the hash of the last block, or of the genesis for the first block.
3. The block has one or more transactions.
4. Each transaction is valid. See [transfer.md](transfer.md), [mint.md](mint.md), [account_registration.md](account_registration.md), and [admin.md](admin.md).

## Apply

The ledger applies the transactions in the order of the list.
A transaction can use the result of an earlier transaction in the same block.
For example, an admin can mint to an account, and that account can then transfer the money in one block.

If one transaction is rejected, the ledger rejects the full block.
A rejected block does not change any balance, nonce, admin, height, or hash.

The same transaction two times in one block gets `InvalidNonce`.
Because of this, the full block is rejected.

## Errors

| Error | Cause |
|---|---|
| `InvalidBlock` | The bytes are not a valid `Block` message. |
| `InvalidHeight` | The height is not the last height plus 1. |
| `InvalidPreviousHash` | The previous hash is not the hash of the last block. |
| `EmptyBlock` | The block has no transactions. |
| A transaction error | A transaction in the block is rejected. The error tells which transaction and why. |

## Out of scope

- Peer signatures on blocks. They come with consensus.
- A `SignedBlock` wrapper with a `hash` field. It comes with peer signatures.
- A block time. The ledger cannot check a time without rules for peers.
- Storage of blocks on disk.
