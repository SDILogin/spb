# Block

Status: the ledger checks all the rules in this file.

A block is an ordered list of signed transactions.
Each block links to the block before it.
The first element of the chain is the genesis, not a block. See [genesis.md](genesis.md).

Peers sign each block. A peer is an approved node that creates blocks.
The genesis gives the list of peer public keys.

## Signed block

The ledger receives a block as `SignedBlock` bytes.

| Field | Value |
|---|---|
| `payload` | The encoded `Block` bytes. |
| `signatures` | The list of `BlockSignature` messages. |

Each `BlockSignature` has these fields:

| Field | Value |
|---|---|
| `public_key` | The public key of the peer (32 bytes). |
| `signature` | The Ed25519 signature of the `payload` bytes (64 bytes). |

To sign a block, a peer signs the `payload` bytes with its private key.
The ledger checks each signature against the same `payload` bytes.
It does not encode the block again.

## Block fields

| Field | Value |
|---|---|
| `height` | The position of the block in the chain. The genesis has height 0. The first block has height 1. |
| `previous_block_hash` | The hash of the previous block (32 bytes). The first block uses the hash of the genesis bytes. |
| `transactions` | The list of `SignedTransaction` messages, in order. |

## Block hash

The block hash is the Blake2b-256 hash of the `payload` bytes, as the ledger receives them.
The block hash does not include the signatures.
The ledger stores the full `SignedBlock` bytes. It does not encode them again.

Two nodes can receive the same block with different valid lists of signatures.
Both nodes calculate the same block hash, so the next block links on both nodes.

The hash of the genesis is the Blake2b-256 hash of the genesis bytes.

## Rules

The ledger accepts a block only if all these rules are true:

1. The block has one or more signatures.
2. Each signature is from a peer in the genesis list.
3. Each signature is a valid signature of the `payload` bytes.
4. More than half of the peers signed the block.
   The ledger counts each peer one time, also if the peer signed two times.
5. `height` is the last height plus 1.
6. `previous_block_hash` is the hash of the last block, or of the genesis for the first block.
7. The block has one or more transactions.
8. Each transaction is valid. See [transfer.md](transfer.md), [mint.md](mint.md), [account_registration.md](account_registration.md), and [admin.md](admin.md).

Examples for rule 4:

| Peers | Signatures that the ledger needs |
|---|---|
| 1 | 1 |
| 2 | 2 |
| 3 | 2 |
| 4 | 3 |

## Apply

The ledger applies the transactions in the order of the list.
A transaction can use the result of an earlier transaction in the same block.
For example, an admin can mint to an account, and that account can then transfer the money in one block.

If one transaction is rejected, the ledger rejects the full block.
A rejected block does not change any balance, nonce, admin, height, or hash.

The same transaction two times in one block gets `InvalidNonce`.
Because of this, the full block is rejected.

## Errors

The ledger checks a block in this order and stops at the first error:

| Error | Cause |
|---|---|
| `InvalidBlock` | The bytes are not a valid `SignedBlock` message. |
| `UnsignedBlock` | The block has no signatures. |
| `InvalidAccount` | A signature public key is not 32 bytes. |
| `NotPeerSignature` | A signature public key is not in the peer list. |
| `InvalidSignature` | A signature is not 64 bytes, or it is not a valid signature of the `payload` bytes. |
| `NotEnoughSignatures` | Half of the peers or fewer signed the block. |
| `InvalidBlock` | The `payload` bytes are not a valid `Block` message. |
| `EmptyBlock` | The block has no transactions. |
| `InvalidHeight` | The height is not the last height plus 1. |
| `InvalidPreviousHash` | The previous hash is not the hash of the last block. |
| A transaction error | A transaction in the block is rejected. The error tells which transaction and why. |

## Out of scope

- Consensus: the steps that peers use to agree on the next block before they sign it.
- A change of the peer list after the genesis.
- A block time. The ledger cannot check a time without rules for peers.
- Storage of blocks on disk.
