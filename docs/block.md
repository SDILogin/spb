# Block

Status: the ledger checks all the rules in this file.

A block has one of two contents: an ordered list of signed transactions, or one governance proposal.
A block cannot have both. Each block links to the block before it.
The first element of the chain is the genesis. It is not a block. See [genesis.md](genesis.md).

Peers sign each block. A peer is an approved node that creates blocks.
The genesis gives the first list of peer public keys. Governance proposals can change this list. See [governance.md](governance.md).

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
The ledger does not encode the block again.

## Block fields

| Field | Value |
|---|---|
| `height` | The position of the block in the chain. The genesis has height 0. The first block has height 1. |
| `previous_block_hash` | The hash of the previous block (32 bytes). The first block uses the hash of the genesis bytes. |
| `content` | One of `signed_transaction_list` or `signed_governance_proposal`. |

`signed_transaction_list` is a `SignedTransactionList` message.
Its `transactions` field is the list of `SignedTransaction` messages, in order.

`signed_governance_proposal` is one `SignedGovernanceProposal` message. See [governance.md](governance.md).

## Block hash

The block hash is the Blake2b-256 hash of the `payload` bytes, as the ledger receives them.
The block hash does not include the signatures.
The ledger stores the full `SignedBlock` bytes. The ledger does not encode them again.

Two nodes can receive the same block with different lists of valid signatures.
Both nodes calculate the same block hash, so the next block links on both nodes.

The hash of the genesis is the Blake2b-256 hash of the genesis bytes.

## Rules

The ledger accepts a block only if all these rules are true:

1. The block has one or more signatures.
2. Each signature is from a key in the peer list.
3. Each signature is a valid signature of the `payload` bytes.
4. More than half of the peers signed the block.
   The ledger counts each peer one time, even if the peer signed two times.
5. `height` is the last height plus 1.
6. `previous_block_hash` is the hash of the last block. For the first block, it is the hash of the genesis.
7. The block has a content.
8. For a transaction list: the list has one or more transactions.
   Each transaction is valid. See [transfer.md](transfer.md) and [account_registration.md](account_registration.md).
9. For a proposal: the proposal is valid. See [governance.md](governance.md).

Examples for rule 4:

| Peers | Signatures that the ledger needs |
|---|---|
| 1 | 1 |
| 2 | 2 |
| 3 | 2 |
| 4 | 3 |

## Apply

For a proposal, the ledger checks the label, the nonce, the votes, and the kind.
If one of these checks fails, the ledger rejects the full block.
If all checks pass, the ledger stores the block and the new governance nonce.
Then the ledger applies the change of the proposal.
The change can fail. The block stays stored.
See [governance.md](governance.md).

For a transaction list, the ledger applies the transactions in the order of the list.
A transaction can use the result of an earlier transaction in the same block.
For example, an admin registers an account. A transfer to that account can follow in the same block.

If the ledger rejects one transaction, it rejects the full block.
A rejected block does not change any balance, account nonce, height, or hash.

If a block has the same transaction two times, the second transaction gets `InvalidNonce`.
Then the ledger rejects the full block.

## Result

`apply_block` returns one of these values:

| Value | Meaning |
|---|---|
| `Ok(Applied)` | The ledger stored the block and applied all its changes. |
| `Ok(ProposalFailed(error))` | The ledger stored the block, but the change of the proposal failed. `error` gives the cause. |
| `Err(error)` | The ledger rejected the block. See the errors below. |

## Errors

The ledger checks a block in this order. It stops at the first error.

| Error | Cause |
|---|---|
| `InvalidFormat` | The bytes are not a valid `SignedBlock` message. |
| `UnsignedBlock` | The block has no signatures. |
| `InvalidPeerKey` | A signature public key is not 32 bytes. |
| `NotPeerSignature` | A signature public key is not in the peer list. |
| `InvalidSignature` | A signature is not 64 bytes, or it is not a valid signature of the `payload` bytes. |
| `NotEnoughSignatures` | Half of the peers or fewer signed the block. |
| `InvalidFormat` | The `payload` bytes are not a valid `Block` message. |
| `InvalidHeight` | The height is not the last height plus 1. |
| `InvalidPreviousHash` | The previous hash is not the hash of the last block. |
| `EmptyBlock` | The block has no content, or the transaction list is empty. |
| `Transaction(error)` | The ledger rejects a transaction in the block. `error` gives the cause. |
| `Proposal(error)` | The proposal fails the label, nonce, vote, or kind checks. `error` gives the cause. |

## Read blocks

`blocks_after(height)` gives the stored `SignedBlock` bytes of each block after `height`, in order.
The bytes are the same bytes that the ledger received.
For example, `blocks_after(0)` gives all blocks. It does not give the genesis.
If `height` is the last height or more, the list is empty.

`block_at(height)` gives the stored bytes at `height`.
For height 0, it gives the genesis bytes. For a later height, it gives the `SignedBlock` bytes.
If no block has this height, it gives `None`.

`last_block_hash()` gives the hash of the last block. If the ledger has no blocks, it gives the hash of the genesis.
Use this hash as `previous_block_hash` of the next block.

## Out of scope

- Consensus: the steps that peers use to agree on the next block before they sign it.
- A block time. The ledger cannot check a time without rules for peers.
- Disk access. The separate [storage crate](storage.md) handles block files.
