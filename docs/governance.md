# Governance

A governance proposal changes the rules of the ledger.
A proposal can add or remove an admin, add or remove a peer, or mint money.

A proposal is not a transaction.
The admins sign a proposal off the chain.
Then the peers put the signed proposal in a block. That block has no transactions.
See [block.md](block.md).

## Payload

A proposal is a `GovernanceProposalPayload` message
from the `iroha.governance.v1` package:

| Field | Value |
|---|---|
| `label` | The bytes of the text `iroha.governance.v1.GovernanceProposalPayload`. |
| `created_at_ms` | The Unix time in milliseconds. |
| `sender` | Not used by the ledger. |
| `nonce` | The last governance nonce plus 1. |
| `kind` | One of `AddAdmin`, `RemoveAdmin`, `AddPeer`, `RemovePeer`, or `Mint`. |

For each kind, see:

- `AddAdmin` and `RemoveAdmin`: [admin.md](admin.md).
- `Mint`: [mint.md](mint.md).
- `AddPeer` and `RemovePeer`: the section [Peers](#peers) below.

## Label

An admin key signs proposals and also transactions.
Protobuf bytes do not contain the message name.
Without a label, the bytes of a signed transaction can also decode as a proposal.

For example, an admin signs a transfer to Bob. The bytes decode as `AddAdmin` for Bob.
Bob can then send the transfer bytes and the admin signature as a proposal.

The `label` field stops this.
A transaction has the label `iroha.transfer.v1.TransactionPayload`.
The ledger rejects a proposal with any other label, even an empty label.

## Signatures

1. Encode the `GovernanceProposalPayload` to bytes.
2. Put the bytes in `SignedGovernanceProposal.payload`.
3. Each admin signs the bytes with the admin private key (Ed25519).
4. For each signature, add an `AdminSignature` to `SignedGovernanceProposal.signatures`.
   It has the admin `public_key` (32 bytes) and the `signature` (64 bytes).

The ledger checks the signatures against the payload bytes.
The ledger does not encode the payload again.

## Votes

Each valid admin signature is one vote.
The ledger needs votes from more than half of the admins.

| Admins | Votes that the ledger needs |
|---|---|
| 1 | 1 |
| 2 | 2 |
| 3 | 2 |
| 4 | 3 |

The ledger ignores these signatures. They are not votes:

- A signature from a key that is not an admin.
- A signature with a public key that is not 32 bytes.
- A signature that is not 64 bytes, or that is not valid for the payload.
- A second signature from the same admin.

If the admin list is empty, no proposal can get enough votes.

## Nonce

The ledger stores one governance nonce. The genesis sets it to 0.
Each proposal must have the last governance nonce plus 1.
After the kind check passes, the ledger stores the new governance nonce.
The ledger stores the new governance nonce even if the change of the proposal fails later.

This stops the replay of a failed proposal. For example:

1. The admins sign "Mint 100 to Carol, nonce 1". Carol has no account.
2. The mint fails with `InvalidRecipient`. The ledger stores the block. The governance nonce becomes 1.
3. Later, Carol gets an account. Carol sends the same proposal again.
4. The ledger rejects it with `InvalidNonce`. Carol does not get the money.

If a proposal is sent two times, the second proposal gets `InvalidNonce`.
A new nonce changes the payload bytes.
Then the old signatures are not valid.

## Peers

`AddPeer` and `RemovePeer` have one field:

| Field | Value |
|---|---|
| `peer_public_key` | The public key of the peer to add or to remove (32 bytes). |

`AddPeer` adds the key to the peer list.
`RemovePeer` removes the key from the peer list.
The ledger does not remove the last peer.
Without peers, no block can get enough signatures. See [block.md](block.md).

## Errors

If a `SignedGovernanceProposal` does not decode, the full block is invalid. The error is `InvalidFormat`.

The ledger checks a proposal in this order. It stops at the first error.
There are two groups of errors.

Proposal check errors. The ledger rejects the block and returns `Err(Proposal(error))`.
The governance nonce does not change.

| Error | Cause |
|---|---|
| `InvalidFormat` | The `payload` bytes are not a valid `GovernanceProposalPayload` message. |
| `InvalidLabel` | The label is not `iroha.governance.v1.GovernanceProposalPayload`. |
| `InvalidNonce` | The nonce is not the last governance nonce plus 1. |
| `UnsignedProposal` | The proposal has no signatures. |
| `NotEnoughVotes` | Half of the admins or fewer signed the proposal. |
| `MissingKind` | The payload has no kind message. |

Change errors. The ledger stores the block and the new governance nonce.
The ledger returns `Ok(ProposalFailed(error))`. The admin list, the peer list, and the balances do not change.
For the change errors of each kind, see [admin.md](admin.md), [mint.md](mint.md), and the table below.

Peer errors:

| Error | Cause |
|---|---|
| `InvalidPeerKey` | `peer_public_key` is not 32 bytes. |
| `PeerAlreadyExists` | For `AddPeer`: the key is already in the peer list. |
| `NotPeer` | For `RemovePeer`: the key is not in the peer list. |
| `LastPeer` | For `RemovePeer`: the key is the last peer. |


## Out of scope

- A time limit for a proposal.
