# Transport

Peers send messages to each other with gRPC.
The `transport` crate has the gRPC server of a peer.
The file `transport/proto/spb/transport/v1/peer.proto` defines the service.

## Peer service

The service name is `spb.transport.v1.PeerService`.

| Call | Request | Response |
|---|---|---|
| `SubmitTransaction` | `SubmitTransactionRequest` | `SubmitTransactionResponse`. It has no fields. |
| `SubmitProposal` | `SubmitProposalRequest` | `SubmitProposalResponse` |
| `GetGovernanceNonce` | `GetGovernanceNonceRequest` (empty) | `GetGovernanceNonceResponse` |
| `GetHeight` | `GetHeightRequest`. It has no fields. | `GetHeightResponse` |
| `GetBlocks` | `GetBlocksRequest` | A stream of `GetBlocksResponse` messages. |
| `GetAccount` | `GetAccountRequest` | `GetAccountResponse` |

## Submit a transaction

`SubmitTransactionRequest` has this field:

| Field | Value |
|---|---|
| `transaction` | The encoded `SignedTransaction` bytes. See [transfer.md](transfer.md) and [account_registration.md](account_registration.md). |

When a peer receives a transaction, it does these steps:

1. It makes the next block with only this transaction.
2. It signs the `payload` bytes of the block with its private key.
3. It applies the block to its ledger. See [block.md](block.md).

The peer applies one block at a time.
If two transactions arrive at the same time, the second waits for the first block.

The ledger accepts a block only if more than half of the peers signed it.
The peer adds only its own signature.
A single signature is enough only when the signer is the sole current peer.
The ledger uses the peer list from before the block to check its signatures.
A block that adds a second peer can therefore succeed, but the next block needs both signatures.
The transport cannot yet collect the second signature. See [peer proposals](cli.md#peer-proposals).

The peer returns one of these results:

| Result | Cause |
|---|---|
| OK | The ledger stored the block. |
| `INVALID_ARGUMENT` | The bytes are not a valid `SignedTransaction` message, or the ledger rejected the transaction. The message gives the cause, for example `InvalidNonce`. |
| `INTERNAL` | The ledger rejected the block for a different cause, for example `NotEnoughSignatures`. |

## Submit a governance proposal

`SubmitProposalRequest.payload` contains the complete encoded `SignedGovernanceProposal`,
including the signatures. The peer builds and signs a block containing only this proposal.
The same peer signature requirement applies as for transactions.

| Result | Ledger effect |
|---|---|
| OK, `error` absent | The ledger stores the block, advances the governance nonce and applies the change. |
| OK, `error` present | The ledger stores the block and advances the nonce. The change failed. The field gives the cause, for example `ZeroAmount`. |
| `INVALID_ARGUMENT` | The bytes are malformed or the proposal failed validation, for example `InvalidNonce`. The ledger stays unchanged. |
| `INTERNAL` | The ledger rejected the block, for example because of `NotEnoughSignatures`. The ledger stays unchanged. |

`GetGovernanceNonceResponse.nonce` is the last [governance nonce](governance.md).
It starts at 0 and is shared by all admins. Account nonces are independent.

## Read blocks and accounts

`GetHeightResponse` has this field:

| Field | Value |
|---|---|
| `height` | The height of the last block in the ledger of the peer. The genesis has height 0. See [block.md](block.md). |

`GetBlocksRequest` has this field:

| Field | Value |
|---|---|
| `height` | The peer sends the blocks after this height. It does not send the block at this height. |

Each `GetBlocksResponse` has this field:

| Field | Value |
|---|---|
| `block` | The `SignedBlock` bytes of one block. The bytes are the same bytes that the ledger received. |

The peer sends the blocks in the order of their height.
The stream does not contain the genesis.
If `height` is the last height or more, the stream is empty.

`GetAccountRequest` has this field:

| Field | Value |
|---|---|
| `address` | The public key of the account (32 bytes). |

`GetAccountResponse` has these fields:

| Field | Value |
|---|---|
| `nonce` | The last nonce of the account. A new account has nonce 0. See [transfer.md](transfer.md). |
| `balance` | The balance of the account. |

The peer returns one of these results:

| Result | Cause |
|---|---|
| OK | The ledger has the account. |
| `INVALID_ARGUMENT` | The address is not 32 bytes. |
| `NOT_FOUND` | The ledger has no account with this address. |

Any client can read any account. The call does not check a signature.
All transfers are also visible to any client through `GetBlocks`.

## Configuration

| Environment variable | Value | Default |
|---|---|---|
| `SPB_LISTEN_ADDRESS` | The IP address and the port of the gRPC server. | `0.0.0.0:50051` |
| `SPB_BOOTSTRAP_PEER_ADDRESS` | URL of a peer to synchronize from, including the scheme, for example `http://127.0.0.1:50051`. | Unset. Start from genesis alone. |
| `SPB_GENESIS_FILE` | The path of the genesis file. | No default. The variable is necessary. |
| `SPB_PEER_PRIVATE_KEY_FILE` | The path of the private key file of the peer. | No default. The variable is necessary. |

Use the `spb` command-line tool to make the genesis file and the key file. See [cli.md](cli.md).

## Start

1. Read the local private key and derive its public key.
2. Build the ledger from the local [genesis file](genesis.md).
3. If `SPB_BOOTSTRAP_PEER_ADDRESS` is set, synchronize from that peer.
4. Check that the local public key belongs to the current peer list.
5. Start the gRPC server.

If any step fails, the server does not start.

## Startup synchronization

Leave `SPB_BOOTSTRAP_PEER_ADDRESS` unset for the first peer.
To join later, use the same original genesis file. The existing peer must first commit
an `AddPeer` proposal for the joining peer’s public key. Keep the existing peer running
because it stores its blocks in memory.

For example, to start the second peer on the same machine after adding it:

```bash
SPB_LISTEN_ADDRESS=127.0.0.1:50052 \
SPB_BOOTSTRAP_PEER_ADDRESS=http://127.0.0.1:50051 \
SPB_GENESIS_FILE=network/genesis.bin \
SPB_PEER_PRIVATE_KEY_FILE=network/peer2.key \
cargo run -p transport
```

The joining peer reads the remote height with `GetHeight`. If it is behind, it calls
`GetBlocks` with its local height and applies the original signed blocks in order.
The ledger checks each block against the state from the previous height.
A failed governance change still stores the block and advances the governance nonce,
so replay continues. An invalid block, a gRPC error or a stream ending below the
advertised height stops startup.

After each stream, the joining peer checks the remote height again. If more blocks
are available, it opens a new stream from the height it has reached.

Synchronization runs only at startup. Equal heights alone do not prove that two
peers have the same history. If there are no blocks, the first block’s previous hash
cannot be used to check the genesis. Use a trusted bootstrap peer.

**The current transport cannot collect signatures from multiple peers.** After a
second peer joins, both can serve queries, but neither can commit another block alone.

## Run in Docker

See [deploy.md](deploy.md).

## Call the service

Use `grpcurl` to call a peer:

```bash
grpcurl -plaintext \
  -import-path transport/proto \
  -proto spb/transport/v1/peer.proto \
  localhost:50051 \
  spb.transport.v1.PeerService/GetHeight
```

The server does not use TLS, so `grpcurl` needs the `-plaintext` option.
