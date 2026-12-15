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
| `SPB_GENESIS_FILE` | The path of the genesis file. | No default. The variable is necessary. |
| `SPB_PEER_PRIVATE_KEY_FILE` | The path of the private key file of the peer. | No default. The variable is necessary. |

Use the `spb` command-line tool to make the genesis file and the key file. See [cli.md](cli.md).

## Start

At start, the peer does these steps:

1. It reads the private key file and calculates its public key.
2. It reads the genesis file and makes the ledger. See [genesis.md](genesis.md).
3. It checks that its public key is in the peer list of the genesis.
4. It starts the gRPC server.

If one step fails, the peer stops and shows an error.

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
