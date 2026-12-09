# Transport

Peers send messages to each other with gRPC.
The `transport` crate has the gRPC server of a peer.
The file `transport/proto/spb/transport/v1/peer.proto` defines the service.

## Peer service

The service name is `spb.transport.v1.PeerService`.

| Call | Request | Response |
|---|---|---|
| `GetHeight` | `GetHeightRequest`. It has no fields. | `GetHeightResponse` |
| `GetBlocks` | `GetBlocksRequest` | A stream of `GetBlocksResponse` messages. |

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

Put the genesis file and the key file in one folder, for example `network`.
Then run these commands from the root folder of the repository:

```bash
docker build -t spb-transport .
docker run -d --name spb-peer -p 50051:50051 \
  -v "$PWD/network:/config:ro" \
  -e SPB_GENESIS_FILE=/config/genesis.bin \
  -e SPB_PEER_PRIVATE_KEY_FILE=/config/peer1.key \
  spb-transport
```

| Option | Meaning |
|---|---|
| `-p 50051:50051` | Connects port 50051 of the computer to port 50051 of the container. |
| `-v "$PWD/network:/config:ro"` | Shows the `network` folder in the container as `/config`. The container cannot change the files. |
| `-e` | Sets an environment variable in the container. |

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
