# Transport

Peers send messages to each other with gRPC.
The `transport` crate has the gRPC server of a peer.
The file `transport/proto/spb/transport/v1/peer.proto` defines the service.

## Peer service

The service name is `spb.transport.v1.PeerService`.

| Call | Request | Response |
|---|---|---|
| `GetHeight` | `GetHeightRequest`. It has no fields. | `GetHeightResponse` |

`GetHeightResponse` has this field:

| Field | Value |
|---|---|
| `height` | The height of the last block in the ledger of the peer. The genesis has height 0. See [block.md](block.md). |

## Configuration

| Environment variable | Value | Default |
|---|---|---|
| `SPB_LISTEN_ADDRESS` | The IP address and the port of the gRPC server. | `0.0.0.0:50051` |

## Run in Docker

Run these commands from the root folder of the repository:

```bash
docker build -t spb-transport .
docker run -d --name spb-peer -p 50051:50051 spb-transport
```

The `-p` option connects port 50051 of the computer to port 50051 of the container.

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
