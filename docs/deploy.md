# Deploy

This file shows how to run one peer in Docker.
The peer is the `transport` binary. See [transport.md](transport.md).

## Peer isolation

Run each peer in a separate container with its own private key and read-only
`/config` directory. All peers use the same genesis file.

The current peer keeps the ledger in memory. The example below needs no data volume.
When peers use [persistent storage](storage.md), follow these rules.

- Give each peer a dedicated writable Docker volume, separate from `/config`.
  Only one container may use that volume at a time, including during restarts.
- Keep unrelated files out of the storage directory. At startup, `Storage::new`
  removes regular `.tmp` files from the storage directory and its `blocks/` subdirectory.
- Initialize storage once per peer startup, before any writes. A second initialization
  could delete a temporary file while the peer is writing it.

## Before you start

Build the `spb` command-line tool:

```bash
cargo build -p cli
```

The tool is then in `./target/debug/spb`. See [cli.md](cli.md).

## 1. Make the keys and the genesis

Run these commands from the root folder of the repository:

```bash
mkdir -p network/peer1
PEER1=$(./target/debug/spb keygen --out network/peer1/peer.key)
ADMIN=$(./target/debug/spb keygen --out network/admin.key)
./target/debug/spb genesis --peer "$PEER1" --admin "$ADMIN" --out network/peer1/genesis.bin
```

Each peer has its own folder. The folder contains only the files that the peer reads:

| File | Content |
|---|---|
| `network/peer1/peer.key` | The private key of the peer. |
| `network/peer1/genesis.bin` | The genesis. All peers use the same genesis file. |
| `network/admin.key` | The private key of the admin. It is not in the folder of the peer, so the container cannot read it. |

A peer accepts a submitted transaction only if the genesis has one peer.
See [transport.md](transport.md).

## 2. Build the image

```bash
docker build -t spb-transport .
```

The image contains the `transport` binary, but no keys and no genesis.
Build the image again after each change to the code.

## 3. Start the peer

```bash
docker run -d --name spb-peer1 -p 50051:50051 \
  -v "$PWD/network/peer1:/config:ro" \
  -e SPB_GENESIS_FILE=/config/genesis.bin \
  -e SPB_PEER_PRIVATE_KEY_FILE=/config/peer.key \
  spb-transport
```

If the peer cannot start, the container stops. To see the error, use `docker logs spb-peer1`.

## 4. Check the peer

Register an account and send the registration to the peer:

```bash
ALICE=$(./target/debug/spb keygen --out network/alice.key)
./target/debug/spb register-account --admin network/admin.key --account "$ALICE" --nonce 1 \
  --out network/alice-registration.bin
./target/debug/spb submit-transaction --transaction network/alice-registration.bin --url http://localhost:50051
```

The last command shows `transaction accepted`.

## Change the files

The peer reads the key and the genesis only when it starts.
After you change a file in `network/peer1`, restart the container:

```bash
docker restart spb-peer1
```

The ledger is in memory only.
Without a bootstrap peer, each restart resets the ledger to genesis.
To replay blocks from a running peer, pass `-e SPB_BOOTSTRAP_PEER_ADDRESS=http://peer1:50051`
using a hostname reachable from the container. Both peers must use the same genesis file.
See [startup synchronization](transport.md#startup-synchronization).

## Stop the peer

```bash
docker rm -f spb-peer1
```
