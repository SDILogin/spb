# Simple Permissioned Blockchain

An educational blockchain written in Rust.
Admins register accounts and vote on minting and membership changes.
Peers verify signed transactions and replay blocks to rebuild the ledger.

## Quick start

Use stable Rust with Cargo on Linux or macOS. Run from the repository root.

```sh
cargo build --locked --workspace
cargo test --locked --workspace
./target/debug/spb --help
```

## Two-peer demo

Start Docker and run `./scripts/test_peer_bootstrap.py` with Python 3, Cargo and
`grpcurl` installed on the host. The script builds the peer image, runs two
containers on a temporary Docker network and removes both containers and the
network when the test finishes.

Alice mints 10 tokens, transfers 2 to Bob and adds a second peer.
After startup synchronization, both peers report height 4, Alice’s balance
of 8 and Bob’s balance of 2.

## Current limits

The ledger lives in memory and peers synchronize only at startup.
Adding a second peer stops block production because the transport cannot
yet collect both signatures. Use a local test network. gRPC runs without TLS.

## Agent policy

- Agents must not generate code for core logic.
- Agents may generate a test only if a similar test already exists in the project.
- LLMs generate documentation and other project text.
- Outside tests, LLM-assisted code generation is limited to trivial boilerplate,
  such as mapping enum variants to strings.

[Project scope](docs/MANIFEST.md) · [CLI](docs/cli.md) · [Peer setup](docs/transport.md) · [Docker](docs/deploy.md)
