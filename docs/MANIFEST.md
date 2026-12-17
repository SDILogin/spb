# Project Manifest

## What is this?

A small permissioned blockchain, inspired by Hyperledger Iroha.
It is a playground project for learning and testing ideas.

## Goal

Keep only the base features a permissioned blockchain needs.
Keep the code small and easy to read.

## What "permissioned" means

- Only known and approved nodes can join the network.
- Only users with the right permission can do an action.
- Everyone in the network can trust the data, but not everyone can write it.

## Core features

Done:

1. **Peers**: approved nodes that sign blocks. See [block.md](block.md).
2. **Accounts**: users with keys. Each account has one balance and signs its transactions.
3. **Admins**: the only role. Admins register accounts and vote on proposals. See [admin.md](admin.md).
4. **Transactions**: signed messages. Each transaction has one kind: a transfer or an account registration.
5. **Governance proposals**: changes to admins, peers, or money, approved by a majority of admins. See [governance.md](governance.md).
6. **Blocks**: a list of transactions or one proposal, linked by hashes.
7. **Genesis**: the first element of the chain. It is not a block. It sets the first admins and peers. See [genesis.md](genesis.md).
8. **Peer bootstrap** — At startup, a peer can download blocks from another peer over gRPC and validate them locally. See [startup synchronization](transport.md#startup-synchronization).
9. **File storage** — The [storage crate](storage.md) saves and restores genesis and block bytes. The peer still runs in memory.

Planned:

1. **Roles and permissions**: more roles than admin.
2. **Consensus**: approved peers agree on the next block.
3. **Queries**: read the state of the chain.
4. **Peer networking** — Peers maintain gRPC connections and exchange newly committed blocks while running.

## Principles

- **Simple first.** Add a feature only when the base needs it.
- **Protobuf for data.** All messages and stored data use Protocol Buffers. There is no custom serialization.
- **Small and clear code.** A new developer should understand it fast.
- **Safe by default.** Every action is checked against permissions.

## Out of scope

- No SDKs.
- No custom serialization format.
- No transaction fees.
- No NPoS mode (Nominated Proof of Stake). Only the permissioned peer set is used.

## Reference

The original project is Hyperledger Iroha.
Use it as a guide. Do not copy its full feature set.
