# Project Manifest

## What is this?

A small permissioned blockchain.
It is a simple version of Hyperledger Iroha.
It is a playground project for learning and testing ideas.

## Goal

Keep only the base features a permissioned blockchain needs.
Keep the code small and easy to read.

## What "permissioned" means

- Only known and approved nodes can join the network.
- Only users with the right permission can do an action.
- Everyone in the network can trust the data, but not everyone can write it.

## Core features

1. **Peers**: approved nodes that run the network.
2. **Accounts**: users with keys. Each account signs its transactions.
3. **Domains**: groups of accounts and assets.
4. **Assets**: things that can be created, sent, and burned.
5. **Roles and permissions**: rules about who can do what.
6. **Transactions**: signed lists of instructions.
7. **Blocks**: ordered groups of transactions, linked by hashes.
8. **Consensus**: approved peers agree on the next block.
9. **Queries**: read the current state of the chain.
10. **Genesis block**: the first block. It sets the start state.

## Principles

- **Simple first.** Add a feature only when the base needs it.
- **Protobuf for data.** All messages and stored data use Protocol Buffers. There is no custom serialization.
- **Small and clear code.** A new developer should understand it fast.
- **Safe by default.** Every action is checked against permissions.

## Out of scope

- No SDKs. Clients talk to the node directly.
- No custom serialization format.
- No transaction fees.
- No NPoS mode (Nominated Proof of Stake). Only the permissioned peer set is used.

## Reference

The original project is Hyperledger Iroha.
Use it as a guide. Do not copy its full feature set.
