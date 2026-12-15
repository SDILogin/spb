# Command-line tool

The `spb` command-line tool makes keys, the genesis file, and signed transactions.
It also creates and signs governance proposals, submits transactions and proposals, and reads peer state.
The `cli` crate has the tool.

Build and run the tool:

```bash
cargo run -p cli -- <COMMAND>
```

## Commands

| Command | Action | Output |
|---|---|---|
| `spb keygen --out <FILE>` | Makes a new key pair. Writes the private key to `<FILE>`. | The public key in hex. |
| `spb pubkey --key <FILE>` | Reads a private key file. | The public key in hex. |
| `spb genesis --peer <HEX> [--admin <HEX>] [--created-at-ms <MS>] --out <FILE>` | Makes the genesis and writes its bytes to `<FILE>`. | The genesis hash in hex. |
| `spb show-genesis <FILE>` | Reads a genesis file. | The time, the admin keys, the peer keys, and the genesis hash. |
| `spb register-account --admin <KEY_FILE> --account <HEX> --nonce <N> [--created-at-ms <MS>] --out <FILE>` | Makes an account registration. The admin signs it. Writes the `SignedTransaction` bytes to `<FILE>`. | The transaction hash in hex. |
| `spb transfer --key <KEY_FILE> --recipient <HEX> --amount <N> --nonce <N> [--created-at-ms <MS>] --out <FILE> [--force]` | Signs a [transfer](transfer.md) with the sender’s key and writes the transaction to a file. | The transaction hash in hex. |
| `spb show-transaction --file <FILE>` | [Inspects a signed transaction](#inspect-a-transaction) offline. | Transaction details, stored hash, hash status and signature status. |
| `spb submit-transaction --transaction <FILE> --url <URL>` | Sends a transaction file to a peer. See [transport.md](transport.md). | `transaction accepted` when the peer applied the transaction. |
| `spb balance --key <KEY_FILE> --url <URL>` | Reads the account of the key from a peer. | The balance of the account. |
| `spb nonce --key <KEY_FILE> --url <URL>` | Reads the account of the key from a peer. | The last nonce of the account. Use this value plus 1 as the next `--nonce`. |
| `spb governance-nonce --url <URL>` | Reads the shared governance nonce. | The last governance nonce. |
| `spb create-proposal --type mint --key <KEY_FILE> --recipient <HEX> --amount <N> --nonce <N> [--created-at-ms <MS>] --out <FILE>` | Writes an unsigned [mint proposal](mint.md). | `mint proposal generated` |
| `spb create-proposal --type add_admin --key <KEY_FILE> --admin-pub-key <HEX> --nonce <N> [--created-at-ms <MS>] --out <FILE>` | Writes an unsigned proposal to [add an admin](admin.md#add-an-admin). | `add admin proposal generated` |
| `spb create-proposal --type remove_admin --key <KEY_FILE> --admin-pub-key <HEX> --nonce <N> [--created-at-ms <MS>] --out <FILE>` | Writes an unsigned proposal to [remove an admin](admin.md#remove-an-admin). | `remove admin proposal generated` |
| `spb create-proposal --type add_peer --key <KEY_FILE> --peer-pub-key <HEX> --nonce <N> [--created-at-ms <MS>] --out <FILE>` | Writes an unsigned proposal to [add a peer](#peer-proposals). | `add peer proposal generated` |
| `spb create-proposal --type remove_peer --key <KEY_FILE> --peer-pub-key <HEX> --nonce <N> [--created-at-ms <MS>] --out <FILE>` | Writes an unsigned proposal to [remove a peer](#peer-proposals). | `remove peer proposal generated` |
| `spb show-proposal --file <FILE>` | [Inspects a proposal](#inspect-a-proposal) offline. | Proposal details, payload hash and signature status for each public key. |
| `spb sign-proposal --proposal <FILE> --key <KEY_FILE> --out <FILE>` | Adds an admin signature to the existing signatures. | No output on success. |
| `spb submit-proposal --proposal <FILE> --url <URL>` | Sends the signed proposal to a peer. | `proposal accepted` if the change succeeded. |

## Options

| Option | Meaning |
|---|---|
| `--peer <HEX>` | The public key of a peer. Use the option one time for each peer. The genesis must have one or more peers. |
| `--admin <HEX>` | In `genesis`: the public key of an admin. Use the option one time for each admin. Admins are optional. |
| `--admin <KEY_FILE>` | In `register-account`: the private key file of the admin that signs the transaction. |
| `--key <KEY_FILE>` | A private key file. `create-proposal` uses its public key as the sender. `sign-proposal` uses the private key to sign. |
| `--account <HEX>` | The public key of the new account. |
| `--nonce <N>` | For registration or transfer, use the signing account’s nonce plus 1. For a proposal, use the shared governance nonce plus 1. Both start at 0. |
| `--created-at-ms <MS>` | The time of the genesis, transaction or proposal in Unix milliseconds. The default is the current time. |
| `--transaction <FILE>` | A file from `register-account` or `transfer`. |
| `--type <TYPE>` | Use `mint` with `--recipient` and `--amount`. Use `add_admin` or `remove_admin` with `--admin-pub-key`. Use `add_peer` or `remove_peer` with `--peer-pub-key`. |
| `--admin-pub-key <HEX>` | Public key of the admin to add or remove. The key can belong to an existing account. |
| `--peer-pub-key <HEX>` | Public key of the peer to add or remove. |
| `--recipient <HEX>` | Public key of a registered account. |
| `--amount <N>` | Amount to mint or transfer. The ledger requires a positive value. |
| `--file <FILE>` | A signed transaction for `show-transaction` or a proposal for `show-proposal`. |
| `--proposal <FILE>` | A file from `create-proposal` or `sign-proposal`. |
| `--url <URL>` | The URL of the peer, with the scheme. For example, `http://localhost:50051`. Without `http://`, the connection fails. |
| `--force` | Allows `keygen`, `genesis`, `register-account` and `transfer` to replace an existing file. |

**Warning** — `create-proposal` and `sign-proposal` always replace the output file. Use a separate path for each file.

A public key is 32 bytes. In hex, it is 64 characters.

## Files

| File | Content |
|---|---|
| Private key file | The 32-byte Ed25519 private key, in hex, on one line. Only the owner of the file can read it. |
| Genesis file | The bytes of the `Genesis` message. See [genesis.md](genesis.md). |
| Transaction file | The bytes of the `SignedTransaction` message. See [registration](account_registration.md) and [transfer](transfer.md). |
| Proposal file | An encoded `SignedGovernanceProposal`. The signature list starts empty. See [governance.md](governance.md). |

Keep each private key secret.
A person with the private key can sign as that peer or that admin.

All peers must use the same genesis file.
The genesis hash shows whether two files are the same.

## Example

Make keys for one peer and one admin.
Then make the genesis:

```bash
mkdir network
spb keygen --out network/peer1.key
spb keygen --out network/admin.key
spb genesis \
  --peer <PEER1_HEX> \
  --admin <ADMIN_HEX> \
  --out network/genesis.bin
```

Replace `<PEER1_HEX>` and `<ADMIN_HEX>` with the public keys from the `keygen` output.

Make a key for a new account. Then the admin signs its registration:

```bash
spb keygen --out alice.key
spb register-account \
  --admin network/admin.key \
  --account <ALICE_HEX> \
  --nonce 1 \
  --out alice-registration.bin
```

Replace `<ALICE_HEX>` with the public key from the `keygen` output.
The admin uses nonce 1 for its first transaction, nonce 2 for the next, and so on.

Start the peer with this genesis and peer key as described in [transport.md](transport.md). Send the registration to the peer.
The peer can commit it only if it is the sole current peer. See [transport.md](transport.md).

```bash
spb submit-transaction --transaction alice-registration.bin --url http://localhost:50051
```

If the peer rejects the transaction, the tool shows the cause and exits with code 1.
For example, if the same file is sent two times, the second time gives this error:

```
error: InvalidArgument: invalid transaction: InvalidNonce
```

Read the last nonce of the admin from the peer. The next transaction uses this value plus 1:

```bash
spb nonce --key network/admin.key --url http://localhost:50051
```

If the peer has no account for the key, the tool shows this error:

```
error: NotFound: account not found
```

## Inspect a transaction

Use the file from `register-account` or `transfer`. Inspection needs no private key or running peer.

```bash
spb show-transaction --file alice-registration.bin
```

Both transaction types show the sender, nonce, UTC timestamp, label and stored transaction hash.
A registration also shows the new account’s public key. A transfer shows the recipient and amount.

The CLI checks the original payload bytes twice.

- `Hash: valid` means the stored hash matches the Blake2b-256 hash of the payload. A mismatch also prints the computed hash.
- `Signature: valid` means the sender’s Ed25519 signature verifies against the payload. Changing only the stored hash leaves the signature valid.

Check both results before submitting. The command exits successfully even if either check reports
`invalid`. It exits with code 1 if it cannot read or decode the file, the transaction label is wrong,
the kind is missing or the timestamp is out of range. The ledger still checks permissions,
account registration, balances and nonces when you submit the transaction.

## Mint to the registered account

With the peer from the example above, the single admin can approve a mint.
The registration used the admin account nonce. The first governance proposal still uses nonce 1.

```bash
URL=http://localhost:50051
ALICE=$(spb pubkey --key alice.key)
LAST=$(spb governance-nonce --url "$URL")
spb create-proposal --type mint --key network/admin.key --recipient "$ALICE" --amount 100 --nonce "$((LAST + 1))" --out mint.bin
spb show-proposal --file mint.bin
spb sign-proposal --proposal mint.bin --key network/admin.key --out signed-mint.bin
spb show-proposal --file signed-mint.bin
spb submit-proposal --proposal signed-mint.bin --url "$URL"
spb balance --key alice.key --url "$URL"
```

Alice's balance is now 100. With several admins, pass each signed file to the next admin
until more than half of the admins have signed the same payload.

If submission fails, the CLI exits with code 1. A rejected proposal leaves the nonce unchanged.
If the peer stored the block but the mint failed, the nonce advanced.
Read the governance nonce again before creating a replacement proposal.

## Inspect a proposal

Run `spb show-proposal --file mint.bin` before signing. Check the proposal type, target public key,
mint amount if present, sender, label, governance nonce and UTC timestamp.

The payload hash is the Blake2b-256 hash of the original payload bytes, printed in hex.
Adding signatures leaves this hash unchanged. Compare the hash before and after signing
to check that the payload stayed the same.

An unsigned proposal shows `No signatures`. Otherwise, the CLI lists each public key in hex
with `valid` or `invalid`. It verifies each Ed25519 signature against the original payload bytes.
A malformed key or signature counts as invalid. The CLI continues checking the other entries.

A successful exit means the CLI could display the proposal. Check each signature status separately.
Only the ledger can check current admin membership, the governance nonce and the voting majority.
Duplicate signatures from the same admin count as one vote. See [governance](governance.md#votes).

## Transfer from Alice to Bob

Continue with the same peer and `URL`. Register Bob using the admin’s next account nonce.
Alice then signs a transfer using her own nonce.

```bash
BOB=$(spb keygen --out bob.key)
LAST=$(spb nonce --key network/admin.key --url "$URL")
spb register-account --admin network/admin.key --account "$BOB" --nonce "$((LAST + 1))" --out bob-registration.bin
spb submit-transaction --transaction bob-registration.bin --url "$URL"

LAST=$(spb nonce --key alice.key --url "$URL")
spb transfer --key alice.key --recipient "$BOB" --amount 25 --nonce "$((LAST + 1))" --out transfer.bin
spb show-transaction --file transfer.bin
spb submit-transaction --transaction transfer.bin --url "$URL"
spb balance --key alice.key --url "$URL"
spb balance --key bob.key --url "$URL"
```

After submission, Alice has 75 and Bob has 25. Only Alice’s nonce advances for the transfer.
Submitting the same file again returns `InvalidNonce` and leaves both accounts unchanged.

## Add and remove an admin

Continue with the same peer and `URL`. The only current admin can approve adding Alice.
Use Alice’s public key as the target and the current admin’s key to sign.

```bash
ALICE=$(spb pubkey --key alice.key)
LAST=$(spb governance-nonce --url "$URL")
spb create-proposal --type add_admin --key network/admin.key --admin-pub-key "$ALICE" --nonce "$((LAST + 1))" --out add.bin
spb sign-proposal --proposal add.bin --key network/admin.key --out add-signed.bin
spb submit-proposal --proposal add-signed.bin --url "$URL"
```

There are now two admins. Both must sign the next proposal to reach a majority.
To remove Alice, read the new governance nonce and pass the first signed file to Alice for her signature.

```bash
LAST=$(spb governance-nonce --url "$URL")
spb create-proposal --type remove_admin --key network/admin.key --admin-pub-key "$ALICE" --nonce "$((LAST + 1))" --out remove.bin
spb sign-proposal --proposal remove.bin --key network/admin.key --out first-vote.bin
spb sign-proposal --proposal first-vote.bin --key alice.key --out both-votes.bin
spb submit-proposal --proposal both-votes.bin --url "$URL"
```

Alice keeps her account, balance and account nonce. She can still transfer funds.
**Keep at least one admin.** Removing the last admin permanently prevents account registration and governance changes.

## Peer proposals

**Adding a second peer stops further block production with the current transport.**
Each peer signs its own block and cannot collect other peers’ signatures.
With two peers, both must sign each new block, including a block to remove a peer.
Admin signatures approve the proposal. They do not count as peer signatures on the block.

The following example creates and signs a proposal without submitting it.
It uses the same admin and `URL` as the examples above.

```bash
PEER2=$(spb keygen --out network/peer2.key)
LAST=$(spb governance-nonce --url "$URL")
spb create-proposal --type add_peer --key network/admin.key --peer-pub-key "$PEER2" --nonce "$((LAST + 1))" --out add-peer.bin
spb sign-proposal --proposal add-peer.bin --key network/admin.key --out add-peer-signed.bin
```

To prepare a removal proposal, use `--type remove_peer` and the current peer’s public key.
Read the governance nonce again before creating the proposal.

If the ledger stores a proposal to remove the last peer, the CLI reports `LastPeer`.
The peer stays in the list and the governance nonce advances.
If the block lacks peer signatures, the CLI reports `NotEnoughSignatures` and the nonce stays unchanged.
See [peer rules](governance.md#peers) and [proposal submission](transport.md#submit-a-governance-proposal).
