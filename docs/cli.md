# Command-line tool

The `spb` command-line tool makes keys, the genesis file, and signed transactions.
It also sends signed transactions to a peer.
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
| `spb submit --transaction <FILE> --url <URL>` | Sends a transaction file to a peer. See [transport.md](transport.md). | `transaction accepted` when the peer applied the transaction. |
| `spb balance --key <KEY_FILE> --url <URL>` | Reads the account of the key from a peer. | The balance of the account. |
| `spb nonce --key <KEY_FILE> --url <URL>` | Reads the account of the key from a peer. | The last nonce of the account. Use this value plus 1 as the next `--nonce`. |

## Options

| Option | Meaning |
|---|---|
| `--peer <HEX>` | The public key of a peer. Use the option one time for each peer. The genesis must have one or more peers. |
| `--admin <HEX>` | In `genesis`: the public key of an admin. Use the option one time for each admin. Admins are optional. |
| `--admin <KEY_FILE>` | In `register-account`: the private key file of the admin that signs the transaction. |
| `--key <KEY_FILE>` | In `pubkey`, `balance`, and `nonce`: a private key file. `balance` and `nonce` use only its public key. |
| `--account <HEX>` | The public key of the new account. |
| `--nonce <N>` | The last nonce of the admin plus 1. The first nonce of an account is 1. See [transfer.md](transfer.md). |
| `--created-at-ms <MS>` | The time of the genesis or of the transaction in Unix milliseconds. The default is the current time. |
| `--transaction <FILE>` | A file from `register-account`. |
| `--url <URL>` | The URL of the peer, with the scheme. For example, `http://localhost:50051`. Without `http://`, the connection fails. |
| `--force` | Replaces an existing file. Without this option, the tool does not change an existing file. |

A public key is 32 bytes. In hex, it is 64 characters.

## Files

| File | Content |
|---|---|
| Private key file | The 32-byte Ed25519 private key, in hex, on one line. Only the owner of the file can read it. |
| Genesis file | The bytes of the `Genesis` message. See [genesis.md](genesis.md). |
| Transaction file | The bytes of the `SignedTransaction` message. See [account_registration.md](account_registration.md). |

Keep each private key secret.
A person with the private key can sign as that peer or that admin.

All peers must use the same genesis file.
The genesis hash shows whether two files are the same.

## Example

Make the keys of two peers and one admin.
Then make the genesis:

```bash
mkdir network
spb keygen --out network/peer1.key
spb keygen --out network/peer2.key
spb keygen --out network/admin.key
spb genesis \
  --peer <PEER1_HEX> \
  --peer <PEER2_HEX> \
  --admin <ADMIN_HEX> \
  --out network/genesis.bin
```

Replace `<PEER1_HEX>`, `<PEER2_HEX>`, and `<ADMIN_HEX>` with the public keys from the `keygen` output.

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

Send the registration to a peer.
The peer accepts it only if the genesis has one peer. See [transport.md](transport.md).

```bash
spb submit --transaction alice-registration.bin --url http://localhost:50051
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
