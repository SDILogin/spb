# Command-line tool

The `spb` command-line tool makes keys and the genesis file.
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

## Options

| Option | Meaning |
|---|---|
| `--peer <HEX>` | The public key of a peer. Use the option one time for each peer. The genesis must have one or more peers. |
| `--admin <HEX>` | The public key of an admin. Use the option one time for each admin. Admins are optional. |
| `--created-at-ms <MS>` | The time of the genesis in Unix milliseconds. The default is the current time. |
| `--force` | Replaces an existing file. Without this option, `keygen` and `genesis` do not change an existing file. |

A public key is 32 bytes. In hex, it is 64 characters.

## Files

| File | Content |
|---|---|
| Private key file | The 32-byte Ed25519 private key, in hex, on one line. Only the owner of the file can read it. |
| Genesis file | The bytes of the `Genesis` message. See [genesis.md](genesis.md). |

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
