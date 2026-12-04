use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use crypto::{KeyPair, hash};
use data_model::spb::v1::Genesis;
use prost::Message;

/// Creates keys and the genesis for a spb network.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Writes a new private key to a file and prints its public key in hex.
    Keygen {
        #[arg(long)]
        out: PathBuf,
        /// Overwrites the file if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Prints the public key in hex of a private key file.
    Pubkey {
        #[arg(long)]
        key: PathBuf,
    },
    /// Writes the genesis bytes to a file and prints the genesis hash in hex.
    Genesis {
        /// Public key of a peer in hex. Repeat for each peer.
        #[arg(long = "peer", required = true)]
        peers: Vec<String>,
        /// Public key of an admin in hex. Repeat for each admin.
        #[arg(long = "admin")]
        admins: Vec<String>,
        /// Unix time in milliseconds. The default is the current time.
        #[arg(long)]
        created_at_ms: Option<u64>,
        #[arg(long)]
        out: PathBuf,
        /// Overwrites the file if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Prints the content and the hash of a genesis file.
    ShowGenesis { file: PathBuf },
}

fn main() {
    if let Err(error) = run(Args::parse().command) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Keygen { out, force } => {
            let key_pair = KeyPair::generate();
            let secret_hex = hex::encode(key_pair.secret_bytes()) + "\n";
            write_file(&out, secret_hex.as_bytes(), force)?;
            println!("{}", hex::encode(key_pair.public_key()));
        }
        Command::Pubkey { key } => {
            let key_pair = read_key_pair(&key)?;
            println!("{}", hex::encode(key_pair.public_key()));
        }
        Command::Genesis {
            peers,
            admins,
            created_at_ms,
            out,
            force,
        } => {
            let created_at_ms = created_at_ms.unwrap_or_else(current_time_ms);
            let genesis_bytes = genesis_bytes(&peers, &admins, created_at_ms)?;
            write_file(&out, &genesis_bytes, force)?;
            println!("{}", hex::encode(hash(&genesis_bytes)));
        }
        Command::ShowGenesis { file } => {
            let genesis_bytes =
                std::fs::read(&file).map_err(|error| format!("{}: {error}", file.display()))?;
            let genesis = Genesis::decode(genesis_bytes.as_slice())
                .map_err(|_| format!("{}: not a valid genesis", file.display()))?;
            println!("created_at_ms: {}", genesis.created_at_ms);
            for admin in &genesis.admins_public_keys {
                println!("admin: {}", hex::encode(admin));
            }
            for peer in &genesis.peers_public_keys {
                println!("peer: {}", hex::encode(peer));
            }
            println!("hash: {}", hex::encode(hash(&genesis_bytes)));
        }
    }
    Ok(())
}

fn genesis_bytes(
    peers: &[String],
    admins: &[String],
    created_at_ms: u64,
) -> Result<Vec<u8>, String> {
    if peers.is_empty() {
        return Err("the genesis needs at least one peer".to_string());
    }
    let genesis = Genesis {
        created_at_ms,
        admins_public_keys: parse_public_keys(admins)?,
        peers_public_keys: parse_public_keys(peers)?,
    };
    Ok(genesis.encode_to_vec())
}

fn parse_public_keys(keys_hex: &[String]) -> Result<Vec<Vec<u8>>, String> {
    keys_hex
        .iter()
        .map(|key_hex| parse_32_bytes(key_hex).map(|key| key.to_vec()))
        .collect()
}

fn parse_32_bytes(value_hex: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(value_hex.trim()).map_err(|_| format!("not valid hex: {value_hex}"))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| format!("not 32 bytes (64 hex characters): {value_hex}"))
}

fn read_key_pair(path: &Path) -> Result<KeyPair, String> {
    let secret_hex =
        std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let secret_bytes = parse_32_bytes(&secret_hex)
        .map_err(|_| format!("{}: not a valid private key file", path.display()))?;
    Ok(KeyPair::from_secret_bytes(&secret_bytes))
}

fn write_file(path: &Path, bytes: &[u8], force: bool) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).mode(0o600);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    file.write_all(bytes)
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time is before 1970")
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("spb-cli-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn genesis_bytes_decode_to_the_given_keys() {
        let peer_key = KeyPair::generate().public_key();
        let admin_key = KeyPair::generate().public_key();

        let bytes = genesis_bytes(&[hex::encode(peer_key)], &[hex::encode(admin_key)], 42).unwrap();
        let genesis = Genesis::decode(bytes.as_slice()).unwrap();

        assert_eq!(genesis.created_at_ms, 42);
        assert_eq!(genesis.peers_public_keys, vec![peer_key.to_vec()]);
        assert_eq!(genesis.admins_public_keys, vec![admin_key.to_vec()]);
    }

    #[test]
    fn genesis_without_peers_is_rejected() {
        assert!(genesis_bytes(&[], &[], 0).is_err());
    }

    #[test]
    fn key_with_wrong_length_is_rejected() {
        assert!(parse_32_bytes("abcd").is_err());
    }

    #[test]
    fn key_with_invalid_hex_is_rejected() {
        assert!(parse_32_bytes(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn written_key_file_gives_the_same_key_pair() {
        let path = temp_path("key");
        let key_pair = KeyPair::generate();
        write_file(
            &path,
            hex::encode(key_pair.secret_bytes()).as_bytes(),
            false,
        )
        .unwrap();

        let read_key_pair = read_key_pair(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        assert_eq!(read_key_pair.public_key(), key_pair.public_key());
    }

    #[test]
    fn write_file_does_not_overwrite_without_force() {
        let path = temp_path("no-force");
        write_file(&path, b"first", false).unwrap();

        let second_write = write_file(&path, b"second", false);
        let content = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        assert!(second_write.is_err());
        assert_eq!(content, b"first");
    }

    #[test]
    fn write_file_overwrites_with_force() {
        let path = temp_path("force");
        write_file(&path, b"first", false).unwrap();
        write_file(&path, b"second", true).unwrap();

        let content = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        assert_eq!(content, b"second");
    }
}
