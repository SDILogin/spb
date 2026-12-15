use chrono::{DateTime, Utc};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use data_model::spb::governance::v1::{
    AddAdmin, AddPeer, AdminSignature, GovernanceProposalPayload, Mint, RemoveAdmin, RemovePeer,
    SignedGovernanceProposal, governance_proposal_payload,
};
use transport::spb::transport::v1::peer_service_client::PeerServiceClient;
use transport::spb::transport::v1::{
    GetAccountRequest, GetAccountResponse, GetGovernanceNonceRequest, SubmitProposalRequest,
    SubmitTransactionRequest,
};

use clap::{Parser, Subcommand};
use crypto::{KeyPair, hash};
use data_model::spb::transfer::v1::transaction_payload::Kind;
use data_model::spb::transfer::v1::{
    AccountRegistration, SignedTransaction, TransactionPayload, Transfer,
};
use data_model::spb::v1::Genesis;
use prost::Message;

const TRANSACTION_LABEL: &str = "spb.transfer.v1.TransactionPayload";

/// Manages keys, genesis files, transactions and governance proposals for SPB.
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
    /// Signs a transfer and writes it to a file for submit-transaction.
    Transfer {
        /// Sender's private key file.
        #[arg(long)]
        key: PathBuf,
        /// Public key of the registered recipient in hex.
        #[arg(long)]
        recipient: String,
        /// Positive amount to transfer.
        #[arg(long)]
        amount: u64,
        /// Sender's last account nonce plus one.
        #[arg(long)]
        nonce: u64,
        /// Unix time in milliseconds. The default is the current time.
        #[arg(long)]
        created_at_ms: Option<u64>,
        /// Destination for the signed transaction.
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
    /// Writes a signed account registration to the output file.
    RegisterAccount {
        #[arg(long = "admin")]
        admin_key: PathBuf,

        #[arg(long = "account")]
        account_pub_key_hex: String,

        #[arg(long)]
        nonce: u64,

        #[arg(long)]
        created_at_ms: Option<u64>,

        #[arg(long)]
        out: PathBuf,

        /// Overwrites the file if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Displays a transfer or account registration and checks its hash and signature offline.
    ShowTransaction {
        /// File containing a signed transaction.
        #[arg(long)]
        file: PathBuf,
    },
    /// Sends a signed transaction file to a peer.
    SubmitTransaction {
        /// File with the signed transaction bytes.
        #[arg(long)]
        transaction: PathBuf,
        /// URL of the peer, with the scheme. Example: http://localhost:50051.
        #[arg(long)]
        url: String,
    },
    /// Prints the balance of the account of a private key file.
    Balance {
        /// Private key file of the account.
        #[arg(long)]
        key: PathBuf,
        /// URL of the peer, with the scheme. Example: http://localhost:50051.
        #[arg(long)]
        url: String,
    },
    /// Prints the last nonce of the account of a private key file.
    Nonce {
        /// Private key file of the account.
        #[arg(long)]
        key: PathBuf,
        /// URL of the peer, with the scheme. Example: http://localhost:50051.
        #[arg(long)]
        url: String,
    },
    /// Prints the last governance nonce shared by all admins.
    GovernanceNonce {
        /// URL of the peer, with the scheme. Example: http://localhost:50051.
        #[arg(long)]
        url: String,
    },
    /// Creates an unsigned mint, admin or peer proposal. Replaces the output file if it exists.
    CreateProposal {
        /// Private key file used to derive the sender address.
        #[arg(long)]
        key: PathBuf,

        /// Proposal type. Supported values are mint, add_admin, remove_admin, add_peer and remove_peer.
        #[arg(long = "type")]
        proposal_type: String,

        /// Public key in hex. Required for add_admin and remove_admin.
        #[arg(long)]
        admin_pub_key: Option<String>,

        /// Public key in hex. Required for add_peer and remove_peer.
        #[arg(long)]
        peer_pub_key: Option<String>,

        /// Last governance nonce plus one, independent of the account nonce.
        #[arg(long)]
        nonce: u64,

        /// Amount to mint. Required for mint.
        #[arg(long)]
        amount: Option<u64>,

        /// Public key of a registered account in hex. Required for mint.
        #[arg(long)]
        recipient: Option<String>,

        #[arg(long)]
        created_at_ms: Option<u64>,

        #[arg(long)]
        out: PathBuf,
    },
    /// Adds an admin signature. Replaces the output file if it exists.
    SignProposal {
        #[arg(long)]
        proposal: PathBuf,

        #[arg(long)]
        key: PathBuf,

        #[arg(long)]
        out: PathBuf,
    },
    /// Displays proposal details and verifies each signature offline.
    ShowProposal {
        #[arg(long)]
        file: PathBuf,
    },
    /// Sends a signed governance proposal to a peer.
    SubmitProposal {
        #[arg(long)]
        proposal: PathBuf,

        /// URL of the peer, with the scheme. Example: http://localhost:50051.
        #[arg(long)]
        url: String,
    },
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
        Command::Transfer {
            key,
            recipient,
            amount,
            nonce,
            created_at_ms,
            out,
            force,
        } => {
            let key_pair = read_key_pair(&key)?;

            let created_at_ms = created_at_ms.unwrap_or_else(current_time_ms);
            let sender = key_pair.public_key().to_vec();
            let recipient = parse_32_bytes(&recipient)?.to_vec();
            let transfer = Transfer { recipient, amount };
            let kind = Some(Kind::Transfer(transfer));
            let transaction_payload = TransactionPayload {
                label: TRANSACTION_LABEL.as_bytes().to_vec(),
                created_at_ms,
                sender,
                nonce,
                kind,
            };
            let payload = transaction_payload.encode_to_vec();
            let hash = hash(&payload).to_vec();
            let signature = key_pair.sign(&payload).to_vec();
            let signed_transaction = SignedTransaction {
                payload,
                hash,
                signature,
            };
            let transaction_bytes = signed_transaction.encode_to_vec();
            write_file(&out, &transaction_bytes, force)?;

            println!("{}", hex::encode(signed_transaction.hash));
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
        Command::RegisterAccount {
            admin_key,
            account_pub_key_hex,
            nonce,
            created_at_ms,
            out,
            force,
        } => {
            let created_at_ms = created_at_ms.unwrap_or_else(current_time_ms);
            let key_pair = read_key_pair(&admin_key)?;

            let account = parse_32_bytes(&account_pub_key_hex)?.to_vec();
            let account_registration = AccountRegistration { account };
            let kind_account_registration = Kind::AccountRegistration(account_registration);
            let transaction_payload = TransactionPayload {
                label: TRANSACTION_LABEL.as_bytes().to_vec(),
                created_at_ms,
                sender: key_pair.public_key().to_vec(),
                nonce,
                kind: Some(kind_account_registration),
            };
            let payload: Vec<u8> = transaction_payload.encode_to_vec();
            let payload_hash = hash(&payload).to_vec();
            let signature = key_pair.sign(&payload).to_vec();
            let signed_transaction = SignedTransaction {
                payload,
                hash: payload_hash,
                signature,
            };
            write_file(&out, &signed_transaction.encode_to_vec(), force)?;

            println!("hash: {}", hex::encode(signed_transaction.hash));
        }

        Command::ShowTransaction { file } => show_transaction(&file)?,
        Command::SubmitTransaction { transaction, url } => {
            tokio::runtime::Runtime::new()
                .map_err(|error| format!("cannot start the async runtime: {error}"))?
                .block_on(submit_transaction(url, &transaction))?;

            println!("transaction accepted");
        }

        Command::Balance { key, url } => {
            let balance = tokio::runtime::Runtime::new()
                .map_err(|error| format!("cannot start the async runtime: {error}"))?
                .block_on(get_account_info(url, &key))?
                .balance;

            println!("{balance}");
        }

        Command::Nonce { key, url } => {
            let nonce = tokio::runtime::Runtime::new()
                .map_err(|error| format!("cannot start the async runtime: {error}"))?
                .block_on(get_account_info(url, &key))?
                .nonce;

            println!("{nonce}");
        }

        Command::GovernanceNonce { url } => {
            let nonce = tokio::runtime::Runtime::new()
                .map_err(|error| format!("cannot start the async runtime: {error}"))?
                .block_on(get_governance_nonce(url))?;

            println!("{nonce}")
        }

        Command::CreateProposal {
            key,
            proposal_type,
            admin_pub_key,
            peer_pub_key,
            nonce,
            amount,
            recipient,
            created_at_ms,
            out,
        } => match proposal_type.as_str() {
            "mint" => {
                let sender_key_pair = read_key_pair(&key)?;
                let sender: [u8; 32] = sender_key_pair.public_key();
                let Some(recipient) = recipient else {
                    return Err("recipient param is mandatory for the mint".to_string());
                };
                let recipient: [u8; 32] = parse_32_bytes(&recipient)?;
                let Some(amount) = amount else {
                    return Err("amount param is mandatory for the mint".to_string());
                };
                let mint_proposal_bytes =
                    generate_mint_proposal(sender, recipient, amount, nonce, created_at_ms);
                write_file(&out, &mint_proposal_bytes, true)?;

                println!("mint proposal generated");
            }
            "add_admin" => {
                let sender_key_pair = read_key_pair(&key)?;
                let sender: [u8; 32] = sender_key_pair.public_key();
                let Some(admin_pub_key) = admin_pub_key else {
                    return Err(
                        "admin_pub_key param is mandatory for add admin proposal".to_string()
                    );
                };
                let admin_pub_key: [u8; 32] = parse_32_bytes(&admin_pub_key)?;
                let add_admin_proposal_bytes =
                    generate_add_admin_proposal(sender, admin_pub_key, nonce, created_at_ms);
                write_file(&out, &add_admin_proposal_bytes, true)?;

                println!("add admin proposal generated");
            }
            "remove_admin" => {
                let sender_key_pair = read_key_pair(&key)?;
                let sender: [u8; 32] = sender_key_pair.public_key();
                let Some(admin_pub_key) = admin_pub_key else {
                    return Err(
                        "admin_pub_key param is mandatory for remove admin proposal".to_string()
                    );
                };
                let admin_pub_key: [u8; 32] = parse_32_bytes(&admin_pub_key)?;
                let remove_admin_proposal_bytes =
                    generate_remove_admin_proposal(sender, admin_pub_key, nonce, created_at_ms);
                write_file(&out, &remove_admin_proposal_bytes, true)?;

                println!("remove admin proposal generated");
            }
            "add_peer" => {
                let sender_key_pair = read_key_pair(&key)?;
                let sender: [u8; 32] = sender_key_pair.public_key();
                let Some(peer_pub_key) = peer_pub_key else {
                    return Err("peer_pub_key param is mandatory for add peer proposal".to_string());
                };
                let peer_pub_key: [u8; 32] = parse_32_bytes(&peer_pub_key)?;
                let add_peer_proposal_bytes =
                    generate_add_peer_proposal(sender, peer_pub_key, nonce, created_at_ms);
                write_file(&out, &add_peer_proposal_bytes, true)?;

                println!("add peer proposal generated");
            }
            "remove_peer" => {
                let sender_key_pair = read_key_pair(&key)?;
                let sender: [u8; 32] = sender_key_pair.public_key();
                let Some(peer_pub_key) = peer_pub_key else {
                    return Err(
                        "peer_pub_key param is mandatory for remove peer proposal".to_string()
                    );
                };
                let peer_pub_key: [u8; 32] = parse_32_bytes(&peer_pub_key)?;
                let remove_peer_proposal_bytes =
                    generate_remove_peer_proposal(sender, peer_pub_key, nonce, created_at_ms);
                write_file(&out, &remove_peer_proposal_bytes, true)?;

                println!("remove peer proposal generated");
            }
            _ => return Err(format!("unknown proposal type {proposal_type}")),
        },
        Command::ShowProposal { file } => {
            let file_bytes =
                fs::read(&file).map_err(|error| format!("{}: {error}", file.display()))?;
            let proposal = SignedGovernanceProposal::decode(file_bytes.as_slice())
                .map_err(|error| format!("invalid signed proposal: {error}"))?;
            // Signatures and the hash cover the original bytes, including unknown protobuf fields.
            let payload_bytes = proposal.payload.as_slice();
            let payload = GovernanceProposalPayload::decode(payload_bytes)
                .map_err(|error| format!("invalid proposal payload: {error}"))?;
            let label = std::str::from_utf8(&payload.label)
                .map_err(|error| format!("invalid proposal label: {error}"))?;
            let datetime = utc_timestamp(payload.created_at_ms)?;
            let Some(kind) = payload.kind else {
                return Err("Kind not set in GovernanceProposalPayload".to_string());
            };
            match kind {
                governance_proposal_payload::Kind::AddAdmin(add_admin) => {
                    println!("Proposal: Add admin");
                    let admin_pub_key_hex = hex::encode(add_admin.admin_public_key);
                    println!("Admin public key: {admin_pub_key_hex}");
                }
                governance_proposal_payload::Kind::RemoveAdmin(remove_admin) => {
                    println!("Proposal: Remove admin");
                    let admin_pub_key_hex = hex::encode(remove_admin.admin_public_key);
                    println!("Admin public key: {admin_pub_key_hex}");
                }
                governance_proposal_payload::Kind::AddPeer(add_peer) => {
                    println!("Proposal: Add peer");
                    let peer_pub_key_hex = hex::encode(add_peer.peer_public_key);
                    println!("Peer public key: {peer_pub_key_hex}");
                }
                governance_proposal_payload::Kind::RemovePeer(remove_peer) => {
                    println!("Proposal: Remove peer");
                    let peer_pub_key_hex = hex::encode(remove_peer.peer_public_key);
                    println!("Peer public key: {peer_pub_key_hex}");
                }
                governance_proposal_payload::Kind::Mint(mint) => {
                    println!("Proposal: Mint");
                    let recipient = hex::encode(mint.recipient);
                    println!("Recipient: {recipient}");
                    println!("Amount: {}", mint.amount);
                }
            }

            println!("Label: {}", label.escape_debug());
            println!("Payload hash: {}", hex::encode(hash(payload_bytes)));

            let sender = hex::encode(payload.sender);
            println!("Sender: {sender}");

            let nonce = payload.nonce;
            println!("Nonce: {nonce}");

            println!("Timestamp: {datetime}");

            if proposal.signatures.is_empty() {
                println!("No signatures");
            } else {
                println!("Signatures:");
                for entry in &proposal.signatures {
                    let status =
                        signature_status(&entry.public_key, payload_bytes, &entry.signature);
                    println!("{}: {status}", hex::encode(&entry.public_key));
                }
            }
        }
        Command::SignProposal { proposal, key, out } => {
            let admin_key_pair = read_key_pair(&key)?;
            let proposal_bytes =
                fs::read(&proposal).map_err(|error| format!("{}: {error}", proposal.display()))?;
            let signed_governance_proposal =
                SignedGovernanceProposal::decode(proposal_bytes.as_slice())
                    .map_err(|error| format!("{error}"))?;
            let payload = signed_governance_proposal.payload;
            let Ok(governance_proposal_payload) =
                GovernanceProposalPayload::decode(payload.as_slice())
            else {
                return Err("failed to parse proposal".to_string());
            };

            if governance_proposal_payload.label != b"spb.governance.v1.GovernanceProposalPayload" {
                let label = governance_proposal_payload.label;
                return Err(format!("wrong label {label:?}"));
            }

            if governance_proposal_payload.kind.is_none() {
                return Err("unknown governance proposal kind".to_string());
            }

            let signature = admin_key_pair.sign(&payload);
            let admin_signature = AdminSignature {
                public_key: admin_key_pair.public_key().to_vec(),
                signature: signature.to_vec(),
            };
            let mut signatures = signed_governance_proposal.signatures;
            signatures.push(admin_signature);

            let signed_governance_proposal = SignedGovernanceProposal {
                payload,
                signatures,
            };
            let signed_governance_proposal_bytes = signed_governance_proposal.encode_to_vec();
            write_file(&out, &signed_governance_proposal_bytes, true)?;
        }
        Command::SubmitProposal { proposal, url } => {
            tokio::runtime::Runtime::new()
                .map_err(|error| format!("cannot start the async runtime: {error}"))?
                .block_on(submit_proposal(url, &proposal))?;

            println!("proposal accepted");
        }
    }
    Ok(())
}

fn generate_add_peer_proposal(
    sender: [u8; 32],
    peer: [u8; 32],
    nonce: u64,
    created_at_ms: Option<u64>,
) -> Vec<u8> {
    let peer_public_key = peer.to_vec();
    let add_peer = AddPeer { peer_public_key };
    let kind = governance_proposal_payload::Kind::AddPeer(add_peer);
    generate_unsigned_governance_proposal(sender, nonce, created_at_ms, kind)
}

fn generate_remove_peer_proposal(
    sender: [u8; 32],
    peer: [u8; 32],
    nonce: u64,
    created_at_ms: Option<u64>,
) -> Vec<u8> {
    let peer_public_key = peer.to_vec();
    let remove_peer = RemovePeer { peer_public_key };
    let kind = governance_proposal_payload::Kind::RemovePeer(remove_peer);
    generate_unsigned_governance_proposal(sender, nonce, created_at_ms, kind)
}

fn generate_add_admin_proposal(
    sender: [u8; 32],
    admin: [u8; 32],
    nonce: u64,
    created_at_ms: Option<u64>,
) -> Vec<u8> {
    let admin_public_key = admin.to_vec();
    let add_admin = AddAdmin { admin_public_key };
    let kind = governance_proposal_payload::Kind::AddAdmin(add_admin);
    generate_unsigned_governance_proposal(sender, nonce, created_at_ms, kind)
}

fn generate_remove_admin_proposal(
    sender: [u8; 32],
    admin: [u8; 32],
    nonce: u64,
    created_at_ms: Option<u64>,
) -> Vec<u8> {
    let admin_public_key = admin.to_vec();
    let remove_admin = RemoveAdmin { admin_public_key };
    let kind = governance_proposal_payload::Kind::RemoveAdmin(remove_admin);
    generate_unsigned_governance_proposal(sender, nonce, created_at_ms, kind)
}

fn generate_mint_proposal(
    sender: [u8; 32],
    recipient: [u8; 32],
    amount: u64,
    nonce: u64,
    created_at_ms: Option<u64>,
) -> Vec<u8> {
    let recipient = recipient.to_vec();
    let mint = Mint { recipient, amount };
    let kind = governance_proposal_payload::Kind::Mint(mint);
    generate_unsigned_governance_proposal(sender, nonce, created_at_ms, kind)
}

fn generate_unsigned_governance_proposal(
    sender: [u8; 32],
    nonce: u64,
    created_at_ms: Option<u64>,
    kind: governance_proposal_payload::Kind,
) -> Vec<u8> {
    let label = b"spb.governance.v1.GovernanceProposalPayload".to_vec();
    let created_at_ms = created_at_ms.unwrap_or_else(current_time_ms);
    let sender = sender.to_vec();
    let payload = GovernanceProposalPayload {
        label,
        created_at_ms,
        sender,
        nonce,
        kind: Some(kind),
    };
    let signed_governance_proposal = SignedGovernanceProposal {
        payload: payload.encode_to_vec(),
        signatures: vec![],
    };
    signed_governance_proposal.encode_to_vec()
}

async fn get_governance_nonce(url: String) -> Result<u64, String> {
    let request = GetGovernanceNonceRequest {};
    let mut client = PeerServiceClient::connect(url.clone())
        .await
        .map_err(|error| format!("Failed to connect to {url}: {error}"))?;

    let response = client
        .get_governance_nonce(request)
        .await
        .map_err(|error| format!("Failed to fetch governance nonce. Error: {error}"))?
        .into_inner();

    Ok(response.nonce)
}

async fn get_account_info(url: String, key: &Path) -> Result<GetAccountResponse, String> {
    let key_pair = read_key_pair(key)?;
    let address: [u8; 32] = key_pair.public_key();
    let mut client = PeerServiceClient::connect(url.clone())
        .await
        .map_err(|error| format!("cannot connect to {url}: {error}"))?;

    let request = GetAccountRequest {
        address: address.to_vec(),
    };
    client
        .get_account(request)
        .await
        .map(|response| response.into_inner())
        .map_err(|status| format!("{:?}: {}", status.code(), status.message()))
}

async fn submit_proposal(url: String, file: &Path) -> Result<(), String> {
    let proposal = fs::read(file).map_err(|error| format!("{}: {error}", file.display()))?;
    let mut client = PeerServiceClient::connect(url.clone())
        .await
        .map_err(|error| format!("cannot connect to {url}: {error}"))?;

    let error = client
        .submit_proposal(SubmitProposalRequest { payload: proposal })
        .await
        .map(|response| response.into_inner().error)
        .map_err(|status| format!("{:?}: {}", status.code(), status.message()))?;

    match error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

async fn submit_transaction(url: String, file: &Path) -> Result<(), String> {
    let transaction = fs::read(file).map_err(|error| format!("{}: {error}", file.display()))?;
    let mut client = PeerServiceClient::connect(url.clone())
        .await
        .map_err(|error| format!("cannot connect to {url}: {error}"))?;

    client
        .submit_transaction(SubmitTransactionRequest { transaction })
        .await
        .map_err(|status| format!("{:?}: {}", status.code(), status.message()))?;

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

fn show_transaction(file: &Path) -> Result<(), String> {
    let bytes = fs::read(file).map_err(|error| format!("{}: {error}", file.display()))?;
    let transaction = SignedTransaction::decode(bytes.as_slice())
        .map_err(|error| format!("invalid signed transaction: {error}"))?;
    let payload = TransactionPayload::decode(transaction.payload.as_slice())
        .map_err(|error| format!("invalid transaction payload: {error}"))?;
    // A governance payload can also decode as a transaction.
    if payload.label != TRANSACTION_LABEL.as_bytes() {
        return Err("invalid transaction label".to_string());
    }
    let datetime = utc_timestamp(payload.created_at_ms)?;
    match payload.kind.ok_or("missing transaction kind")? {
        Kind::Transfer(transfer) => {
            println!("Transaction: Transfer");
            println!("Recipient: {}", hex::encode(transfer.recipient));
            println!("Amount: {}", transfer.amount);
        }
        Kind::AccountRegistration(registration) => {
            println!("Transaction: Account registration");
            println!("Account public key: {}", hex::encode(registration.account));
        }
    }
    println!("Label: {TRANSACTION_LABEL}");
    println!("Sender: {}", hex::encode(&payload.sender));
    println!("Nonce: {}", payload.nonce);
    println!("Timestamp: {datetime}");

    // Re-encoding the decoded payload can drop unknown protobuf fields.
    let computed_hash = hash(&transaction.payload);
    println!("Transaction hash: {}", hex::encode(&transaction.hash));
    if transaction.hash == computed_hash {
        println!("Hash: valid");
    } else {
        println!("Hash: invalid");
        println!("Computed hash: {}", hex::encode(computed_hash));
    }
    let status = signature_status(
        &payload.sender,
        &transaction.payload,
        &transaction.signature,
    );
    println!("Signature: {status}");
    Ok(())
}

fn signature_status(public_key: &[u8], payload: &[u8], signature: &[u8]) -> &'static str {
    let (Ok(key), Ok(signature)) = (public_key.try_into(), signature.try_into()) else {
        return "invalid";
    };
    if crypto::verify_signature(key, payload, signature) {
        "valid"
    } else {
        "invalid"
    }
}

fn utc_timestamp(millis: u64) -> Result<DateTime<Utc>, String> {
    i64::try_from(millis)
        .ok()
        .and_then(DateTime::from_timestamp_millis)
        .ok_or_else(|| format!("timestamp out of range: {millis}"))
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
    fn register_account_writes_a_signed_registration() {
        let admin_key_path = temp_path("admin-key");
        let out = temp_path("registration");
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate().public_key();
        write_file(
            &admin_key_path,
            hex::encode(admin_key.secret_bytes()).as_bytes(),
            false,
        )
        .unwrap();

        run(Command::RegisterAccount {
            admin_key: admin_key_path.clone(),
            account_pub_key_hex: hex::encode(account_key),
            nonce: 7,
            created_at_ms: Some(42),
            out: out.clone(),
            force: false,
        })
        .unwrap();
        let bytes = std::fs::read(&out).unwrap();
        std::fs::remove_file(&out).unwrap();
        std::fs::remove_file(&admin_key_path).unwrap();

        let signed_transaction = SignedTransaction::decode(bytes.as_slice()).unwrap();
        let payload = TransactionPayload::decode(signed_transaction.payload.as_slice()).unwrap();
        let signature = <[u8; 64]>::try_from(signed_transaction.signature.as_slice()).unwrap();
        assert_eq!(
            signed_transaction.hash,
            hash(&signed_transaction.payload).to_vec()
        );
        assert!(crypto::verify_signature(
            &admin_key.public_key(),
            &signed_transaction.payload,
            &signature
        ));
        assert_eq!(
            payload.label,
            b"spb.transfer.v1.TransactionPayload".to_vec()
        );
        assert_eq!(payload.created_at_ms, 42);
        assert_eq!(payload.sender, admin_key.public_key().to_vec());
        assert_eq!(payload.nonce, 7);
        assert_eq!(
            payload.kind,
            Some(Kind::AccountRegistration(AccountRegistration {
                account: account_key.to_vec()
            }))
        );
    }

    #[test]
    fn register_account_with_invalid_account_writes_no_file() {
        let admin_key_path = temp_path("admin-key-invalid-account");
        let out = temp_path("registration-invalid-account");
        write_file(
            &admin_key_path,
            hex::encode(KeyPair::generate().secret_bytes()).as_bytes(),
            false,
        )
        .unwrap();

        let result = run(Command::RegisterAccount {
            admin_key: admin_key_path.clone(),
            account_pub_key_hex: "abcd".to_string(),
            nonce: 1,
            created_at_ms: None,
            out: out.clone(),
            force: false,
        });
        std::fs::remove_file(&admin_key_path).unwrap();

        assert!(result.is_err());
        assert!(!out.exists());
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
