use std::fs;
use std::path::Path;
use std::process::Command;

use crypto::KeyPair;
use data_model::spb::governance::v1::governance_proposal_payload::Kind;
use data_model::spb::governance::v1::{GovernanceProposalPayload, Mint, SignedGovernanceProposal};
use data_model::spb::v1::Genesis;
use ledger::Ledger;
use prost::Message;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use transport::peer_service::SpbTransport;
use transport::spb::transport::v1::peer_service_server::PeerServiceServer;

fn spb(dir: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(env!("CARGO_BIN_EXE_spb"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    if output.status.success() {
        Ok(String::from_utf8(output.stdout).unwrap().trim().to_owned())
    } else {
        assert_eq!(output.status.code(), Some(1));
        Err(String::from_utf8(output.stderr).unwrap())
    }
}

fn create(
    dir: &Path,
    kind: &str,
    recipient: &str,
    amount: &str,
    nonce: &str,
) -> Result<String, String> {
    spb(
        dir,
        &[
            "create-proposal",
            "--type",
            kind,
            "--key",
            "admin.key",
            "--recipient",
            recipient,
            "--amount",
            amount,
            "--nonce",
            nonce,
            "--created-at-ms",
            "42",
            "--out",
            "proposal.bin",
        ],
    )
}

fn sign(dir: &Path, key: &str, input: &str, out: &str) -> Result<String, String> {
    spb(
        dir,
        &[
            "sign-proposal",
            "--key",
            key,
            "--proposal",
            input,
            "--out",
            out,
        ],
    )
}

fn read_proposal(dir: &Path, name: &str) -> SignedGovernanceProposal {
    SignedGovernanceProposal::decode(fs::read(dir.join(name)).unwrap().as_slice()).unwrap()
}

#[test]
fn mint_preserves_payload_and_prior_signatures() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let admin = spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    let other = spb(dir, &["keygen", "--out", "other.key"]).unwrap();
    create(dir, "mint", &other, "100", "7").unwrap();
    let mut proposal = read_proposal(dir, "proposal.bin");
    assert!(proposal.signatures.is_empty());
    let payload = GovernanceProposalPayload::decode(proposal.payload.as_slice()).unwrap();
    assert_eq!(
        payload.label,
        b"spb.governance.v1.GovernanceProposalPayload"
    );
    assert_eq!(payload.sender, hex::decode(&admin).unwrap());
    assert_eq!(payload.created_at_ms, 42);
    assert_eq!(payload.nonce, 7);
    assert_eq!(
        payload.kind,
        Some(Kind::Mint(Mint {
            recipient: hex::decode(&other).unwrap(),
            amount: 100
        }))
    );

    // Unknown protobuf field 15 would be lost if the CLI re-encoded the payload.
    proposal.payload.extend_from_slice(&[0x78, 1]);
    fs::write(dir.join("proposal.bin"), proposal.encode_to_vec()).unwrap();
    sign(dir, "admin.key", "proposal.bin", "first.bin").unwrap();
    sign(dir, "other.key", "first.bin", "second.bin").unwrap();
    let first = read_proposal(dir, "first.bin");
    let second = read_proposal(dir, "second.bin");
    assert_eq!(first.payload, proposal.payload);
    assert_eq!(second.payload, proposal.payload);
    assert_eq!(second.signatures.len(), 2);
    assert_eq!(first.signatures, second.signatures[..1]);
    for (vote, key) in second.signatures.iter().zip([admin, other]) {
        assert_eq!(hex::encode(&vote.public_key), key);
        assert!(crypto::verify_signature(
            vote.public_key.as_slice().try_into().unwrap(),
            &proposal.payload,
            vote.signature.as_slice().try_into().unwrap()
        ));
    }
}

#[test]
fn invalid_creation_arguments_write_no_proposal() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let admin = spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    assert!(
        create(dir, "burn", &admin, "1", "1")
            .unwrap_err()
            .contains("burn")
    );
    assert!(create(dir, "mint", "abcd", "1", "1").is_err());
    assert!(!dir.join("proposal.bin").exists());
}

#[test]
fn signing_rejects_invalid_bytes_labels_and_missing_kind_without_writing() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let admin = spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    create(dir, "mint", &admin, "1", "1").unwrap();
    let mut proposal = read_proposal(dir, "proposal.bin");
    let payload = GovernanceProposalPayload::decode(proposal.payload.as_slice()).unwrap();
    let reject = |bytes: &[u8]| {
        fs::write(dir.join("bad.bin"), bytes).unwrap();
        assert!(sign(dir, "admin.key", "bad.bin", "signed.bin").is_err());
        assert!(!dir.join("signed.bin").exists());
    };
    reject(&[0xff]);
    proposal.payload = vec![0xff];
    reject(&proposal.encode_to_vec());
    for label in [vec![], b"spb.transfer.v1.TransactionPayload".to_vec()] {
        proposal.payload = GovernanceProposalPayload {
            label,
            ..payload.clone()
        }
        .encode_to_vec();
        reject(&proposal.encode_to_vec());
    }
    proposal.payload = GovernanceProposalPayload {
        kind: None,
        ..payload
    }
    .encode_to_vec();
    reject(&proposal.encode_to_vec());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_distinguishes_a_failed_mint_from_a_rejected_proposal() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let admin = spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    let peer = KeyPair::generate();
    let genesis = Genesis {
        admins_public_keys: vec![hex::decode(&admin).unwrap()],
        peers_public_keys: vec![peer.public_key().to_vec()],
        created_at_ms: 1,
    };
    let ledger = Ledger::with_genesis(&genesis.encode_to_vec()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(
        Server::builder()
            .add_service(PeerServiceServer::new(SpbTransport::with_ledger(
                ledger, peer,
            )))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );

    let nonce = || spb(dir, &["governance-nonce", "--url", &url]).unwrap();
    let submit = || {
        spb(
            dir,
            &["submit-proposal", "--url", &url, "--proposal", "signed.bin"],
        )
    };
    let balance = || spb(dir, &["balance", "--key", "admin.key", "--url", &url]).unwrap();
    assert_eq!(nonce(), "0");
    create(dir, "mint", &admin, "100", "1").unwrap();
    sign(dir, "admin.key", "proposal.bin", "signed.bin").unwrap();
    assert_eq!(submit().unwrap(), "proposal accepted");
    assert_eq!(balance(), "100");
    assert_eq!(nonce(), "1");

    fs::remove_file(dir.join("proposal.bin")).unwrap();
    fs::remove_file(dir.join("signed.bin")).unwrap();
    create(dir, "mint", &admin, "0", "2").unwrap();
    sign(dir, "admin.key", "proposal.bin", "signed.bin").unwrap();
    assert_eq!(submit().unwrap_err().trim(), "error: ZeroAmount");
    assert_eq!(nonce(), "2");
    assert!(
        submit()
            .unwrap_err()
            .contains("InvalidArgument: invalid proposal: InvalidNonce")
    );
    assert_eq!(nonce(), "2");
    assert_eq!(balance(), "100");
    server.abort();
}
