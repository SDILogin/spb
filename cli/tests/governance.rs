use std::fs;
use std::path::Path;

use data_model::spb::governance::v1::governance_proposal_payload::Kind;
use data_model::spb::governance::v1::{
    AddPeer, GovernanceProposalPayload, Mint, RemovePeer, SignedGovernanceProposal,
};
use prost::Message;

mod common;
use common::{spb, start_peer};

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
fn missing_proposal_arguments_report_the_missing_field_and_write_no_file() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let admin = spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    let cases: [(&str, &[&str], &str); 6] = [
        ("mint", &["--amount", "1"], "recipient"),
        ("mint", &["--recipient", &admin], "amount"),
        ("add_admin", &[], "admin_pub_key"),
        ("remove_admin", &[], "admin_pub_key"),
        ("add_peer", &[], "peer_pub_key"),
        ("remove_peer", &[], "peer_pub_key"),
    ];
    for (kind, options, missing) in cases {
        let mut args = vec![
            "create-proposal",
            "--type",
            kind,
            "--key",
            "admin.key",
            "--nonce",
            "1",
            "--out",
            "proposal.bin",
        ];
        args.extend_from_slice(options);
        let error = spb(dir, &args).unwrap_err();
        assert!(error.replace('-', "_").contains(missing), "{kind}: {error}");
        assert!(!dir.join("proposal.bin").exists());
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
    let (url, server) = start_peer(&admin).await;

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

fn create_admin_change(
    dir: &Path,
    kind: &str,
    target: &str,
    nonce: &str,
    out: &str,
) -> Result<String, String> {
    spb(
        dir,
        &[
            "create-proposal",
            "--type",
            kind,
            "--key",
            "admin.key",
            "--admin-pub-key",
            target,
            "--nonce",
            nonce,
            "--out",
            out,
        ],
    )
}

#[test]
fn invalid_admin_keys_write_no_proposal() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    for kind in ["add_admin", "remove_admin"] {
        for target in ["zz".repeat(32), "ab".repeat(31), "ab".repeat(33)] {
            assert!(create_admin_change(dir, kind, &target, "1", "invalid.bin").is_err());
            assert!(!dir.join("invalid.bin").exists());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adding_and_removing_an_admin_changes_the_required_votes() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let admin = spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    let other = spb(dir, &["keygen", "--out", "other.key"]).unwrap();
    let (url, server) = start_peer(&admin).await;
    let submit = |file: &str| spb(dir, &["submit-proposal", "--url", &url, "--proposal", file]);
    let nonce = || spb(dir, &["governance-nonce", "--url", &url]).unwrap();

    create_admin_change(dir, "add_admin", &other, "1", "add.bin").unwrap();
    sign(dir, "admin.key", "add.bin", "signed-add.bin").unwrap();
    submit("signed-add.bin").unwrap();
    assert_eq!(nonce(), "1");

    create_admin_change(dir, "remove_admin", &other, "2", "remove.bin").unwrap();
    sign(dir, "admin.key", "remove.bin", "one-vote.bin").unwrap();
    assert!(
        submit("one-vote.bin")
            .unwrap_err()
            .contains("NotEnoughVotes")
    );
    assert_eq!(nonce(), "1");
    sign(dir, "other.key", "one-vote.bin", "two-votes.bin").unwrap();
    submit("two-votes.bin").unwrap();
    assert_eq!(nonce(), "2");

    // The removed admin still has an account. The remaining admin can mint to it alone.
    create(dir, "mint", &other, "10", "3").unwrap();
    sign(dir, "admin.key", "proposal.bin", "mint.bin").unwrap();
    submit("mint.bin").unwrap();
    assert_eq!(
        spb(dir, &["balance", "--key", "other.key", "--url", &url]).unwrap(),
        "10"
    );
    server.abort();
}

fn create_peer_change(
    dir: &Path,
    kind: &str,
    target: &str,
    nonce: &str,
    out: &str,
) -> Result<String, String> {
    spb(
        dir,
        &[
            "create-proposal",
            "--type",
            kind,
            "--key",
            "admin.key",
            "--peer-pub-key",
            target,
            "--nonce",
            nonce,
            "--created-at-ms",
            "42",
            "--out",
            out,
        ],
    )
}

#[test]
fn peer_proposals_encode_the_target_key_and_start_unsigned() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let admin = spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    let peer = crypto::KeyPair::generate().public_key();
    for (kind, expected) in [
        (
            "add_peer",
            Kind::AddPeer(AddPeer {
                peer_public_key: peer.to_vec(),
            }),
        ),
        (
            "remove_peer",
            Kind::RemovePeer(RemovePeer {
                peer_public_key: peer.to_vec(),
            }),
        ),
    ] {
        create_peer_change(dir, kind, &hex::encode(peer), "7", kind).unwrap();
        let proposal = read_proposal(dir, kind);
        assert!(proposal.signatures.is_empty());
        let payload = GovernanceProposalPayload::decode(proposal.payload.as_slice()).unwrap();
        assert_eq!(
            payload.label,
            b"spb.governance.v1.GovernanceProposalPayload"
        );
        assert_eq!(payload.sender, hex::decode(&admin).unwrap());
        assert_eq!(payload.nonce, 7);
        assert_eq!(payload.created_at_ms, 42);
        assert_eq!(payload.kind, Some(expected));
    }
}

#[test]
fn invalid_peer_keys_write_no_proposal() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    for kind in ["add_peer", "remove_peer"] {
        for target in ["zz".repeat(32), "ab".repeat(31), "ab".repeat(33)] {
            assert!(create_peer_change(dir, kind, &target, "1", "invalid.bin").is_err());
            assert!(!dir.join("invalid.bin").exists());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn last_peer_failure_consumes_the_nonce_but_insufficient_peer_signatures_do_not() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let admin = spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    let peer = crypto::KeyPair::generate();
    let first = hex::encode(peer.public_key());
    let second = hex::encode(crypto::KeyPair::generate().public_key());
    let (url, server) = common::start_peer_with_key(&admin, peer).await;
    let nonce = || spb(dir, &["governance-nonce", "--url", &url]).unwrap();
    let submit = |kind: &str, target: &str, number: &str| {
        let input = format!("proposal-{number}.bin");
        let signed = format!("signed-{number}.bin");
        create_peer_change(dir, kind, target, number, &input).unwrap();
        sign(dir, "admin.key", &input, &signed).unwrap();
        spb(
            dir,
            &["submit-proposal", "--proposal", &signed, "--url", &url],
        )
    };

    assert_eq!(
        submit("remove_peer", &first, "1").unwrap_err().trim(),
        "error: LastPeer"
    );
    assert_eq!(nonce(), "1");
    assert_eq!(
        submit("add_peer", &second, "2").unwrap(),
        "proposal accepted"
    );
    assert_eq!(nonce(), "2");

    // The new peer set must approve the block that would remove the second peer.
    let error = submit("remove_peer", &second, "3").unwrap_err();
    assert!(error.contains("NotEnoughSignatures"), "{error}");
    assert_eq!(nonce(), "2");
    server.abort();
}

fn show(dir: &Path, file: &str) -> Result<String, String> {
    spb(dir, &["show-proposal", "--file", file])
}

#[test]
fn show_proposal_displays_unsigned_mint_details() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let admin = spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    let recipient = hex::encode(crypto::KeyPair::generate().public_key());
    create(dir, "mint", &recipient, "100", "7").unwrap();
    let proposal = read_proposal(dir, "proposal.bin");
    let hash = hex::encode(crypto::hash(&proposal.payload));
    let output = show(dir, "proposal.bin").unwrap();
    for line in [
        "Proposal: Mint",
        &format!("Recipient: {recipient}"),
        "Amount: 100",
        "Label: spb.governance.v1.GovernanceProposalPayload",
        &format!("Payload hash: {hash}"),
        &format!("Sender: {admin}"),
        "Nonce: 7",
        "Timestamp: 1970-01-01 00:00:00.042 UTC",
        "No signatures",
    ] {
        assert!(
            output.lines().any(|s| s == line),
            "missing {line} in {output}"
        );
    }
}

#[test]
fn show_proposal_identifies_admin_and_peer_changes() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    let target = hex::encode(crypto::KeyPair::generate().public_key());
    for (kind, action, role) in [
        ("add_admin", "Add admin", "Admin"),
        ("remove_admin", "Remove admin", "Admin"),
        ("add_peer", "Add peer", "Peer"),
        ("remove_peer", "Remove peer", "Peer"),
    ] {
        if role == "Admin" {
            create_admin_change(dir, kind, &target, "1", kind).unwrap();
        } else {
            create_peer_change(dir, kind, &target, "1", kind).unwrap();
        }
        let output = show(dir, kind).unwrap();
        assert!(output.contains(&format!("Proposal: {action}\n")));
        assert!(output.contains(&format!("{role} public key: {target}\n")));
    }
}

#[test]
fn show_proposal_checks_each_signature_against_the_original_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let admin = spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    let other = spb(dir, &["keygen", "--out", "other.key"]).unwrap();
    create(dir, "mint", &other, "100", "1").unwrap();
    let mut proposal = read_proposal(dir, "proposal.bin");
    // An unknown field distinguishes the original bytes from a re-encoded payload.
    proposal.payload.extend_from_slice(&[0x78, 1]);
    let hash = hex::encode(crypto::hash(&proposal.payload));
    fs::write(dir.join("unsigned.bin"), proposal.encode_to_vec()).unwrap();
    sign(dir, "admin.key", "unsigned.bin", "first.bin").unwrap();
    sign(dir, "other.key", "first.bin", "both.bin").unwrap();
    let output = show(dir, "both.bin").unwrap();
    assert!(output.contains(&format!("Payload hash: {hash}")));
    assert!(output.contains(&format!("{admin}: valid")));
    assert!(output.contains(&format!("{other}: valid")));

    let mut signed = read_proposal(dir, "both.bin");
    signed.signatures[0].signature[0] ^= 1;
    let mut short_key = signed.signatures[1].clone();
    short_key.public_key.truncate(31);
    let mut short_signature = signed.signatures[1].clone();
    short_signature.signature.truncate(63);
    signed.signatures.insert(0, short_key);
    signed.signatures.insert(1, short_signature);
    fs::write(dir.join("mixed.bin"), signed.encode_to_vec()).unwrap();
    let output = show(dir, "mixed.bin").unwrap();
    assert!(output.contains(&format!("Payload hash: {hash}")));
    assert!(output.contains(&format!("{}: invalid", &other[..62])));
    assert!(output.contains(&format!("{other}: invalid")));
    assert!(output.contains(&format!("{admin}: invalid")));
    assert!(output.contains(&format!("{other}: valid")));
}

#[test]
fn show_proposal_rejects_unreadable_or_malformed_proposals() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    assert!(show(dir, "missing.bin").is_err());
    for bytes in [
        vec![0xff],
        SignedGovernanceProposal {
            payload: vec![0xff],
            signatures: vec![],
        }
        .encode_to_vec(),
        SignedGovernanceProposal::default().encode_to_vec(),
    ] {
        fs::write(dir.join("bad.bin"), bytes).unwrap();
        assert!(show(dir, "bad.bin").is_err());
    }
}
