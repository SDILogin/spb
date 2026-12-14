use std::fs;
use std::path::Path;

use crypto::{KeyPair, hash, verify_signature};
use data_model::spb::transfer::v1::transaction_payload::Kind;
use data_model::spb::transfer::v1::{SignedTransaction, TransactionPayload, Transfer};
use prost::Message;

mod common;
use common::{spb, start_peer};

fn transfer(dir: &Path, recipient: &str, nonce: &str, options: &[&str]) -> Result<String, String> {
    let mut args = vec![
        "transfer",
        "--key",
        "alice.key",
        "--recipient",
        recipient,
        "--amount",
        "25",
        "--nonce",
        nonce,
        "--out",
        "transfer.bin",
    ];
    args.extend_from_slice(options);
    spb(dir, &args)
}

#[test]
fn transfer_signs_the_encoded_payload_and_prints_its_hash() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let alice = spb(dir, &["keygen", "--out", "alice.key"]).unwrap();
    let bob = KeyPair::generate().public_key();
    let printed = transfer(dir, &hex::encode(bob), "7", &["--created-at-ms", "42"]).unwrap();
    let bytes = fs::read(dir.join("transfer.bin")).unwrap();
    let tx = SignedTransaction::decode(bytes.as_slice()).unwrap();
    let payload = TransactionPayload::decode(tx.payload.as_slice()).unwrap();

    assert_eq!(payload.label, b"spb.transfer.v1.TransactionPayload");
    assert_eq!(payload.sender, hex::decode(alice).unwrap());
    assert_eq!(payload.created_at_ms, 42);
    assert_eq!(payload.nonce, 7);
    assert_eq!(
        payload.kind,
        Some(Kind::Transfer(Transfer {
            recipient: bob.to_vec(),
            amount: 25,
        }))
    );
    assert_eq!(tx.hash, hash(&tx.payload));
    assert_eq!(printed, hex::encode(&tx.hash));
    assert!(verify_signature(
        payload.sender.as_slice().try_into().unwrap(),
        &tx.payload,
        tx.signature.as_slice().try_into().unwrap()
    ));
}

#[test]
fn invalid_recipient_writes_no_transfer() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    spb(dir, &["keygen", "--out", "alice.key"]).unwrap();
    for invalid in ["zz".repeat(32), "ab".repeat(31), "ab".repeat(33)] {
        assert!(transfer(dir, &invalid, "1", &[]).is_err());
        assert!(!dir.join("transfer.bin").exists());
    }
}

#[test]
fn transfer_only_replaces_an_existing_file_with_force() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    spb(dir, &["keygen", "--out", "alice.key"]).unwrap();
    let bob = hex::encode(KeyPair::generate().public_key());
    let path = dir.join("transfer.bin");
    fs::write(&path, b"original").unwrap();
    assert!(transfer(dir, &bob, "1", &[]).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"original");
    transfer(dir, &bob, "1", &["--force"]).unwrap();
    let bytes = fs::read(path).unwrap();
    let tx = SignedTransaction::decode(bytes.as_slice()).unwrap();
    assert!(
        TransactionPayload::decode(tx.payload.as_slice())
            .unwrap()
            .created_at_ms
            > 0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_changes_balances_and_sender_nonce_only_once() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let admin = spb(dir, &["keygen", "--out", "admin.key"]).unwrap();
    let alice = spb(dir, &["keygen", "--out", "alice.key"]).unwrap();
    let bob = spb(dir, &["keygen", "--out", "bob.key"]).unwrap();
    let (url, server) = start_peer(&admin).await;
    let submit = |file: &str| {
        spb(
            dir,
            &["submit-transaction", "--transaction", file, "--url", &url],
        )
    };
    for (account, nonce, file) in [(&alice, "1", "alice.bin"), (&bob, "2", "bob.bin")] {
        spb(
            dir,
            &[
                "register-account",
                "--admin",
                "admin.key",
                "--account",
                account,
                "--nonce",
                nonce,
                "--out",
                file,
            ],
        )
        .unwrap();
        submit(file).unwrap();
    }
    spb(
        dir,
        &[
            "create-proposal",
            "--type",
            "mint",
            "--key",
            "admin.key",
            "--recipient",
            &alice,
            "--amount",
            "100",
            "--nonce",
            "1",
            "--out",
            "mint.bin",
        ],
    )
    .unwrap();
    spb(
        dir,
        &[
            "sign-proposal",
            "--key",
            "admin.key",
            "--proposal",
            "mint.bin",
            "--out",
            "signed.bin",
        ],
    )
    .unwrap();
    spb(
        dir,
        &["submit-proposal", "--proposal", "signed.bin", "--url", &url],
    )
    .unwrap();

    let check_account = |key: &str, balance: &str, nonce: &str| {
        assert_eq!(
            spb(dir, &["balance", "--key", key, "--url", &url]).unwrap(),
            balance
        );
        assert_eq!(
            spb(dir, &["nonce", "--key", key, "--url", &url]).unwrap(),
            nonce
        );
    };
    transfer(dir, &bob, "1", &[]).unwrap();
    check_account("alice.key", "100", "0");
    check_account("bob.key", "0", "0");
    assert_eq!(submit("transfer.bin").unwrap(), "transaction accepted");
    check_account("alice.key", "75", "1");
    check_account("bob.key", "25", "0");

    assert!(
        submit("transfer.bin")
            .unwrap_err()
            .contains("InvalidArgument: invalid transaction: InvalidNonce")
    );
    check_account("alice.key", "75", "1");
    check_account("bob.key", "25", "0");
    server.abort();
}
