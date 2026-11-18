use crypto::{KeyPair, hash};
use data_model::iroha::transaction_payload::Kind;
use data_model::iroha::{
    AccountRegistration, AddAdmin, Mint, RemoveAdmin, SignedTransaction, TransactionPayload,
    Transfer,
};
use data_model::to_protobuf_bytes;

pub(crate) fn valid_payload(sender_key: &KeyPair) -> TransactionPayload {
    TransactionPayload {
        created_at_ms: 100_000_000,
        sender: sender_key.public_key().to_vec(),
        nonce: 1,
        kind: transfer_kind(KeyPair::generate().public_key().to_vec(), 100),
    }
}

pub(crate) fn transfer_kind(recipient: Vec<u8>, amount: u64) -> Option<Kind> {
    Some(Kind::Transfer(Transfer { recipient, amount }))
}

pub(crate) fn mint_kind(recipient: Vec<u8>, amount: u64) -> Option<Kind> {
    Some(Kind::Mint(Mint { recipient, amount }))
}

pub(crate) fn account_registration_kind(account: Vec<u8>) -> Option<Kind> {
    Some(Kind::AccountRegistration(AccountRegistration { account }))
}

pub(crate) fn add_admin_kind(admin_public_key: Vec<u8>) -> Option<Kind> {
    Some(Kind::AddAdmin(AddAdmin { admin_public_key }))
}

pub(crate) fn remove_admin_kind(admin_public_key: Vec<u8>) -> Option<Kind> {
    Some(Kind::RemoveAdmin(RemoveAdmin { admin_public_key }))
}

pub(crate) fn sign_bytes(signer: &KeyPair, payload_bytes: Vec<u8>) -> SignedTransaction {
    SignedTransaction {
        hash: hash(&payload_bytes).to_vec(),
        signature: signer.sign(&payload_bytes).to_vec(),
        payload: payload_bytes,
    }
}

pub(crate) fn sign_payload(signer: &KeyPair, payload: &TransactionPayload) -> SignedTransaction {
    sign_bytes(signer, to_protobuf_bytes(payload))
}
