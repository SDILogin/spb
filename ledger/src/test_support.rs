use crypto::{KeyPair, hash};
use data_model::iroha::{SignedTransaction, TransactionPayload};
use data_model::to_protobuf_bytes;

pub(crate) fn valid_payload(sender_key: &KeyPair) -> TransactionPayload {
    TransactionPayload {
        created_at_ms: 100_000_000,
        amount: 100,
        sender: sender_key.public_key().to_vec(),
        recipient: KeyPair::generate().public_key().to_vec(),
        nonce: 1,
    }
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
