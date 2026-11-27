use crate::TRANSFER_LABEL;
use crypto::{KeyPair, hash};
use data_model::iroha::transfer::v1::transaction_payload::Kind;
use data_model::iroha::transfer::v1::{
    AccountRegistration, SignedTransaction, TransactionPayload, Transfer,
};

pub(crate) fn valid_payload(sender_key: &KeyPair) -> TransactionPayload {
    TransactionPayload {
        label: TRANSFER_LABEL.to_vec(),
        created_at_ms: 100_000_000,
        sender: sender_key.public_key().to_vec(),
        nonce: 1,
        kind: transfer_kind(KeyPair::generate().public_key().to_vec(), 100),
    }
}

pub(crate) fn transfer_kind(recipient: Vec<u8>, amount: u64) -> Option<Kind> {
    Some(Kind::Transfer(Transfer { recipient, amount }))
}

pub(crate) fn account_registration_kind(account: Vec<u8>) -> Option<Kind> {
    Some(Kind::AccountRegistration(AccountRegistration { account }))
}

pub(crate) fn signed_transaction(
    signer: &KeyPair,
    transaction_payload: Vec<u8>,
) -> SignedTransaction {
    SignedTransaction {
        hash: hash(&transaction_payload).to_vec(),
        signature: signer.sign(&transaction_payload).to_vec(),
        payload: transaction_payload,
    }
}
