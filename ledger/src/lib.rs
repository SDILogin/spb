mod transaction;

#[cfg(test)]
mod test_support;

use std::collections::HashMap;

use data_model::iroha::SignedTransaction;

use transaction::parse_transaction;

#[derive(Debug, PartialEq)]
pub enum ValidationError {
    HashMismatch,
    MalformedPayload,
    ZeroAmount,
    InvalidSender,
    InvalidRecipient,
    SenderIsRecipient,
    InvalidSignature,
    InvalidNonce,
}

#[derive(Default)]
pub struct Ledger {
    account_to_nonce: HashMap<[u8; 32], u64>,
}

impl Ledger {
    pub fn apply_transaction(
        &mut self,
        signed_transaction: &SignedTransaction,
    ) -> Result<(), ValidationError> {
        let transaction = parse_transaction(signed_transaction)?;
        let last_nonce = self
            .account_to_nonce
            .get(&transaction.sender)
            .copied()
            .unwrap_or(0);
        if last_nonce.checked_add(1) != Some(transaction.nonce) {
            return Err(ValidationError::InvalidNonce);
        }

        self.account_to_nonce
            .insert(transaction.sender, transaction.nonce);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{sign_payload, valid_payload};
    use crypto::KeyPair;
    use data_model::iroha::TransactionPayload;

    fn apply_with_nonce(
        ledger: &mut Ledger,
        sender_key: &KeyPair,
        nonce: u64,
    ) -> Result<(), ValidationError> {
        let payload = TransactionPayload {
            nonce,
            ..valid_payload(sender_key)
        };
        ledger.apply_transaction(&sign_payload(sender_key, &payload))
    }

    #[test]
    fn replayed_transaction_is_rejected() {
        let mut ledger = Ledger::default();
        let sender_key = KeyPair::generate();
        let transaction = sign_payload(&sender_key, &valid_payload(&sender_key));

        assert_eq!(ledger.apply_transaction(&transaction), Ok(()));
        assert_eq!(
            ledger.apply_transaction(&transaction),
            Err(ValidationError::InvalidNonce)
        );
    }

    #[test]
    fn zero_nonce_is_rejected() {
        let mut ledger = Ledger::default();
        let sender_key = KeyPair::generate();

        assert_eq!(
            apply_with_nonce(&mut ledger, &sender_key, 0),
            Err(ValidationError::InvalidNonce)
        );
    }

    #[test]
    fn nonce_gap_is_rejected_and_keeps_stored_nonce() {
        let mut ledger = Ledger::default();
        let sender_key = KeyPair::generate();

        assert_eq!(apply_with_nonce(&mut ledger, &sender_key, 1), Ok(()));
        assert_eq!(
            apply_with_nonce(&mut ledger, &sender_key, 3),
            Err(ValidationError::InvalidNonce)
        );
        assert_eq!(apply_with_nonce(&mut ledger, &sender_key, 2), Ok(()));
    }

    #[test]
    fn accounts_have_separate_nonces() {
        let mut ledger = Ledger::default();
        let first_key = KeyPair::generate();
        let second_key = KeyPair::generate();

        assert_eq!(apply_with_nonce(&mut ledger, &first_key, 1), Ok(()));
        assert_eq!(apply_with_nonce(&mut ledger, &second_key, 1), Ok(()));
    }
}
