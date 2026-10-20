use std::collections::HashMap;

use crypto::hash;
use crypto::verify_signature;
use data_model::iroha::*;
use prost::Message;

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

#[derive(Debug, PartialEq)]
struct AccountNonce {
    account: [u8; 32],
    nonce: u64,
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
        let AccountNonce { account, nonce } = validate_transaction(signed_transaction)?;
        let last_nonce = self.account_to_nonce.get(&account).copied().unwrap_or(0);
        if last_nonce.checked_add(1) != Some(nonce) {
            return Err(ValidationError::InvalidNonce);
        }

        self.account_to_nonce.insert(account, nonce);
        Ok(())
    }
}

fn validate_transaction(
    signed_transaction: &SignedTransaction,
) -> Result<AccountNonce, ValidationError> {
    if signed_transaction.hash != hash(&signed_transaction.payload) {
        return Err(ValidationError::HashMismatch);
    }

    let payload = TransactionPayload::decode(signed_transaction.payload.as_slice())
        .map_err(|_| ValidationError::MalformedPayload)?;

    if payload.amount == 0 {
        return Err(ValidationError::ZeroAmount);
    }

    let sender = <[u8; 32]>::try_from(payload.sender.as_slice())
        .map_err(|_| ValidationError::InvalidSender)?;
    let recipient = <[u8; 32]>::try_from(payload.recipient.as_slice())
        .map_err(|_| ValidationError::InvalidRecipient)?;

    if sender == recipient {
        return Err(ValidationError::SenderIsRecipient);
    }

    let signature = <[u8; 64]>::try_from(signed_transaction.signature.as_slice())
        .map_err(|_| ValidationError::InvalidSignature)?;

    if !verify_signature(&sender, &signed_transaction.payload, &signature) {
        return Err(ValidationError::InvalidSignature);
    }

    Ok(AccountNonce {
        account: sender,
        nonce: payload.nonce,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto::KeyPair;
    use data_model::to_protobuf_bytes;

    fn valid_payload(sender_key: &KeyPair) -> TransactionPayload {
        TransactionPayload {
            created_at_ms: 100_000_000,
            amount: 100,
            sender: sender_key.public_key().to_vec(),
            recipient: KeyPair::generate().public_key().to_vec(),
            nonce: 1,
        }
    }

    fn sign_bytes(signer: &KeyPair, payload_bytes: Vec<u8>) -> SignedTransaction {
        SignedTransaction {
            hash: hash(&payload_bytes).to_vec(),
            signature: signer.sign(&payload_bytes).to_vec(),
            payload: payload_bytes,
        }
    }

    fn sign_payload(signer: &KeyPair, payload: &TransactionPayload) -> SignedTransaction {
        sign_bytes(signer, to_protobuf_bytes(payload).to_vec())
    }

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
    fn valid_transaction() {
        let sender_key = KeyPair::generate();
        let payload = valid_payload(&sender_key);
        let transaction = sign_payload(&sender_key, &payload);

        assert_eq!(
            validate_transaction(&transaction),
            Ok(AccountNonce {
                account: sender_key.public_key(),
                nonce: payload.nonce,
            })
        );
    }

    #[test]
    fn hash_mismatch() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.hash = hash(b"some invalid bytes").to_vec();

        assert_eq!(
            validate_transaction(&transaction),
            Err(ValidationError::HashMismatch)
        );
    }

    #[test]
    fn transaction_change_after_signing() {
        let sender_key = KeyPair::generate();
        let original_payload = valid_payload(&sender_key);
        let modified_payload = TransactionPayload {
            amount: 200,
            ..original_payload.clone()
        };
        let mut transaction = sign_payload(&sender_key, &modified_payload);
        transaction.signature = sender_key
            .sign(&to_protobuf_bytes(&original_payload))
            .to_vec();

        assert_eq!(
            validate_transaction(&transaction),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn empty_hash_return_false() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.hash = vec![];

        assert_eq!(
            validate_transaction(&transaction),
            Err(ValidationError::HashMismatch)
        );
    }

    #[test]
    fn invalid_payload_bytes() {
        let sender_key = KeyPair::generate();
        let transaction = sign_bytes(&sender_key, vec![0xa, 0xb, 0xc]);

        assert_eq!(
            validate_transaction(&transaction),
            Err(ValidationError::MalformedPayload)
        );
    }

    #[test]
    fn empty_payload() {
        let sender_key = KeyPair::generate();
        let transaction = sign_bytes(&sender_key, vec![]);

        assert_eq!(
            validate_transaction(&transaction),
            Err(ValidationError::ZeroAmount)
        );
    }

    #[test]
    fn invalid_sender_address_too_short() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.sender.pop();

        assert_eq!(
            validate_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidSender)
        );
    }

    #[test]
    fn invalid_sender_address_too_long() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.sender.push(0x1);

        assert_eq!(
            validate_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidSender)
        );
    }

    #[test]
    fn sender_address_is_empty() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            sender: vec![],
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            validate_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidSender)
        );
    }

    #[test]
    fn sender_bit_flipped() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.sender[1] ^= 1;

        assert_eq!(
            validate_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn sender_is_not_a_point_on_curve() {
        let sender_key = KeyPair::generate();
        let mut not_on_curve = [0u8; 32];
        not_on_curve[0] = 2;
        let payload = TransactionPayload {
            sender: not_on_curve.to_vec(),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            validate_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn invalid_recipient_address() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.recipient.pop();

        assert_eq!(
            validate_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidRecipient)
        );
    }

    #[test]
    fn receiver_address_is_longer_than_32_bytes() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.recipient.push(1);

        assert_eq!(
            validate_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidRecipient)
        );
    }

    #[test]
    fn receiver_address_is_empty() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            recipient: vec![],
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            validate_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidRecipient)
        );
    }

    #[test]
    fn signature_with_63_bytes() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.signature.pop();

        assert_eq!(
            validate_transaction(&transaction),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn signature_with_65_bytes() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.signature.push(0x1);

        assert_eq!(
            validate_transaction(&transaction),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn empty_signature() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.signature = vec![];

        assert_eq!(
            validate_transaction(&transaction),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn modified_signature() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.signature[1] ^= 1;

        assert_eq!(
            validate_transaction(&transaction),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn signed_by_wrong_key() {
        let sender_key = KeyPair::generate();
        let another_key = KeyPair::generate();
        let transaction = sign_payload(&another_key, &valid_payload(&sender_key));

        assert_eq!(
            validate_transaction(&transaction),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn amount_is_zero() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            amount: 0,
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            validate_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::ZeroAmount)
        );
    }

    #[test]
    fn sender_is_recipient() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            recipient: sender_key.public_key().to_vec(),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            validate_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::SenderIsRecipient)
        );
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
