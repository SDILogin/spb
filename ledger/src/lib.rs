use crypto::hash;
use crypto::verify_signature;
use data_model::iroha::*;
use prost::Message;

pub fn validate_transaction(signed_transaction: &SignedTransaction) -> bool {
    let hash = hash(&signed_transaction.payload).to_vec();
    if hash != signed_transaction.hash {
        return false;
    }

    let Ok(transaction_payload) = TransactionPayload::decode(signed_transaction.payload.as_slice())
    else {
        return false;
    };

    if transaction_payload.amount == 0 {
        return false;
    }

    let Ok(sender) = <[u8; 32]>::try_from(transaction_payload.sender.as_slice()) else {
        return false;
    };

    if sender.to_vec() == transaction_payload.recipient {
        return false;
    }

    if transaction_payload.recipient.len() != 32 {
        return false;
    }

    let Ok(signature) = <[u8; 64]>::try_from(signed_transaction.signature.as_slice()) else {
        return false;
    };

    verify_signature(&sender, &signed_transaction.payload, &signature)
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

    #[test]
    fn valid_transaction() {
        let sender_key = KeyPair::generate();
        let transaction = sign_payload(&sender_key, &valid_payload(&sender_key));

        assert!(validate_transaction(&transaction));
    }

    #[test]
    fn hash_mismatch() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.hash = hash(b"some invalid bytes").to_vec();

        assert!(!validate_transaction(&transaction));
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

        assert!(!validate_transaction(&transaction));
    }

    #[test]
    fn empty_hash_return_false() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.hash = vec![];

        assert!(!validate_transaction(&transaction));
    }

    #[test]
    fn invalid_payload_bytes() {
        let sender_key = KeyPair::generate();
        let transaction = sign_bytes(&sender_key, vec![0xa, 0xb, 0xc]);

        assert!(!validate_transaction(&transaction));
    }

    #[test]
    fn empty_payload() {
        let sender_key = KeyPair::generate();
        let transaction = sign_bytes(&sender_key, vec![]);

        assert!(!validate_transaction(&transaction));
    }

    #[test]
    fn invalid_sender_address_too_short() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.sender.pop();

        assert!(!validate_transaction(&sign_payload(&sender_key, &payload)));
    }

    #[test]
    fn invalid_sender_address_too_long() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.sender.push(0x1);

        assert!(!validate_transaction(&sign_payload(&sender_key, &payload)));
    }

    #[test]
    fn sender_address_is_empty() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            sender: vec![],
            ..valid_payload(&sender_key)
        };

        assert!(!validate_transaction(&sign_payload(&sender_key, &payload)));
    }

    #[test]
    fn sender_bit_flipped() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.sender[1] ^= 1;

        assert!(!validate_transaction(&sign_payload(&sender_key, &payload)));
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

        assert!(!validate_transaction(&sign_payload(&sender_key, &payload)));
    }

    #[test]
    fn invalid_recipient_address() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.recipient.pop();

        assert!(!validate_transaction(&sign_payload(&sender_key, &payload)));
    }

    #[test]
    fn receiver_address_is_longer_than_32_bytes() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.recipient.push(1);

        assert!(!validate_transaction(&sign_payload(&sender_key, &payload)));
    }

    #[test]
    fn receiver_address_is_empty() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            recipient: vec![],
            ..valid_payload(&sender_key)
        };

        assert!(!validate_transaction(&sign_payload(&sender_key, &payload)));
    }

    #[test]
    fn signature_with_63_bytes() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.signature.pop();

        assert!(!validate_transaction(&transaction));
    }

    #[test]
    fn signature_with_65_bytes() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.signature.push(0x1);

        assert!(!validate_transaction(&transaction));
    }

    #[test]
    fn empty_signature() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.signature = vec![];

        assert!(!validate_transaction(&transaction));
    }

    #[test]
    fn modified_signature() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.signature[1] ^= 1;

        assert!(!validate_transaction(&transaction));
    }

    #[test]
    fn signed_by_wrong_key() {
        let sender_key = KeyPair::generate();
        let another_key = KeyPair::generate();
        let transaction = sign_payload(&another_key, &valid_payload(&sender_key));

        assert!(!validate_transaction(&transaction));
    }

    #[test]
    fn amount_is_zero() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            amount: 0,
            ..valid_payload(&sender_key)
        };

        assert!(!validate_transaction(&sign_payload(&sender_key, &payload)));
    }

    #[test]
    fn sender_is_recipient() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            recipient: sender_key.public_key().to_vec(),
            ..valid_payload(&sender_key)
        };

        assert!(!validate_transaction(&sign_payload(&sender_key, &payload)));
    }
}
