use crypto::{hash, verify_signature};
use data_model::iroha::transaction_payload::Kind;
use data_model::iroha::{Mint, SignedTransaction, TransactionPayload, Transfer};
use prost::Message;

use crate::ValidationError;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum TransactionKind {
    Transfer,
    Mint,
}

#[derive(Debug, PartialEq)]
pub(crate) struct ParsedTransaction {
    pub(crate) kind: TransactionKind,
    pub(crate) sender: [u8; 32],
    pub(crate) recipient: [u8; 32],
    pub(crate) amount: u64,
    pub(crate) nonce: u64,
}

pub(crate) fn parse_transaction(
    signed_transaction: &SignedTransaction,
) -> Result<ParsedTransaction, ValidationError> {
    if signed_transaction.hash != hash(&signed_transaction.payload) {
        return Err(ValidationError::HashMismatch);
    }

    let payload = TransactionPayload::decode(signed_transaction.payload.as_slice())
        .map_err(|_| ValidationError::MalformedPayload)?;

    let (kind, recipient, amount) = match payload.kind {
        Some(Kind::Transfer(Transfer { recipient, amount })) => {
            (TransactionKind::Transfer, recipient, amount)
        }
        Some(Kind::Mint(Mint { recipient, amount })) => (TransactionKind::Mint, recipient, amount),
        None => return Err(ValidationError::MissingKind),
    };

    if amount == 0 {
        return Err(ValidationError::ZeroAmount);
    }

    let sender = <[u8; 32]>::try_from(payload.sender.as_slice())
        .map_err(|_| ValidationError::InvalidSender)?;
    let recipient = <[u8; 32]>::try_from(recipient.as_slice())
        .map_err(|_| ValidationError::InvalidRecipient)?;

    if kind == TransactionKind::Transfer && sender == recipient {
        return Err(ValidationError::SenderIsRecipient);
    }

    let signature = <[u8; 64]>::try_from(signed_transaction.signature.as_slice())
        .map_err(|_| ValidationError::InvalidSignature)?;

    if !verify_signature(&sender, &signed_transaction.payload, &signature) {
        return Err(ValidationError::InvalidSignature);
    }

    Ok(ParsedTransaction {
        kind,
        sender,
        recipient,
        amount,
        nonce: payload.nonce,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{mint_kind, sign_bytes, sign_payload, transfer_kind, valid_payload};
    use crypto::KeyPair;
    use data_model::to_protobuf_bytes;

    #[test]
    fn valid_transfer() {
        let sender_key = KeyPair::generate();
        let recipient = KeyPair::generate().public_key();
        let payload = TransactionPayload {
            kind: transfer_kind(recipient.to_vec(), 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Ok(ParsedTransaction {
                kind: TransactionKind::Transfer,
                sender: sender_key.public_key(),
                recipient,
                amount: 100,
                nonce: payload.nonce,
            })
        );
    }

    #[test]
    fn valid_mint() {
        let sender_key = KeyPair::generate();
        let recipient = KeyPair::generate().public_key();
        let payload = TransactionPayload {
            kind: mint_kind(recipient.to_vec(), 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Ok(ParsedTransaction {
                kind: TransactionKind::Mint,
                sender: sender_key.public_key(),
                recipient,
                amount: 100,
                nonce: payload.nonce,
            })
        );
    }

    #[test]
    fn mint_to_sender_is_valid() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            kind: mint_kind(sender_key.public_key().to_vec(), 100),
            ..valid_payload(&sender_key)
        };

        assert!(parse_transaction(&sign_payload(&sender_key, &payload)).is_ok());
    }

    #[test]
    fn mint_with_zero_amount() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            kind: mint_kind(KeyPair::generate().public_key().to_vec(), 0),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::ZeroAmount)
        );
    }

    #[test]
    fn mint_with_short_recipient() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            kind: mint_kind(vec![1; 31], 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidRecipient)
        );
    }

    #[test]
    fn missing_kind() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            kind: None,
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::MissingKind)
        );
    }

    #[test]
    fn hash_mismatch() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.hash = hash(b"some invalid bytes").to_vec();

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::HashMismatch)
        );
    }

    #[test]
    fn transaction_change_after_signing() {
        let sender_key = KeyPair::generate();
        let original_payload = valid_payload(&sender_key);
        let modified_payload = TransactionPayload {
            kind: transfer_kind(KeyPair::generate().public_key().to_vec(), 200),
            ..original_payload.clone()
        };
        let mut transaction = sign_payload(&sender_key, &modified_payload);
        transaction.signature = sender_key
            .sign(&to_protobuf_bytes(&original_payload))
            .to_vec();

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn empty_hash() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.hash = vec![];

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::HashMismatch)
        );
    }

    #[test]
    fn invalid_payload_bytes() {
        let sender_key = KeyPair::generate();
        let transaction = sign_bytes(&sender_key, vec![0xa, 0xb, 0xc]);

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::MalformedPayload)
        );
    }

    #[test]
    fn empty_payload() {
        let sender_key = KeyPair::generate();
        let transaction = sign_bytes(&sender_key, vec![]);

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::MissingKind)
        );
    }

    #[test]
    fn invalid_sender_address_too_short() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.sender.pop();

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidSender)
        );
    }

    #[test]
    fn invalid_sender_address_too_long() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.sender.push(0x1);

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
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
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidSender)
        );
    }

    #[test]
    fn sender_bit_flipped() {
        let sender_key = KeyPair::generate();
        let mut payload = valid_payload(&sender_key);
        payload.sender[1] ^= 1;

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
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
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn invalid_recipient_address() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            kind: transfer_kind(vec![1; 31], 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidRecipient)
        );
    }

    #[test]
    fn receiver_address_is_longer_than_32_bytes() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            kind: transfer_kind(vec![1; 33], 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidRecipient)
        );
    }

    #[test]
    fn receiver_address_is_empty() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            kind: transfer_kind(vec![], 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::InvalidRecipient)
        );
    }

    #[test]
    fn signature_with_63_bytes() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.signature.pop();

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn signature_with_65_bytes() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.signature.push(0x1);

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn empty_signature() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.signature = vec![];

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn modified_signature() {
        let sender_key = KeyPair::generate();
        let mut transaction = sign_payload(&sender_key, &valid_payload(&sender_key));
        transaction.signature[1] ^= 1;

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn signed_by_wrong_key() {
        let sender_key = KeyPair::generate();
        let another_key = KeyPair::generate();
        let transaction = sign_payload(&another_key, &valid_payload(&sender_key));

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn amount_is_zero() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            kind: transfer_kind(KeyPair::generate().public_key().to_vec(), 0),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::ZeroAmount)
        );
    }

    #[test]
    fn sender_is_recipient() {
        let sender_key = KeyPair::generate();
        let payload = TransactionPayload {
            kind: transfer_kind(sender_key.public_key().to_vec(), 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&sign_payload(&sender_key, &payload)),
            Err(ValidationError::SenderIsRecipient)
        );
    }
}
