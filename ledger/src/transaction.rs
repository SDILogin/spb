use crypto::{hash, verify_signature};

use data_model::iroha::transfer::v1::{
    AccountRegistration, SignedTransaction, TransactionPayload, Transfer, transaction_payload::Kind,
};
use prost::Message;

use crate::{TRANSFER_LABEL, TransferValidationError};

#[derive(Debug, PartialEq)]
pub(crate) enum TransactionKind {
    Transfer { recipient: [u8; 32], amount: u64 },
    AccountRegistration { account: [u8; 32] },
}

#[derive(Debug, PartialEq)]
pub(crate) struct ParsedTransaction {
    pub(crate) sender: [u8; 32],
    pub(crate) nonce: u64,
    pub(crate) kind: TransactionKind,
}

pub(crate) fn parse_transaction(
    signed_transaction: &SignedTransaction,
) -> Result<ParsedTransaction, TransferValidationError> {
    if signed_transaction.hash != hash(&signed_transaction.payload) {
        return Err(TransferValidationError::HashMismatch);
    }

    let transaction_payload = TransactionPayload::decode(signed_transaction.payload.as_slice())
        .map_err(|_| TransferValidationError::MalformedPayload)?;

    if transaction_payload.label != TRANSFER_LABEL {
        return Err(TransferValidationError::InvalidLabel);
    }

    let kind = transaction_payload
        .kind
        .ok_or(TransferValidationError::MissingKind)?;

    if let Kind::Transfer(Transfer { amount: 0, .. }) = kind {
        return Err(TransferValidationError::ZeroAmount);
    }

    let sender = <[u8; 32]>::try_from(transaction_payload.sender.as_slice())
        .map_err(|_| TransferValidationError::InvalidSender)?;

    let kind = match kind {
        Kind::Transfer(Transfer { recipient, amount }) => {
            let recipient = parse_recipient(&recipient)?;
            if sender == recipient {
                return Err(TransferValidationError::SenderIsRecipient);
            }
            TransactionKind::Transfer { recipient, amount }
        }
        Kind::AccountRegistration(AccountRegistration { account }) => {
            TransactionKind::AccountRegistration {
                account: <[u8; 32]>::try_from(account.as_slice())
                    .map_err(|_| TransferValidationError::InvalidAccount)?,
            }
        }
    };

    let signature = <[u8; 64]>::try_from(signed_transaction.signature.as_slice())
        .map_err(|_| TransferValidationError::InvalidSignature)?;

    if !verify_signature(&sender, &signed_transaction.payload, &signature) {
        return Err(TransferValidationError::InvalidSignature);
    }

    Ok(ParsedTransaction {
        sender,
        nonce: transaction_payload.nonce,
        kind,
    })
}

fn parse_recipient(recipient: &[u8]) -> Result<[u8; 32], TransferValidationError> {
    <[u8; 32]>::try_from(recipient).map_err(|_| TransferValidationError::InvalidRecipient)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        account_registration_kind, signed_transaction, transfer_kind, valid_payload,
    };
    use crypto::KeyPair;
    use data_model::to_protobuf_bytes;

    #[test]
    fn valid_transfer() {
        let sender_key = KeyPair::generate();
        let recipient = KeyPair::generate().public_key();
        let transaction_payload = TransactionPayload {
            kind: transfer_kind(recipient.to_vec(), 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Ok(ParsedTransaction {
                sender: sender_key.public_key(),
                nonce: transaction_payload.nonce,
                kind: TransactionKind::Transfer {
                    recipient,
                    amount: 100,
                },
            })
        );
    }

    #[test]
    fn valid_account_registration() {
        let sender_key = KeyPair::generate();
        let account = KeyPair::generate().public_key();
        let transaction_payload = TransactionPayload {
            kind: account_registration_kind(account.to_vec()),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Ok(ParsedTransaction {
                sender: sender_key.public_key(),
                nonce: transaction_payload.nonce,
                kind: TransactionKind::AccountRegistration { account },
            })
        );
    }

    #[test]
    fn account_registration_with_short_account() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: account_registration_kind(vec![1; 31]),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::InvalidAccount)
        );
    }

    #[test]
    fn account_registration_with_wrong_signer() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: account_registration_kind(KeyPair::generate().public_key().to_vec()),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &KeyPair::generate(),
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::InvalidSignature)
        );
    }

    #[test]
    fn missing_kind() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: None,
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::MissingKind)
        );
    }

    #[test]
    fn hash_mismatch() {
        let sender_key = KeyPair::generate();
        let mut transaction =
            signed_transaction(&sender_key, to_protobuf_bytes(&valid_payload(&sender_key)));
        transaction.hash = hash(b"some invalid bytes").to_vec();

        assert_eq!(
            parse_transaction(&transaction),
            Err(TransferValidationError::HashMismatch)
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
        let mut transaction = signed_transaction(&sender_key, to_protobuf_bytes(&modified_payload));
        transaction.signature = sender_key
            .sign(&to_protobuf_bytes(&original_payload))
            .to_vec();

        assert_eq!(
            parse_transaction(&transaction),
            Err(TransferValidationError::InvalidSignature)
        );
    }

    #[test]
    fn empty_hash() {
        let sender_key = KeyPair::generate();
        let mut transaction =
            signed_transaction(&sender_key, to_protobuf_bytes(&valid_payload(&sender_key)));
        transaction.hash = vec![];

        assert_eq!(
            parse_transaction(&transaction),
            Err(TransferValidationError::HashMismatch)
        );
    }

    #[test]
    fn invalid_payload_bytes() {
        let sender_key = KeyPair::generate();
        let transaction = signed_transaction(&sender_key, vec![0xa, 0xb, 0xc]);

        assert_eq!(
            parse_transaction(&transaction),
            Err(TransferValidationError::MalformedPayload)
        );
    }

    #[test]
    fn empty_payload() {
        let sender_key = KeyPair::generate();
        let transaction = signed_transaction(&sender_key, vec![]);

        assert_eq!(
            parse_transaction(&transaction),
            Err(TransferValidationError::InvalidLabel)
        );
    }

    #[test]
    fn wrong_label() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            label: b"iroha.governance.v1.GovernanceProposalPayload".to_vec(),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::InvalidLabel)
        );
    }

    #[test]
    fn invalid_sender_address_too_short() {
        let sender_key = KeyPair::generate();
        let mut transaction_payload = valid_payload(&sender_key);
        transaction_payload.sender.pop();

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::InvalidSender)
        );
    }

    #[test]
    fn invalid_sender_address_too_long() {
        let sender_key = KeyPair::generate();
        let mut transaction_payload = valid_payload(&sender_key);
        transaction_payload.sender.push(0x1);

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::InvalidSender)
        );
    }

    #[test]
    fn sender_address_is_empty() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            sender: vec![],
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::InvalidSender)
        );
    }

    #[test]
    fn sender_bit_flipped() {
        let sender_key = KeyPair::generate();
        let mut transaction_payload = valid_payload(&sender_key);
        transaction_payload.sender[1] ^= 1;

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::InvalidSignature)
        );
    }

    #[test]
    fn sender_is_not_a_point_on_curve() {
        let sender_key = KeyPair::generate();
        let mut not_on_curve = [0u8; 32];
        not_on_curve[0] = 2;
        let transaction_payload = TransactionPayload {
            sender: not_on_curve.to_vec(),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::InvalidSignature)
        );
    }

    #[test]
    fn invalid_recipient_address() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: transfer_kind(vec![1; 31], 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::InvalidRecipient)
        );
    }

    #[test]
    fn receiver_address_is_longer_than_32_bytes() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: transfer_kind(vec![1; 33], 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::InvalidRecipient)
        );
    }

    #[test]
    fn receiver_address_is_empty() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: transfer_kind(vec![], 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::InvalidRecipient)
        );
    }

    #[test]
    fn signature_with_63_bytes() {
        let sender_key = KeyPair::generate();
        let mut transaction =
            signed_transaction(&sender_key, to_protobuf_bytes(&valid_payload(&sender_key)));
        transaction.signature.pop();

        assert_eq!(
            parse_transaction(&transaction),
            Err(TransferValidationError::InvalidSignature)
        );
    }

    #[test]
    fn signature_with_65_bytes() {
        let sender_key = KeyPair::generate();
        let mut transaction =
            signed_transaction(&sender_key, to_protobuf_bytes(&valid_payload(&sender_key)));
        transaction.signature.push(0x1);

        assert_eq!(
            parse_transaction(&transaction),
            Err(TransferValidationError::InvalidSignature)
        );
    }

    #[test]
    fn empty_signature() {
        let sender_key = KeyPair::generate();
        let mut transaction =
            signed_transaction(&sender_key, to_protobuf_bytes(&valid_payload(&sender_key)));
        transaction.signature = vec![];

        assert_eq!(
            parse_transaction(&transaction),
            Err(TransferValidationError::InvalidSignature)
        );
    }

    #[test]
    fn modified_signature() {
        let sender_key = KeyPair::generate();
        let mut transaction =
            signed_transaction(&sender_key, to_protobuf_bytes(&valid_payload(&sender_key)));
        transaction.signature[1] ^= 1;

        assert_eq!(
            parse_transaction(&transaction),
            Err(TransferValidationError::InvalidSignature)
        );
    }

    #[test]
    fn signed_by_wrong_key() {
        let sender_key = KeyPair::generate();
        let another_key = KeyPair::generate();
        let transaction =
            signed_transaction(&another_key, to_protobuf_bytes(&valid_payload(&sender_key)));

        assert_eq!(
            parse_transaction(&transaction),
            Err(TransferValidationError::InvalidSignature)
        );
    }

    #[test]
    fn amount_is_zero() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: transfer_kind(KeyPair::generate().public_key().to_vec(), 0),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::ZeroAmount)
        );
    }

    #[test]
    fn sender_is_recipient() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: transfer_kind(sender_key.public_key().to_vec(), 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransferValidationError::SenderIsRecipient)
        );
    }
}
