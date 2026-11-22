use crypto::{hash, verify_signature};
use data_model::iroha::transaction_payload::Kind;
use data_model::iroha::{
    AccountRegistration, AddAdmin, Mint, RemoveAdmin, SignedTransaction, TransactionPayload,
    Transfer,
};
use prost::Message;

use crate::ValidationError;

#[derive(Debug, PartialEq)]
pub(crate) enum TransactionKind {
    AddAdmin { public_key: [u8; 32] },
    RemoveAdmin { public_key: [u8; 32] },
    Transfer { recipient: [u8; 32], amount: u64 },
    Mint { recipient: [u8; 32], amount: u64 },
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
) -> Result<ParsedTransaction, ValidationError> {
    if signed_transaction.hash != hash(&signed_transaction.payload) {
        return Err(ValidationError::HashMismatch);
    }

    let transaction_payload = TransactionPayload::decode(signed_transaction.payload.as_slice())
        .map_err(|_| ValidationError::MalformedPayload)?;

    let kind = transaction_payload
        .kind
        .ok_or(ValidationError::MissingKind)?;

    if let Kind::Transfer(Transfer { amount: 0, .. }) | Kind::Mint(Mint { amount: 0, .. }) = kind {
        return Err(ValidationError::ZeroAmount);
    }

    let sender = <[u8; 32]>::try_from(transaction_payload.sender.as_slice())
        .map_err(|_| ValidationError::InvalidSender)?;

    let kind = match kind {
        Kind::AddAdmin(AddAdmin { admin_public_key }) => {
            let admin_public_key_array: [u8; 32] =
                <[u8; 32]>::try_from(admin_public_key.as_slice())
                    .map_err(|_| ValidationError::InvalidAccount)?;

            TransactionKind::AddAdmin {
                public_key: admin_public_key_array,
            }
        }
        Kind::RemoveAdmin(RemoveAdmin { admin_public_key }) => {
            let admin_public_key_array: [u8; 32] =
                <[u8; 32]>::try_from(admin_public_key.as_slice())
                    .map_err(|_| ValidationError::InvalidAccount)?;

            TransactionKind::RemoveAdmin {
                public_key: admin_public_key_array,
            }
        }
        Kind::Transfer(Transfer { recipient, amount }) => {
            let recipient = parse_recipient(&recipient)?;
            if sender == recipient {
                return Err(ValidationError::SenderIsRecipient);
            }
            TransactionKind::Transfer { recipient, amount }
        }
        Kind::Mint(Mint { recipient, amount }) => TransactionKind::Mint {
            recipient: parse_recipient(&recipient)?,
            amount,
        },
        Kind::AccountRegistration(AccountRegistration { account }) => {
            TransactionKind::AccountRegistration {
                account: <[u8; 32]>::try_from(account.as_slice())
                    .map_err(|_| ValidationError::InvalidAccount)?,
            }
        }
    };

    let signature = <[u8; 64]>::try_from(signed_transaction.signature.as_slice())
        .map_err(|_| ValidationError::InvalidSignature)?;

    if !verify_signature(&sender, &signed_transaction.payload, &signature) {
        return Err(ValidationError::InvalidSignature);
    }

    Ok(ParsedTransaction {
        sender,
        nonce: transaction_payload.nonce,
        kind,
    })
}

fn parse_recipient(recipient: &[u8]) -> Result<[u8; 32], ValidationError> {
    <[u8; 32]>::try_from(recipient).map_err(|_| ValidationError::InvalidRecipient)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        account_registration_kind, add_admin_kind, mint_kind, remove_admin_kind,
        signed_transaction, transfer_kind, valid_payload,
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
    fn valid_mint() {
        let sender_key = KeyPair::generate();
        let recipient = KeyPair::generate().public_key();
        let transaction_payload = TransactionPayload {
            kind: mint_kind(recipient.to_vec(), 100),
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
                kind: TransactionKind::Mint {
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
            Err(ValidationError::InvalidAccount)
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
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn mint_to_sender_is_valid() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: mint_kind(sender_key.public_key().to_vec(), 100),
            ..valid_payload(&sender_key)
        };

        assert!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            ))
            .is_ok()
        );
    }

    #[test]
    fn mint_with_zero_amount() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: mint_kind(KeyPair::generate().public_key().to_vec(), 0),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(ValidationError::ZeroAmount)
        );
    }

    #[test]
    fn mint_with_short_recipient() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: mint_kind(vec![1; 31], 100),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(ValidationError::InvalidRecipient)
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
            Err(ValidationError::MissingKind)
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
        let mut transaction = signed_transaction(&sender_key, to_protobuf_bytes(&modified_payload));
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
        let mut transaction =
            signed_transaction(&sender_key, to_protobuf_bytes(&valid_payload(&sender_key)));
        transaction.hash = vec![];

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::HashMismatch)
        );
    }

    #[test]
    fn invalid_payload_bytes() {
        let sender_key = KeyPair::generate();
        let transaction = signed_transaction(&sender_key, vec![0xa, 0xb, 0xc]);

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::MalformedPayload)
        );
    }

    #[test]
    fn empty_payload() {
        let sender_key = KeyPair::generate();
        let transaction = signed_transaction(&sender_key, vec![]);

        assert_eq!(
            parse_transaction(&transaction),
            Err(ValidationError::MissingKind)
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
            Err(ValidationError::InvalidSender)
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
            Err(ValidationError::InvalidSender)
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
            Err(ValidationError::InvalidSender)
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
            Err(ValidationError::InvalidSignature)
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
            Err(ValidationError::InvalidSignature)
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
            Err(ValidationError::InvalidRecipient)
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
            Err(ValidationError::InvalidRecipient)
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
            Err(ValidationError::InvalidRecipient)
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
            Err(ValidationError::InvalidSignature)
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
            Err(ValidationError::InvalidSignature)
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
            Err(ValidationError::InvalidSignature)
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
            Err(ValidationError::InvalidSignature)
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
            Err(ValidationError::InvalidSignature)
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
            Err(ValidationError::ZeroAmount)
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
            Err(ValidationError::SenderIsRecipient)
        );
    }

    #[test]
    fn valid_add_admin() {
        let sender_key = KeyPair::generate();
        let public_key = KeyPair::generate().public_key();
        let transaction_payload = TransactionPayload {
            kind: add_admin_kind(public_key.to_vec()),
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
                kind: TransactionKind::AddAdmin { public_key },
            })
        );
    }

    #[test]
    fn valid_remove_admin() {
        let sender_key = KeyPair::generate();
        let public_key = KeyPair::generate().public_key();
        let transaction_payload = TransactionPayload {
            kind: remove_admin_kind(public_key.to_vec()),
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
                kind: TransactionKind::RemoveAdmin { public_key },
            })
        );
    }

    #[test]
    fn add_admin_with_short_key() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: add_admin_kind(vec![1; 31]),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(ValidationError::InvalidAccount)
        );
    }

    #[test]
    fn remove_admin_with_long_key() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: remove_admin_kind(vec![1; 33]),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(ValidationError::InvalidAccount)
        );
    }

    #[test]
    fn add_admin_with_wrong_signer() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            kind: add_admin_kind(KeyPair::generate().public_key().to_vec()),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &KeyPair::generate(),
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(ValidationError::InvalidSignature)
        );
    }
}
