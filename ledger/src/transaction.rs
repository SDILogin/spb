use crypto::{hash, verify_signature};

use data_model::spb::transfer::v1::{
    AccountRegistration, SignedTransaction, TransactionPayload, Transfer, transaction_payload::Kind,
};
use prost::Message;

use std::collections::{HashMap, HashSet};
use std::fmt;

use data_model::spb::v1::SignedTransactionList;

use crate::{AccountState, BlockError};

pub(crate) const TRANSFER_LABEL: &[u8] = b"spb.transfer.v1.TransactionPayload";

#[derive(Debug, PartialEq)]
pub enum TransactionError {
    HashMismatch,
    MalformedPayload,
    InvalidLabel,
    MissingKind,
    ZeroAmount,
    InvalidSender,
    InvalidRecipient,
    InvalidAccount,
    AccountAlreadyRegistered,
    SenderIsRecipient,
    InvalidSignature,
    InvalidNonce,
    NotAdmin,
    InsufficientBalance,
    BalanceOverflow,
}

impl std::error::Error for TransactionError {}

impl fmt::Display for TransactionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let error_text = match self {
            Self::HashMismatch => "the transaction hash does not match the payload",
            Self::MalformedPayload => "cannot decode the transaction payload",
            Self::InvalidLabel => "the transaction payload label is invalid",
            Self::MissingKind => "the transaction kind is missing",
            Self::ZeroAmount => "the transfer amount must be greater than zero",
            Self::InvalidSender => {
                "the sender must be the 32-byte public key of a registered account"
            }
            Self::InvalidRecipient => {
                "the recipient must be the 32-byte public key of a registered account"
            }
            Self::InvalidAccount => "the new account's public key must be 32 bytes",
            Self::AccountAlreadyRegistered => "the account is already registered",
            Self::SenderIsRecipient => "the sender and recipient must be different accounts",
            Self::InvalidSignature => "the transaction signature is invalid",
            Self::InvalidNonce => {
                "the transaction nonce must be one greater than the sender's last nonce"
            }
            Self::NotAdmin => "only an admin can register an account",
            Self::InsufficientBalance => "the sender has insufficient funds for this transfer",
            Self::BalanceOverflow => "the transfer would exceed the recipient's maximum balance",
        };
        f.write_str(error_text)
    }
}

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
) -> Result<ParsedTransaction, TransactionError> {
    if signed_transaction.hash != hash(&signed_transaction.payload) {
        return Err(TransactionError::HashMismatch);
    }

    let transaction_payload = TransactionPayload::decode(signed_transaction.payload.as_slice())
        .map_err(|_| TransactionError::MalformedPayload)?;

    if transaction_payload.label != TRANSFER_LABEL {
        return Err(TransactionError::InvalidLabel);
    }

    let kind = transaction_payload
        .kind
        .ok_or(TransactionError::MissingKind)?;

    if let Kind::Transfer(Transfer { amount: 0, .. }) = kind {
        return Err(TransactionError::ZeroAmount);
    }

    let sender = <[u8; 32]>::try_from(transaction_payload.sender.as_slice())
        .map_err(|_| TransactionError::InvalidSender)?;

    let kind = match kind {
        Kind::Transfer(Transfer { recipient, amount }) => {
            let recipient = parse_recipient(&recipient)?;
            if sender == recipient {
                return Err(TransactionError::SenderIsRecipient);
            }
            TransactionKind::Transfer { recipient, amount }
        }
        Kind::AccountRegistration(AccountRegistration { account }) => {
            TransactionKind::AccountRegistration {
                account: <[u8; 32]>::try_from(account.as_slice())
                    .map_err(|_| TransactionError::InvalidAccount)?,
            }
        }
    };

    let signature = <[u8; 64]>::try_from(signed_transaction.signature.as_slice())
        .map_err(|_| TransactionError::InvalidSignature)?;

    if !verify_signature(&sender, &signed_transaction.payload, &signature) {
        return Err(TransactionError::InvalidSignature);
    }

    Ok(ParsedTransaction {
        sender,
        nonce: transaction_payload.nonce,
        kind,
    })
}

fn parse_recipient(recipient: &[u8]) -> Result<[u8; 32], TransactionError> {
    <[u8; 32]>::try_from(recipient).map_err(|_| TransactionError::InvalidRecipient)
}

struct LedgerSnapshot {
    account_id_to_account: HashMap<[u8; 32], AccountState>,
}

fn apply_transaction(
    ledger_snapshot: &LedgerSnapshot,
    signed_transaction: &SignedTransaction,
    admins_pub_keys: &HashSet<[u8; 32]>,
) -> Result<LedgerSnapshot, TransactionError> {
    let ParsedTransaction {
        sender,
        nonce,
        kind,
    } = parse_transaction(signed_transaction)?;

    let needs_admin = !matches!(kind, TransactionKind::Transfer { .. });
    if needs_admin && !admins_pub_keys.contains(&sender) {
        return Err(TransactionError::NotAdmin);
    }

    let mut account_id_to_account_after_transaction = ledger_snapshot.account_id_to_account.clone();
    let sender_account = account_id_to_account_after_transaction
        .get_mut(&sender)
        .ok_or(TransactionError::InvalidSender)?;
    if sender_account.nonce.checked_add(1) != Some(nonce) {
        return Err(TransactionError::InvalidNonce);
    }
    sender_account.nonce = nonce;

    match kind {
        TransactionKind::Transfer { recipient, amount } => {
            sender_account.balance = sender_account
                .balance
                .checked_sub(amount)
                .ok_or(TransactionError::InsufficientBalance)?;
            credit(
                &mut account_id_to_account_after_transaction,
                &recipient,
                amount,
            )?;
        }
        TransactionKind::AccountRegistration { account } => {
            if account_id_to_account_after_transaction.contains_key(&account) {
                return Err(TransactionError::AccountAlreadyRegistered);
            }
            account_id_to_account_after_transaction.insert(account, AccountState::default());
        }
    }

    let ledger_snapshot_after_transaction = LedgerSnapshot {
        account_id_to_account: account_id_to_account_after_transaction,
    };
    Ok(ledger_snapshot_after_transaction)
}

fn credit(
    account_id_to_account: &mut HashMap<[u8; 32], AccountState>,
    recipient: &[u8; 32],
    amount: u64,
) -> Result<(), TransactionError> {
    let recipient_account = account_id_to_account
        .get_mut(recipient)
        .ok_or(TransactionError::InvalidRecipient)?;
    recipient_account.balance = recipient_account
        .balance
        .checked_add(amount)
        .ok_or(TransactionError::BalanceOverflow)?;
    Ok(())
}

pub(crate) fn apply_transfers_or_err(
    signed_transaction_list: &SignedTransactionList,
    account_id_to_account: &HashMap<[u8; 32], AccountState>,
    admins_pub_keys: &HashSet<[u8; 32]>,
) -> Result<HashMap<[u8; 32], AccountState>, BlockError> {
    let signed_transactions = &signed_transaction_list.transactions;
    if signed_transactions.is_empty() {
        return Err(BlockError::EmptyBlock);
    }

    let mut ledger_snapshot = LedgerSnapshot {
        account_id_to_account: account_id_to_account.clone(),
    };
    for signed_transaction in signed_transactions {
        ledger_snapshot = apply_transaction(&ledger_snapshot, signed_transaction, admins_pub_keys)?;
    }

    Ok(ledger_snapshot.account_id_to_account)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::*;
    use crate::{BlockApplyResult, BlockError};
    use crypto::KeyPair;
    use data_model::spb::governance::v1::Mint;
    use data_model::spb::governance::v1::governance_proposal_payload::Kind as ProposalKind;
    use data_model::to_protobuf_bytes;

    #[test]
    fn not_admin_message_explains_registration_permissions() {
        assert_eq!(
            TransactionError::NotAdmin.to_string(),
            "only an admin can register an account"
        );
    }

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
            Err(TransactionError::InvalidAccount)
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
            Err(TransactionError::InvalidSignature)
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
            Err(TransactionError::MissingKind)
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
            Err(TransactionError::HashMismatch)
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
            Err(TransactionError::InvalidSignature)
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
            Err(TransactionError::HashMismatch)
        );
    }

    #[test]
    fn invalid_payload_bytes() {
        let sender_key = KeyPair::generate();
        let transaction = signed_transaction(&sender_key, vec![0xa, 0xb, 0xc]);

        assert_eq!(
            parse_transaction(&transaction),
            Err(TransactionError::MalformedPayload)
        );
    }

    #[test]
    fn empty_payload() {
        let sender_key = KeyPair::generate();
        let transaction = signed_transaction(&sender_key, vec![]);

        assert_eq!(
            parse_transaction(&transaction),
            Err(TransactionError::InvalidLabel)
        );
    }

    #[test]
    fn wrong_label() {
        let sender_key = KeyPair::generate();
        let transaction_payload = TransactionPayload {
            label: b"spb.governance.v1.GovernanceProposalPayload".to_vec(),
            ..valid_payload(&sender_key)
        };

        assert_eq!(
            parse_transaction(&signed_transaction(
                &sender_key,
                to_protobuf_bytes(&transaction_payload)
            )),
            Err(TransactionError::InvalidLabel)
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
            Err(TransactionError::InvalidSender)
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
            Err(TransactionError::InvalidSender)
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
            Err(TransactionError::InvalidSender)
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
            Err(TransactionError::InvalidSignature)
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
            Err(TransactionError::InvalidSignature)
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
            Err(TransactionError::InvalidRecipient)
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
            Err(TransactionError::InvalidRecipient)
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
            Err(TransactionError::InvalidRecipient)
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
            Err(TransactionError::InvalidSignature)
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
            Err(TransactionError::InvalidSignature)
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
            Err(TransactionError::InvalidSignature)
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
            Err(TransactionError::InvalidSignature)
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
            Err(TransactionError::InvalidSignature)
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
            Err(TransactionError::ZeroAmount)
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
            Err(TransactionError::SenderIsRecipient)
        );
    }

    #[test]
    fn transfer_moves_amount() {
        let peer_key = KeyPair::generate();
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100), (&recipient_key, 0)], &[], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 30, 1),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), Some(70));
        assert_eq!(ledger.balance(&recipient_key.public_key()), Some(30));
    }

    #[test]
    fn transfer_of_full_balance() {
        let peer_key = KeyPair::generate();
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100), (&recipient_key, 0)], &[], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 100, 1),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), Some(0));
        assert_eq!(ledger.balance(&recipient_key.public_key()), Some(100));
    }

    #[test]
    fn insufficient_balance_is_rejected() {
        let peer_key = KeyPair::generate();
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 50), (&recipient_key, 0)], &[], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 100, 1),
            Err(BlockError::Transaction(
                TransactionError::InsufficientBalance
            ))
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), Some(50));
        assert_eq!(ledger.balance(&recipient_key.public_key()), Some(0));
        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 50, 1),
            Ok(BlockApplyResult::Applied)
        );
    }

    #[test]
    fn unknown_sender_is_rejected() {
        let peer_key = KeyPair::generate();
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 1, 1),
            Err(BlockError::Transaction(TransactionError::InvalidSender))
        );
    }

    #[test]
    fn recipient_overflow_is_rejected() {
        let peer_key = KeyPair::generate();
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let other_key = KeyPair::generate();
        let mut ledger = funded_ledger(
            &[
                (&sender_key, 100),
                (&recipient_key, u64::MAX),
                (&other_key, 0),
            ],
            &[],
            &peer_key,
        );

        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 1, 1),
            Err(BlockError::Transaction(TransactionError::BalanceOverflow))
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), Some(100));
        assert_eq!(ledger.balance(&recipient_key.public_key()), Some(u64::MAX));
        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &other_key, 1, 1),
            Ok(BlockApplyResult::Applied)
        );
    }

    #[test]
    fn replayed_transaction_is_rejected() {
        let peer_key = KeyPair::generate();
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 200), (&recipient_key, 0)], &[], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 100, 1),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 100, 1),
            Err(BlockError::Transaction(TransactionError::InvalidNonce))
        );
    }

    #[test]
    fn zero_nonce_is_rejected() {
        let peer_key = KeyPair::generate();
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100), (&recipient_key, 0)], &[], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 1, 0),
            Err(BlockError::Transaction(TransactionError::InvalidNonce))
        );
    }

    #[test]
    fn nonce_gap_is_rejected_and_keeps_stored_nonce() {
        let peer_key = KeyPair::generate();
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 300), (&recipient_key, 0)], &[], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 1, 1),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 1, 3),
            Err(BlockError::Transaction(TransactionError::InvalidNonce))
        );
        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 1, 2),
            Ok(BlockApplyResult::Applied)
        );
    }

    #[test]
    fn accounts_have_separate_nonces() {
        let peer_key = KeyPair::generate();
        let first_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let second_key = KeyPair::generate();
        let mut ledger = funded_ledger(
            &[(&first_key, 100), (&second_key, 100), (&recipient_key, 0)],
            &[],
            &peer_key,
        );

        assert_eq!(
            transfer(&mut ledger, &peer_key, &first_key, &recipient_key, 1, 1),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(
            transfer(&mut ledger, &peer_key, &second_key, &recipient_key, 1, 1),
            Ok(BlockApplyResult::Applied)
        );
    }

    #[test]
    fn admin_self_transfer_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&admin_key, 100)], &[&admin_key], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &admin_key, &admin_key, 10, 1),
            Err(BlockError::Transaction(TransactionError::SenderIsRecipient))
        );
    }

    #[test]
    fn signed_proposal_is_not_a_transaction() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let proposal_payload = governance_proposal_payload_bytes(
            1,
            ProposalKind::Mint(Mint {
                recipient: admin_key.public_key().to_vec(),
                amount: 10,
            }),
        );

        assert_eq!(
            apply_in_next_block(
                &mut ledger,
                &peer_key,
                signed_transaction(&admin_key, proposal_payload)
            ),
            Err(BlockError::Transaction(TransactionError::InvalidLabel))
        );
    }

    #[test]
    fn admin_can_transfer() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(
            &[(&admin_key, 100), (&recipient_key, 0)],
            &[&admin_key],
            &peer_key,
        );

        assert_eq!(
            transfer(&mut ledger, &peer_key, &admin_key, &recipient_key, 30, 1),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), Some(70));
        assert_eq!(ledger.balance(&recipient_key.public_key()), Some(30));
    }

    #[test]
    fn admin_registers_account() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            register(&mut ledger, &peer_key, &admin_key, &account_key, 1),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&account_key.public_key()), Some(0));
        assert_eq!(
            mint(&mut ledger, &peer_key, &[&admin_key], &account_key, 10),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&account_key.public_key()), Some(10));
    }

    #[test]
    fn non_admin_registration_is_rejected() {
        let peer_key = KeyPair::generate();
        let user_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&user_key, 100)], &[], &peer_key);

        assert_eq!(
            register(&mut ledger, &peer_key, &user_key, &account_key, 1),
            Err(BlockError::Transaction(TransactionError::NotAdmin))
        );
        assert!(
            !ledger
                .account_id_to_account
                .contains_key(&account_key.public_key())
        );
    }

    #[test]
    fn repeated_registration_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let other_account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&account_key, 100)], &[&admin_key], &peer_key);

        assert_eq!(
            register(&mut ledger, &peer_key, &admin_key, &account_key, 1),
            Err(BlockError::Transaction(
                TransactionError::AccountAlreadyRegistered
            ))
        );
        assert_eq!(ledger.balance(&account_key.public_key()), Some(100));
        assert_eq!(
            register(&mut ledger, &peer_key, &admin_key, &other_account_key, 1),
            Ok(BlockApplyResult::Applied)
        );
    }

    #[test]
    fn replayed_registration_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            register(&mut ledger, &peer_key, &admin_key, &account_key, 1),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(
            register(&mut ledger, &peer_key, &admin_key, &account_key, 1),
            Err(BlockError::Transaction(TransactionError::InvalidNonce))
        );
    }

    #[test]
    fn transfer_to_unregistered_recipient_is_rejected() {
        let peer_key = KeyPair::generate();
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100)], &[], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 10, 1),
            Err(BlockError::Transaction(TransactionError::InvalidRecipient))
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), Some(100));
    }
}
