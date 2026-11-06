mod transaction;

#[cfg(test)]
mod test_support;

use std::collections::{HashMap, HashSet};

use data_model::iroha::{Block, SignedTransaction};

use transaction::{TransactionKind, parse_transaction};

#[derive(Debug, PartialEq)]
pub enum ValidationError {
    HashMismatch,
    MalformedPayload,
    MissingKind,
    ZeroAmount,
    InvalidSender,
    InvalidRecipient,
    SenderIsRecipient,
    InvalidSignature,
    InvalidNonce,
    NotAdmin,
    InsufficientBalance,
    BalanceOverflow,
}

#[derive(Clone, Default)]
struct AccountState {
    balance: u64,
    nonce: u64,
}

#[derive(Default)]
pub struct Ledger {
    account_id_to_account: HashMap<[u8; 32], AccountState>,
    admins_pub_keys: HashSet<[u8; 32]>,
}

impl Ledger {
    pub fn with_genesis(admins_pub_keys: HashSet<[u8; 32]>) -> Ledger {
        Ledger {
            admins_pub_keys,
            ..Ledger::default()
        }
    }

    pub fn balance(&self, account: &[u8; 32]) -> u64 {
        self.account_id_to_account
            .get(account)
            .map_or(0, |state| state.balance)
    }

    pub fn apply_block(&mut self, block: Block) -> Result<(), ValidationError> {
        let mut account_id_to_account = self.account_id_to_account.clone();
        for transaction in block.transactions {
            account_id_to_account =
                apply_transaction(&account_id_to_account, &self.admins_pub_keys, &transaction)?;
        }

        self.account_id_to_account = account_id_to_account;
        Ok(())
    }
}

fn apply_transaction(
    account_id_to_account: &HashMap<[u8; 32], AccountState>,
    admins_pub_keys: &HashSet<[u8; 32]>,
    signed_transaction: &SignedTransaction,
) -> Result<HashMap<[u8; 32], AccountState>, ValidationError> {
    let transaction = parse_transaction(signed_transaction)?;
    if transaction.kind == TransactionKind::Mint && !admins_pub_keys.contains(&transaction.sender) {
        return Err(ValidationError::NotAdmin);
    }

    let mut account_id_to_account_after_transaction = account_id_to_account.clone();

    let sender_account = account_id_to_account_after_transaction
        .entry(transaction.sender)
        .or_default();
    if sender_account.nonce.checked_add(1) != Some(transaction.nonce) {
        return Err(ValidationError::InvalidNonce);
    }
    sender_account.nonce = transaction.nonce;
    if transaction.kind == TransactionKind::Transfer {
        sender_account.balance = sender_account
            .balance
            .checked_sub(transaction.amount)
            .ok_or(ValidationError::InsufficientBalance)?;
    }

    let recipient_account = account_id_to_account_after_transaction
        .entry(transaction.recipient)
        .or_default();
    recipient_account.balance = recipient_account
        .balance
        .checked_add(transaction.amount)
        .ok_or(ValidationError::BalanceOverflow)?;

    Ok(account_id_to_account_after_transaction)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{mint_kind, sign_payload, transfer_kind, valid_payload};
    use crypto::KeyPair;
    use data_model::iroha::TransactionPayload;

    fn single_transaction_block(transaction: &SignedTransaction) -> Block {
        Block {
            transactions: vec![transaction.clone()],
            ..Block::default()
        }
    }

    fn funded_ledger(accounts: &[(&KeyPair, u64)], admins: &[&KeyPair]) -> Ledger {
        let test_setup_admin_key = KeyPair::generate();
        let mut ledger = Ledger::with_genesis(
            admins
                .iter()
                .map(|key| key.public_key())
                .chain([test_setup_admin_key.public_key()])
                .collect(),
        );

        let mut nonce = 0;
        for (account_key, balance) in accounts {
            mint(
                &mut ledger,
                &test_setup_admin_key,
                &test_setup_admin_key,
                *balance,
                nonce + 1,
            )
            .expect("test setup mint failed");
            transfer(
                &mut ledger,
                &test_setup_admin_key,
                account_key,
                *balance,
                nonce + 2,
            )
            .expect("test setup transfer failed");
            nonce += 2;
        }

        ledger
    }

    fn transfer(
        ledger: &mut Ledger,
        sender_key: &KeyPair,
        recipient_key: &KeyPair,
        amount: u64,
        nonce: u64,
    ) -> Result<(), ValidationError> {
        let payload = TransactionPayload {
            nonce,
            kind: transfer_kind(recipient_key.public_key().to_vec(), amount),
            ..valid_payload(sender_key)
        };
        ledger.apply_block(single_transaction_block(&sign_payload(
            sender_key, &payload,
        )))
    }

    fn mint(
        ledger: &mut Ledger,
        sender_key: &KeyPair,
        recipient_key: &KeyPair,
        amount: u64,
        nonce: u64,
    ) -> Result<(), ValidationError> {
        let payload = TransactionPayload {
            nonce,
            kind: mint_kind(recipient_key.public_key().to_vec(), amount),
            ..valid_payload(sender_key)
        };
        ledger.apply_block(single_transaction_block(&sign_payload(
            sender_key, &payload,
        )))
    }

    #[test]
    fn funded_balance_is_readable() {
        let account_key = KeyPair::generate();
        let ledger = funded_ledger(&[(&account_key, 500)], &[]);

        assert_eq!(ledger.balance(&account_key.public_key()), 500);
        assert_eq!(ledger.balance(&KeyPair::generate().public_key()), 0);
    }

    #[test]
    fn transfer_moves_amount() {
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100)], &[]);

        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 30, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), 70);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 30);
    }

    #[test]
    fn transfer_of_full_balance() {
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100)], &[]);

        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 100, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), 0);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 100);
    }

    #[test]
    fn insufficient_balance_is_rejected() {
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 50)], &[]);

        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 100, 1),
            Err(ValidationError::InsufficientBalance)
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), 50);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 0);
        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 50, 1),
            Ok(())
        );
    }

    #[test]
    fn unknown_sender_is_rejected() {
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = Ledger::default();

        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 1, 1),
            Err(ValidationError::InsufficientBalance)
        );
    }

    #[test]
    fn recipient_overflow_is_rejected() {
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100), (&recipient_key, u64::MAX)], &[]);

        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 1, 1),
            Err(ValidationError::BalanceOverflow)
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), 100);
        assert_eq!(ledger.balance(&recipient_key.public_key()), u64::MAX);
        assert_eq!(
            transfer(&mut ledger, &sender_key, &KeyPair::generate(), 1, 1),
            Ok(())
        );
    }

    #[test]
    fn replayed_transaction_is_rejected() {
        let sender_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 200)], &[]);
        let transaction = sign_payload(&sender_key, &valid_payload(&sender_key));

        assert_eq!(
            ledger.apply_block(single_transaction_block(&transaction)),
            Ok(())
        );
        assert_eq!(
            ledger.apply_block(single_transaction_block(&transaction)),
            Err(ValidationError::InvalidNonce)
        );
    }

    #[test]
    fn zero_nonce_is_rejected() {
        let sender_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100)], &[]);

        assert_eq!(
            transfer(&mut ledger, &sender_key, &KeyPair::generate(), 1, 0),
            Err(ValidationError::InvalidNonce)
        );
    }

    #[test]
    fn nonce_gap_is_rejected_and_keeps_stored_nonce() {
        let sender_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 300)], &[]);

        assert_eq!(
            transfer(&mut ledger, &sender_key, &KeyPair::generate(), 1, 1),
            Ok(())
        );
        assert_eq!(
            transfer(&mut ledger, &sender_key, &KeyPair::generate(), 1, 3),
            Err(ValidationError::InvalidNonce)
        );
        assert_eq!(
            transfer(&mut ledger, &sender_key, &KeyPair::generate(), 1, 2),
            Ok(())
        );
    }

    #[test]
    fn accounts_have_separate_nonces() {
        let first_key = KeyPair::generate();
        let second_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&first_key, 100), (&second_key, 100)], &[]);

        assert_eq!(
            transfer(&mut ledger, &first_key, &KeyPair::generate(), 1, 1),
            Ok(())
        );
        assert_eq!(
            transfer(&mut ledger, &second_key, &KeyPair::generate(), 1, 1),
            Ok(())
        );
    }

    #[test]
    fn admin_mints_to_own_account() {
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key]);

        assert_eq!(mint(&mut ledger, &admin_key, &admin_key, 100, 1), Ok(()));
        assert_eq!(ledger.balance(&admin_key.public_key()), 100);
    }

    #[test]
    fn funded_admin_mints() {
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&admin_key, 100)], &[&admin_key]);

        assert_eq!(mint(&mut ledger, &admin_key, &admin_key, 50, 1), Ok(()));
        assert_eq!(ledger.balance(&admin_key.public_key()), 150);
    }

    #[test]
    fn non_admin_mint_is_rejected() {
        let admin_key = KeyPair::generate();
        let user_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&user_key, 100)], &[&admin_key]);

        assert_eq!(
            mint(&mut ledger, &user_key, &recipient_key, 10, 1),
            Err(ValidationError::NotAdmin)
        );
        assert_eq!(
            mint(&mut ledger, &user_key, &recipient_key, 10, 2),
            Err(ValidationError::NotAdmin)
        );
        assert_eq!(ledger.balance(&recipient_key.public_key()), 0);
        assert_eq!(
            transfer(&mut ledger, &user_key, &recipient_key, 10, 1),
            Ok(())
        );
    }

    #[test]
    fn admin_mints_to_other_account() {
        let admin_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&admin_key, 5)], &[&admin_key]);

        assert_eq!(
            mint(&mut ledger, &admin_key, &recipient_key, 100, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 5);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 100);
        assert_eq!(
            mint(&mut ledger, &admin_key, &recipient_key, 100, 1),
            Err(ValidationError::InvalidNonce)
        );
    }

    #[test]
    fn admin_self_transfer_is_rejected() {
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&admin_key, 100)], &[&admin_key]);

        assert_eq!(
            transfer(&mut ledger, &admin_key, &admin_key, 10, 1),
            Err(ValidationError::SenderIsRecipient)
        );
    }

    #[test]
    fn replayed_mint_is_rejected() {
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key]);

        assert_eq!(mint(&mut ledger, &admin_key, &admin_key, 100, 1), Ok(()));
        assert_eq!(
            mint(&mut ledger, &admin_key, &admin_key, 100, 1),
            Err(ValidationError::InvalidNonce)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 100);
    }

    #[test]
    fn mint_overflow_is_rejected() {
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&admin_key, u64::MAX)], &[&admin_key]);

        assert_eq!(
            mint(&mut ledger, &admin_key, &admin_key, 1, 1),
            Err(ValidationError::BalanceOverflow)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), u64::MAX);
        assert_eq!(
            transfer(&mut ledger, &admin_key, &KeyPair::generate(), 1, 1),
            Ok(())
        );
    }

    #[test]
    fn admin_can_transfer() {
        let admin_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&admin_key, 100)], &[&admin_key]);

        assert_eq!(
            transfer(&mut ledger, &admin_key, &recipient_key, 30, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 70);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 30);
    }
}
