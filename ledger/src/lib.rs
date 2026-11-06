mod transaction;

#[cfg(test)]
mod test_support;

use std::collections::{HashMap, HashSet};

use data_model::iroha::{Block, SignedTransaction};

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
    minters_pub_keys: HashSet<[u8; 32]>,
}

impl Ledger {
    pub fn with_genesis(minters_pub_keys: HashSet<[u8; 32]>) -> Ledger {
        Ledger {
            minters_pub_keys,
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
                apply_transaction(&account_id_to_account, &self.minters_pub_keys, &transaction)?;
        }

        self.account_id_to_account = account_id_to_account;
        Ok(())
    }
}

fn apply_transaction(
    account_id_to_account: &HashMap<[u8; 32], AccountState>,
    minters_pub_keys: &HashSet<[u8; 32]>,
    signed_transaction: &SignedTransaction,
) -> Result<HashMap<[u8; 32], AccountState>, ValidationError> {
    let transaction = parse_transaction(signed_transaction)?;
    let is_mint = transaction.sender == transaction.recipient;
    if is_mint && !minters_pub_keys.contains(&transaction.sender) {
        return Err(ValidationError::SenderIsRecipient);
    }

    let last_nonce = account_id_to_account
        .get(&transaction.sender)
        .map_or(0, |state| state.nonce);
    if last_nonce.checked_add(1) != Some(transaction.nonce) {
        return Err(ValidationError::InvalidNonce);
    }

    let (sender_balance, recipient_balance) = if is_mint {
        let balance = account_id_to_account
            .get(&transaction.sender)
            .map_or(0, |state| state.balance)
            .checked_add(transaction.amount)
            .ok_or(ValidationError::BalanceOverflow)?;
        (balance, balance)
    } else {
        let sender_balance = account_id_to_account
            .get(&transaction.sender)
            .map_or(0, |state| state.balance)
            .checked_sub(transaction.amount)
            .ok_or(ValidationError::InsufficientBalance)?;
        let recipient_balance = account_id_to_account
            .get(&transaction.recipient)
            .map_or(0, |state| state.balance)
            .checked_add(transaction.amount)
            .ok_or(ValidationError::BalanceOverflow)?;
        (sender_balance, recipient_balance)
    };

    let sender_account_state = AccountState {
        balance: sender_balance,
        nonce: transaction.nonce,
    };

    let recipient_account_state = AccountState {
        balance: recipient_balance,
        nonce: account_id_to_account
            .get(&transaction.recipient)
            .map_or(0, |state| state.nonce),
    };

    let mut account_id_to_account_after_transaction = account_id_to_account.clone();
    account_id_to_account_after_transaction.insert(transaction.recipient, recipient_account_state);
    account_id_to_account_after_transaction.insert(transaction.sender, sender_account_state);
    Ok(account_id_to_account_after_transaction)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{sign_payload, valid_payload};
    use crypto::KeyPair;
    use data_model::iroha::TransactionPayload;

    fn single_transaction_block(transaction: &SignedTransaction) -> Block {
        Block {
            transactions: vec![transaction.clone()],
            ..Block::default()
        }
    }

    fn funded_ledger(accounts: &[(&KeyPair, u64)], minters: &[&KeyPair]) -> Ledger {
        let test_setup_minter_key = KeyPair::generate();
        let mut ledger = Ledger::with_genesis(
            minters
                .iter()
                .map(|key| key.public_key())
                .chain([test_setup_minter_key.public_key()])
                .collect(),
        );

        let mut nonce = 0;
        for (account_key, balance) in accounts {
            for recipient_key in [&test_setup_minter_key, *account_key] {
                nonce += 1;
                transfer(
                    &mut ledger,
                    &test_setup_minter_key,
                    recipient_key,
                    *balance,
                    nonce,
                )
                .expect("test setup funding failed");
            }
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
            amount,
            nonce,
            recipient: recipient_key.public_key().to_vec(),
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
    fn minter_mints_to_own_account() {
        let minter_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&minter_key]);

        assert_eq!(
            transfer(&mut ledger, &minter_key, &minter_key, 100, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&minter_key.public_key()), 100);
    }

    #[test]
    fn funded_minter_mints() {
        let minter_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&minter_key, 100)], &[&minter_key]);

        assert_eq!(
            transfer(&mut ledger, &minter_key, &minter_key, 50, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&minter_key.public_key()), 150);
    }

    #[test]
    fn non_minter_self_payload_is_rejected() {
        let minter_key = KeyPair::generate();
        let user_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&user_key, 100)], &[&minter_key]);

        assert_eq!(
            transfer(&mut ledger, &user_key, &user_key, 10, 1),
            Err(ValidationError::SenderIsRecipient)
        );
        assert_eq!(
            transfer(&mut ledger, &user_key, &user_key, 10, 2),
            Err(ValidationError::SenderIsRecipient)
        );
        assert_eq!(ledger.balance(&user_key.public_key()), 100);
        assert_eq!(
            transfer(&mut ledger, &user_key, &KeyPair::generate(), 10, 1),
            Ok(())
        );
        assert_eq!(
            transfer(&mut ledger, &minter_key, &minter_key, 10, 1),
            Ok(())
        );
    }

    #[test]
    fn replayed_mint_is_rejected() {
        let minter_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&minter_key]);

        assert_eq!(
            transfer(&mut ledger, &minter_key, &minter_key, 100, 1),
            Ok(())
        );
        assert_eq!(
            transfer(&mut ledger, &minter_key, &minter_key, 100, 1),
            Err(ValidationError::InvalidNonce)
        );
        assert_eq!(ledger.balance(&minter_key.public_key()), 100);
    }

    #[test]
    fn mint_overflow_is_rejected() {
        let minter_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&minter_key, u64::MAX)], &[&minter_key]);

        assert_eq!(
            transfer(&mut ledger, &minter_key, &minter_key, 1, 1),
            Err(ValidationError::BalanceOverflow)
        );
        assert_eq!(ledger.balance(&minter_key.public_key()), u64::MAX);
        assert_eq!(
            transfer(&mut ledger, &minter_key, &KeyPair::generate(), 1, 1),
            Ok(())
        );
    }

    #[test]
    fn minter_can_transfer() {
        let minter_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&minter_key, 100)], &[&minter_key]);

        assert_eq!(
            transfer(&mut ledger, &minter_key, &recipient_key, 30, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&minter_key.public_key()), 70);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 30);
    }
}
