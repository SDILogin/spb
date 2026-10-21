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
    InsufficientBalance,
    BalanceOverflow,
}

#[derive(Default)]
struct AccountState {
    balance: u64,
    nonce: u64,
}

#[derive(Default)]
pub struct Ledger {
    account_id_to_account: HashMap<[u8; 32], AccountState>,
}

impl Ledger {
    pub fn with_genesis(balances: HashMap<[u8; 32], u64>) -> Ledger {
        Ledger {
            account_id_to_account: balances
                .into_iter()
                .map(|(account, balance)| (account, AccountState { balance, nonce: 0 }))
                .collect(),
        }
    }

    pub fn balance(&self, account: &[u8; 32]) -> u64 {
        self.account_id_to_account
            .get(account)
            .map_or(0, |state| state.balance)
    }

    pub fn apply_transaction(
        &mut self,
        signed_transaction: &SignedTransaction,
    ) -> Result<(), ValidationError> {
        let transaction = parse_transaction(signed_transaction)?;
        let last_nonce = self
            .account_id_to_account
            .get(&transaction.sender)
            .map_or(0, |state| state.nonce);
        if last_nonce.checked_add(1) != Some(transaction.nonce) {
            return Err(ValidationError::InvalidNonce);
        }

        let sender_balance = self
            .balance(&transaction.sender)
            .checked_sub(transaction.amount)
            .ok_or(ValidationError::InsufficientBalance)?;
        let recipient_balance = self
            .balance(&transaction.recipient)
            .checked_add(transaction.amount)
            .ok_or(ValidationError::BalanceOverflow)?;

        let sender_account = self
            .account_id_to_account
            .entry(transaction.sender)
            .or_default();
        sender_account.balance = sender_balance;
        sender_account.nonce = transaction.nonce;
        self.account_id_to_account
            .entry(transaction.recipient)
            .or_default()
            .balance = recipient_balance;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{sign_payload, valid_payload};
    use crypto::KeyPair;
    use data_model::iroha::TransactionPayload;

    fn funded_ledger(accounts: &[(&KeyPair, u64)]) -> Ledger {
        Ledger::with_genesis(
            accounts
                .iter()
                .map(|(key, balance)| (key.public_key(), *balance))
                .collect(),
        )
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
        ledger.apply_transaction(&sign_payload(sender_key, &payload))
    }

    #[test]
    fn genesis_balance_is_readable() {
        let account_key = KeyPair::generate();
        let ledger = funded_ledger(&[(&account_key, 500)]);

        assert_eq!(ledger.balance(&account_key.public_key()), 500);
        assert_eq!(ledger.balance(&KeyPair::generate().public_key()), 0);
    }

    #[test]
    fn transfer_moves_amount() {
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100)]);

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
        let mut ledger = funded_ledger(&[(&sender_key, 100)]);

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
        let mut ledger = funded_ledger(&[(&sender_key, 50)]);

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
        let mut ledger = funded_ledger(&[(&sender_key, 100), (&recipient_key, u64::MAX)]);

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
        let mut ledger = funded_ledger(&[(&sender_key, 200)]);
        let transaction = sign_payload(&sender_key, &valid_payload(&sender_key));

        assert_eq!(ledger.apply_transaction(&transaction), Ok(()));
        assert_eq!(
            ledger.apply_transaction(&transaction),
            Err(ValidationError::InvalidNonce)
        );
    }

    #[test]
    fn zero_nonce_is_rejected() {
        let sender_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100)]);

        assert_eq!(
            transfer(&mut ledger, &sender_key, &KeyPair::generate(), 1, 0),
            Err(ValidationError::InvalidNonce)
        );
    }

    #[test]
    fn nonce_gap_is_rejected_and_keeps_stored_nonce() {
        let sender_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 300)]);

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
        let mut ledger = funded_ledger(&[(&first_key, 100), (&second_key, 100)]);

        assert_eq!(
            transfer(&mut ledger, &first_key, &KeyPair::generate(), 1, 1),
            Ok(())
        );
        assert_eq!(
            transfer(&mut ledger, &second_key, &KeyPair::generate(), 1, 1),
            Ok(())
        );
    }
}
