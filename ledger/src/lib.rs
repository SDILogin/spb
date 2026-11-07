mod transaction;

#[cfg(test)]
mod test_support;

use std::collections::{HashMap, HashSet};

use data_model::iroha::{Block, SignedTransaction};
use prost::Message;

use transaction::{ParsedTransaction, TransactionKind, parse_transaction};

#[derive(Debug, PartialEq)]
pub enum ValidationError {
    HashMismatch,
    MalformedPayload,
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
    InvalidHeight,
}

#[derive(Clone, Default)]
struct AccountState {
    balance: u64,
    nonce: u64,
}

#[derive(Default)]
pub struct Ledger {
    blocks: Vec<Vec<u8>>,
    account_id_to_account: HashMap<[u8; 32], AccountState>,
    admins_pub_keys: HashSet<[u8; 32]>,
}

impl Ledger {
    pub fn with_genesis(admins_pub_keys: HashSet<[u8; 32]>) -> Ledger {
        Ledger {
            blocks: vec![],
            account_id_to_account: admins_pub_keys
                .iter()
                .map(|admin| (*admin, AccountState::default()))
                .collect(),
            admins_pub_keys,
        }
    }

    pub fn height(&self) -> u64 {
        self.blocks.len() as u64
    }

    pub fn balance(&self, account: &[u8; 32]) -> u64 {
        self.account_id_to_account
            .get(account)
            .map_or(0, |state| state.balance)
    }

    pub fn apply_block(&mut self, block: Block) -> Result<(), ValidationError> {
        if u64::from(block.height) != self.height() + 1 {
            return Err(ValidationError::InvalidHeight);
        }

        let block_bytes = block.encode_to_vec();
        let mut account_id_to_account = self.account_id_to_account.clone();
        for transaction in block.transactions {
            account_id_to_account =
                apply_transaction(&account_id_to_account, &self.admins_pub_keys, &transaction)?;
        }

        self.account_id_to_account = account_id_to_account;
        self.blocks.push(block_bytes);
        Ok(())
    }
}

fn apply_transaction(
    account_id_to_account: &HashMap<[u8; 32], AccountState>,
    admins_pub_keys: &HashSet<[u8; 32]>,
    signed_transaction: &SignedTransaction,
) -> Result<HashMap<[u8; 32], AccountState>, ValidationError> {
    let ParsedTransaction {
        sender,
        nonce,
        kind,
    } = parse_transaction(signed_transaction)?;

    let needs_admin = !matches!(kind, TransactionKind::Transfer { .. });
    if needs_admin && !admins_pub_keys.contains(&sender) {
        return Err(ValidationError::NotAdmin);
    }

    let mut account_id_to_account_after_transaction = account_id_to_account.clone();

    let sender_account = account_id_to_account_after_transaction
        .get_mut(&sender)
        .ok_or(ValidationError::InvalidSender)?;
    if sender_account.nonce.checked_add(1) != Some(nonce) {
        return Err(ValidationError::InvalidNonce);
    }
    sender_account.nonce = nonce;

    match kind {
        TransactionKind::Transfer { recipient, amount } => {
            sender_account.balance = sender_account
                .balance
                .checked_sub(amount)
                .ok_or(ValidationError::InsufficientBalance)?;
            credit(
                &mut account_id_to_account_after_transaction,
                &recipient,
                amount,
            )?;
        }
        TransactionKind::Mint { recipient, amount } => credit(
            &mut account_id_to_account_after_transaction,
            &recipient,
            amount,
        )?,
        TransactionKind::AccountRegistration { account } => {
            if account_id_to_account_after_transaction.contains_key(&account) {
                return Err(ValidationError::AccountAlreadyRegistered);
            }
            account_id_to_account_after_transaction.insert(account, AccountState::default());
        }
    }

    Ok(account_id_to_account_after_transaction)
}

fn credit(
    account_id_to_account: &mut HashMap<[u8; 32], AccountState>,
    recipient: &[u8; 32],
    amount: u64,
) -> Result<(), ValidationError> {
    let recipient_account = account_id_to_account
        .get_mut(recipient)
        .ok_or(ValidationError::InvalidRecipient)?;
    recipient_account.balance = recipient_account
        .balance
        .checked_add(amount)
        .ok_or(ValidationError::BalanceOverflow)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        account_registration_kind, mint_kind, sign_payload, transfer_kind, valid_payload,
    };
    use crypto::KeyPair;
    use data_model::iroha::TransactionPayload;

    fn block_at_height(height: u32, transaction: SignedTransaction) -> Block {
        Block {
            height,
            transactions: vec![transaction],
            ..Block::default()
        }
    }

    fn apply_in_next_block(
        ledger: &mut Ledger,
        transaction: SignedTransaction,
    ) -> Result<(), ValidationError> {
        let next_height = ledger.height() as u32 + 1;
        ledger.apply_block(block_at_height(next_height, transaction))
    }

    fn signed_mint(admin_key: &KeyPair, nonce: u64) -> SignedTransaction {
        let payload = TransactionPayload {
            nonce,
            kind: mint_kind(admin_key.public_key().to_vec(), 10),
            ..valid_payload(admin_key)
        };
        sign_payload(admin_key, &payload)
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
            let new_account = !ledger
                .account_id_to_account
                .contains_key(&account_key.public_key());
            if new_account {
                nonce += 1;
                register(&mut ledger, &test_setup_admin_key, account_key, nonce)
                    .expect("test setup registration failed");
            }
            if *balance > 0 {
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
        apply_in_next_block(ledger, sign_payload(sender_key, &payload))
    }

    fn register(
        ledger: &mut Ledger,
        sender_key: &KeyPair,
        account_key: &KeyPair,
        nonce: u64,
    ) -> Result<(), ValidationError> {
        let payload = TransactionPayload {
            nonce,
            kind: account_registration_kind(account_key.public_key().to_vec()),
            ..valid_payload(sender_key)
        };
        apply_in_next_block(ledger, sign_payload(sender_key, &payload))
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
        apply_in_next_block(ledger, sign_payload(sender_key, &payload))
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
        let mut ledger = funded_ledger(&[(&sender_key, 100), (&recipient_key, 0)], &[]);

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
        let mut ledger = funded_ledger(&[(&sender_key, 100), (&recipient_key, 0)], &[]);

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
        let mut ledger = funded_ledger(&[(&sender_key, 50), (&recipient_key, 0)], &[]);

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
            Err(ValidationError::InvalidSender)
        );
    }

    #[test]
    fn recipient_overflow_is_rejected() {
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
        );

        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 1, 1),
            Err(ValidationError::BalanceOverflow)
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), 100);
        assert_eq!(ledger.balance(&recipient_key.public_key()), u64::MAX);
        assert_eq!(transfer(&mut ledger, &sender_key, &other_key, 1, 1), Ok(()));
    }

    #[test]
    fn replayed_transaction_is_rejected() {
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 200), (&recipient_key, 0)], &[]);

        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 100, 1),
            Ok(())
        );
        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 100, 1),
            Err(ValidationError::InvalidNonce)
        );
    }

    #[test]
    fn zero_nonce_is_rejected() {
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100), (&recipient_key, 0)], &[]);

        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 1, 0),
            Err(ValidationError::InvalidNonce)
        );
    }

    #[test]
    fn nonce_gap_is_rejected_and_keeps_stored_nonce() {
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 300), (&recipient_key, 0)], &[]);

        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 1, 1),
            Ok(())
        );
        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 1, 3),
            Err(ValidationError::InvalidNonce)
        );
        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 1, 2),
            Ok(())
        );
    }

    #[test]
    fn accounts_have_separate_nonces() {
        let first_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let second_key = KeyPair::generate();
        let mut ledger = funded_ledger(
            &[(&first_key, 100), (&second_key, 100), (&recipient_key, 0)],
            &[],
        );

        assert_eq!(
            transfer(&mut ledger, &first_key, &recipient_key, 1, 1),
            Ok(())
        );
        assert_eq!(
            transfer(&mut ledger, &second_key, &recipient_key, 1, 1),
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
        let mut ledger = funded_ledger(&[(&user_key, 100), (&recipient_key, 0)], &[&admin_key]);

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
        let mut ledger = funded_ledger(&[(&admin_key, 5), (&recipient_key, 0)], &[&admin_key]);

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
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(
            &[(&admin_key, u64::MAX), (&recipient_key, 0)],
            &[&admin_key],
        );

        assert_eq!(
            mint(&mut ledger, &admin_key, &admin_key, 1, 1),
            Err(ValidationError::BalanceOverflow)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), u64::MAX);
        assert_eq!(
            transfer(&mut ledger, &admin_key, &recipient_key, 1, 1),
            Ok(())
        );
    }

    #[test]
    fn admin_can_transfer() {
        let admin_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&admin_key, 100), (&recipient_key, 0)], &[&admin_key]);

        assert_eq!(
            transfer(&mut ledger, &admin_key, &recipient_key, 30, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 70);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 30);
    }

    #[test]
    fn admin_registers_account() {
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key]);

        assert_eq!(register(&mut ledger, &admin_key, &account_key, 1), Ok(()));
        assert_eq!(ledger.balance(&account_key.public_key()), 0);
        assert_eq!(mint(&mut ledger, &admin_key, &account_key, 10, 2), Ok(()));
        assert_eq!(ledger.balance(&account_key.public_key()), 10);
    }

    #[test]
    fn non_admin_registration_is_rejected() {
        let user_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&user_key, 100)], &[]);

        assert_eq!(
            register(&mut ledger, &user_key, &account_key, 1),
            Err(ValidationError::NotAdmin)
        );
        assert!(
            !ledger
                .account_id_to_account
                .contains_key(&account_key.public_key())
        );
    }

    #[test]
    fn repeated_registration_is_rejected() {
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&account_key, 100)], &[&admin_key]);

        assert_eq!(
            register(&mut ledger, &admin_key, &account_key, 1),
            Err(ValidationError::AccountAlreadyRegistered)
        );
        assert_eq!(ledger.balance(&account_key.public_key()), 100);
        assert_eq!(mint(&mut ledger, &admin_key, &admin_key, 1, 1), Ok(()));
    }

    #[test]
    fn replayed_registration_is_rejected() {
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key]);

        assert_eq!(register(&mut ledger, &admin_key, &account_key, 1), Ok(()));
        assert_eq!(
            register(&mut ledger, &admin_key, &account_key, 1),
            Err(ValidationError::InvalidNonce)
        );
    }

    #[test]
    fn transfer_to_unregistered_recipient_is_rejected() {
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100)], &[]);

        assert_eq!(
            transfer(&mut ledger, &sender_key, &recipient_key, 10, 1),
            Err(ValidationError::InvalidRecipient)
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), 100);
    }

    #[test]
    fn mint_to_unregistered_recipient_is_rejected() {
        let admin_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key]);

        assert_eq!(
            mint(&mut ledger, &admin_key, &recipient_key, 10, 1),
            Err(ValidationError::InvalidRecipient)
        );
    }

    #[test]
    fn new_ledger_has_height_zero() {
        let ledger = funded_ledger(&[], &[]);

        assert_eq!(ledger.height(), 0);
    }

    #[test]
    fn first_block_has_height_one() {
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key]);

        assert_eq!(
            ledger.apply_block(block_at_height(1, signed_mint(&admin_key, 1))),
            Ok(())
        );
        assert_eq!(ledger.height(), 1);
    }

    #[test]
    fn height_grows_by_one_for_each_block() {
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key]);

        assert_eq!(
            ledger.apply_block(block_at_height(1, signed_mint(&admin_key, 1))),
            Ok(())
        );
        assert_eq!(
            ledger.apply_block(block_at_height(2, signed_mint(&admin_key, 2))),
            Ok(())
        );
        assert_eq!(ledger.height(), 2);
    }

    #[test]
    fn block_with_height_zero_is_rejected() {
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key]);

        assert_eq!(
            ledger.apply_block(block_at_height(0, signed_mint(&admin_key, 1))),
            Err(ValidationError::InvalidHeight)
        );
        assert_eq!(ledger.height(), 0);
    }

    #[test]
    fn block_with_height_gap_is_rejected() {
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key]);

        assert_eq!(
            ledger.apply_block(block_at_height(2, signed_mint(&admin_key, 1))),
            Err(ValidationError::InvalidHeight)
        );
        assert_eq!(ledger.height(), 0);
    }

    #[test]
    fn block_with_repeated_height_is_rejected() {
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key]);

        assert_eq!(
            ledger.apply_block(block_at_height(1, signed_mint(&admin_key, 1))),
            Ok(())
        );
        assert_eq!(
            ledger.apply_block(block_at_height(1, signed_mint(&admin_key, 2))),
            Err(ValidationError::InvalidHeight)
        );
        assert_eq!(ledger.height(), 1);
    }

    #[test]
    fn invalid_height_keeps_state() {
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key]);

        assert_eq!(
            ledger.apply_block(block_at_height(5, signed_mint(&admin_key, 1))),
            Err(ValidationError::InvalidHeight)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 0);
        assert_eq!(
            ledger.apply_block(block_at_height(1, signed_mint(&admin_key, 1))),
            Ok(())
        );
    }

    #[test]
    fn rejected_transaction_keeps_height() {
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key]);

        assert_eq!(
            ledger.apply_block(block_at_height(1, signed_mint(&admin_key, 2))),
            Err(ValidationError::InvalidNonce)
        );
        assert_eq!(ledger.height(), 0);
    }
}
