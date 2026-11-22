mod transaction;

#[cfg(test)]
mod test_support;

use std::collections::{HashMap, HashSet};

use crypto::{hash, verify_signature};
use data_model::iroha::{Block, Genesis, SignedBlock, SignedTransaction};
use prost::Message;

use transaction::{ParsedTransaction, TransactionKind, parse_transaction};

#[derive(Debug, PartialEq)]
pub enum ValidationError {
    InvalidGenesis,
    UnsignedBlock,
    NotPeerSignature,
    NotEnoughSignatures,
    InvalidBlock,
    EmptyBlock,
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
    InvalidPreviousHash,
}

#[derive(Clone, Default)]
struct AccountState {
    balance: u64,
    nonce: u64,
}

pub struct Ledger {
    blocks: Vec<Vec<u8>>,
    last_block_hash: [u8; 32],
    account_id_to_account: HashMap<[u8; 32], AccountState>,
    admins_pub_keys: HashSet<[u8; 32]>,
    peers_pub_keys: HashSet<[u8; 32]>,
}

impl Ledger {
    pub fn with_genesis(genesis_bytes: &[u8]) -> Result<Ledger, ValidationError> {
        let genesis =
            Genesis::decode(genesis_bytes).map_err(|_| ValidationError::InvalidGenesis)?;
        let mut admins_pub_keys: HashSet<[u8; 32]> = HashSet::new();
        for admin_public_key in genesis.admins_public_keys {
            let admin_public_key: [u8; 32] = <[u8; 32]>::try_from(admin_public_key.as_slice())
                .map_err(|_| ValidationError::InvalidAccount)?;

            admins_pub_keys.insert(admin_public_key);
        }

        let mut peers_pub_keys: HashSet<[u8; 32]> = HashSet::new();
        for peer_pub_key in genesis.peers_public_keys {
            let peer_pub_key: [u8; 32] = <[u8; 32]>::try_from(peer_pub_key.as_slice())
                .map_err(|_| ValidationError::InvalidAccount)?;

            peers_pub_keys.insert(peer_pub_key);
        }

        if peers_pub_keys.is_empty() {
            return Err(ValidationError::InvalidGenesis);
        }

        let ledger = Ledger {
            blocks: vec![genesis_bytes.to_vec()],
            last_block_hash: hash(genesis_bytes),
            account_id_to_account: admins_pub_keys
                .iter()
                .map(|admin| (*admin, AccountState::default()))
                .collect(),
            admins_pub_keys,
            peers_pub_keys,
        };
        Ok(ledger)
    }

    pub fn height(&self) -> u64 {
        self.blocks.len() as u64 - 1
    }

    pub fn balance(&self, account: &[u8; 32]) -> u64 {
        self.account_id_to_account
            .get(account)
            .map_or(0, |state| state.balance)
    }

    pub fn apply_block(&mut self, signed_block_bytes: Vec<u8>) -> Result<(), ValidationError> {
        let signed_block = SignedBlock::decode(signed_block_bytes.as_slice())
            .map_err(|_| ValidationError::InvalidBlock)?;

        if signed_block.signatures.is_empty() {
            return Err(ValidationError::UnsignedBlock);
        }

        let mut valid_signers_pub_keys: HashSet<[u8; 32]> = HashSet::new();
        for signature_info in signed_block.signatures {
            let peer_pub_key: [u8; 32] = <[u8; 32]>::try_from(signature_info.public_key.as_slice())
                .map_err(|_| ValidationError::InvalidAccount)?;

            if !self.peers_pub_keys.contains(&peer_pub_key) {
                return Err(ValidationError::NotPeerSignature);
            }

            let signature: [u8; 64] = <[u8; 64]>::try_from(signature_info.signature.as_slice())
                .map_err(|_| ValidationError::InvalidSignature)?;

            let valid = verify_signature(&peer_pub_key, &signed_block.payload, &signature);

            if !valid {
                return Err(ValidationError::InvalidSignature);
            }

            valid_signers_pub_keys.insert(peer_pub_key);
        }

        let number_of_peers: usize = self.peers_pub_keys.len();
        let min_number_of_signatures: usize = number_of_peers / 2 + 1;
        let number_of_signatures: usize = valid_signers_pub_keys.len();
        if number_of_signatures < min_number_of_signatures {
            return Err(ValidationError::NotEnoughSignatures);
        }

        let block = Block::decode(signed_block.payload.as_slice())
            .map_err(|_| ValidationError::InvalidBlock)?;

        if block.transactions.is_empty() {
            return Err(ValidationError::EmptyBlock);
        }

        if block.height != self.height() + 1 {
            return Err(ValidationError::InvalidHeight);
        }

        if block.previous_block_hash != self.last_block_hash {
            return Err(ValidationError::InvalidPreviousHash);
        }

        let mut ledger_snapshot = LedgerSnapshot {
            account_id_to_account: self.account_id_to_account.clone(),
            admins_pub_keys: self.admins_pub_keys.clone(),
        };
        for transaction in block.transactions {
            ledger_snapshot = apply_transaction(&ledger_snapshot, &transaction)?;
        }

        self.admins_pub_keys = ledger_snapshot.admins_pub_keys;
        self.account_id_to_account = ledger_snapshot.account_id_to_account;
        self.blocks.push(signed_block_bytes);
        self.last_block_hash = hash(&signed_block.payload);
        Ok(())
    }
}

struct LedgerSnapshot {
    account_id_to_account: HashMap<[u8; 32], AccountState>,
    admins_pub_keys: HashSet<[u8; 32]>,
}

fn apply_transaction(
    ledger_snapshot: &LedgerSnapshot,
    signed_transaction: &SignedTransaction,
) -> Result<LedgerSnapshot, ValidationError> {
    let ParsedTransaction {
        sender,
        nonce,
        kind,
    } = parse_transaction(signed_transaction)?;

    let admins_pub_keys = &ledger_snapshot.admins_pub_keys;
    let needs_admin = !matches!(kind, TransactionKind::Transfer { .. });
    if needs_admin && !admins_pub_keys.contains(&sender) {
        return Err(ValidationError::NotAdmin);
    }

    let mut admins_pub_keys_after_transaction = admins_pub_keys.clone();
    let mut account_id_to_account_after_transaction = ledger_snapshot.account_id_to_account.clone();
    let sender_account = account_id_to_account_after_transaction
        .get_mut(&sender)
        .ok_or(ValidationError::InvalidSender)?;
    if sender_account.nonce.checked_add(1) != Some(nonce) {
        return Err(ValidationError::InvalidNonce);
    }
    sender_account.nonce = nonce;

    match kind {
        TransactionKind::AddAdmin { public_key } => {
            let account_exist = ledger_snapshot
                .account_id_to_account
                .contains_key(&public_key);

            if account_exist {
                admins_pub_keys_after_transaction.insert(public_key);
            } else {
                return Err(ValidationError::InvalidAccount);
            }
        }
        TransactionKind::RemoveAdmin { public_key } => {
            let removed = admins_pub_keys_after_transaction.remove(&public_key);
            if !removed {
                return Err(ValidationError::NotAdmin);
            }
        }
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

    let ledger_snapshot_after_transaction = LedgerSnapshot {
        account_id_to_account: account_id_to_account_after_transaction,
        admins_pub_keys: admins_pub_keys_after_transaction,
    };
    Ok(ledger_snapshot_after_transaction)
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
        account_registration_kind, add_admin_kind, mint_kind, remove_admin_kind,
        signed_transaction, transfer_kind, valid_payload,
    };
    use crypto::KeyPair;
    use data_model::iroha::{BlockSignature, TransactionPayload};
    use data_model::to_protobuf_bytes;

    fn block_signature(peer_key: &KeyPair, payload: &[u8]) -> BlockSignature {
        BlockSignature {
            public_key: peer_key.public_key().to_vec(),
            signature: peer_key.sign(payload).to_vec(),
        }
    }

    fn signed_block_bytes(payload: Vec<u8>, peer_keys: &[&KeyPair]) -> Vec<u8> {
        SignedBlock {
            signatures: peer_keys
                .iter()
                .map(|peer_key| block_signature(peer_key, &payload))
                .collect(),
            payload,
        }
        .encode_to_vec()
    }

    fn block_at_height(ledger: &Ledger, height: u64, transaction: SignedTransaction) -> Block {
        Block {
            height,
            previous_block_hash: ledger.last_block_hash.to_vec(),
            transactions: vec![transaction],
        }
    }

    fn apply_in_next_block(
        ledger: &mut Ledger,
        peer_key: &KeyPair,
        transaction: SignedTransaction,
    ) -> Result<(), ValidationError> {
        let next_height = ledger.height() + 1;
        let block = block_at_height(ledger, next_height, transaction);
        ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[peer_key]))
    }

    fn signed_transaction_mint(admin_key: &KeyPair, nonce: u64) -> SignedTransaction {
        let transaction_payload = TransactionPayload {
            nonce,
            kind: mint_kind(admin_key.public_key().to_vec(), 10),
            ..valid_payload(admin_key)
        };
        signed_transaction(admin_key, to_protobuf_bytes(&transaction_payload))
    }

    fn genesis_bytes(admins: &[&KeyPair], peers: &[&KeyPair]) -> Vec<u8> {
        Genesis {
            created_at_ms: 100_000_000,
            admins_public_keys: admins.iter().map(|key| key.public_key().to_vec()).collect(),
            peers_public_keys: peers.iter().map(|key| key.public_key().to_vec()).collect(),
        }
        .encode_to_vec()
    }

    fn ledger_with_admins(admins: &[&KeyPair], peer_key: &KeyPair) -> Ledger {
        Ledger::with_genesis(&genesis_bytes(admins, &[peer_key]))
            .expect("test setup genesis failed")
    }

    fn funded_ledger(
        accounts: &[(&KeyPair, u64)],
        admins: &[&KeyPair],
        peer_key: &KeyPair,
    ) -> Ledger {
        let test_setup_admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(
            &admins
                .iter()
                .copied()
                .chain([&test_setup_admin_key])
                .collect::<Vec<_>>(),
            peer_key,
        );

        let mut nonce = 0;
        for (account_key, balance) in accounts {
            let new_account = !ledger
                .account_id_to_account
                .contains_key(&account_key.public_key());
            if new_account {
                nonce += 1;
                register(
                    &mut ledger,
                    peer_key,
                    &test_setup_admin_key,
                    account_key,
                    nonce,
                )
                .expect("test setup registration failed");
            }
            if *balance > 0 {
                mint(
                    &mut ledger,
                    peer_key,
                    &test_setup_admin_key,
                    &test_setup_admin_key,
                    *balance,
                    nonce + 1,
                )
                .expect("test setup mint failed");
                transfer(
                    &mut ledger,
                    peer_key,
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
        peer_key: &KeyPair,
        sender_key: &KeyPair,
        recipient_key: &KeyPair,
        amount: u64,
        nonce: u64,
    ) -> Result<(), ValidationError> {
        let transaction_payload = TransactionPayload {
            nonce,
            kind: transfer_kind(recipient_key.public_key().to_vec(), amount),
            ..valid_payload(sender_key)
        };
        apply_in_next_block(
            ledger,
            peer_key,
            signed_transaction(sender_key, to_protobuf_bytes(&transaction_payload)),
        )
    }

    fn add_admin(
        ledger: &mut Ledger,
        peer_key: &KeyPair,
        sender_key: &KeyPair,
        admin_key: &KeyPair,
        nonce: u64,
    ) -> Result<(), ValidationError> {
        let transaction_payload = TransactionPayload {
            nonce,
            kind: add_admin_kind(admin_key.public_key().to_vec()),
            ..valid_payload(sender_key)
        };
        apply_in_next_block(
            ledger,
            peer_key,
            signed_transaction(sender_key, to_protobuf_bytes(&transaction_payload)),
        )
    }

    fn remove_admin(
        ledger: &mut Ledger,
        peer_key: &KeyPair,
        sender_key: &KeyPair,
        admin_key: &KeyPair,
        nonce: u64,
    ) -> Result<(), ValidationError> {
        let transaction_payload = TransactionPayload {
            nonce,
            kind: remove_admin_kind(admin_key.public_key().to_vec()),
            ..valid_payload(sender_key)
        };
        apply_in_next_block(
            ledger,
            peer_key,
            signed_transaction(sender_key, to_protobuf_bytes(&transaction_payload)),
        )
    }

    fn register(
        ledger: &mut Ledger,
        peer_key: &KeyPair,
        sender_key: &KeyPair,
        account_key: &KeyPair,
        nonce: u64,
    ) -> Result<(), ValidationError> {
        let transaction_payload = TransactionPayload {
            nonce,
            kind: account_registration_kind(account_key.public_key().to_vec()),
            ..valid_payload(sender_key)
        };
        apply_in_next_block(
            ledger,
            peer_key,
            signed_transaction(sender_key, to_protobuf_bytes(&transaction_payload)),
        )
    }

    fn mint(
        ledger: &mut Ledger,
        peer_key: &KeyPair,
        sender_key: &KeyPair,
        recipient_key: &KeyPair,
        amount: u64,
        nonce: u64,
    ) -> Result<(), ValidationError> {
        let transaction_payload = TransactionPayload {
            nonce,
            kind: mint_kind(recipient_key.public_key().to_vec(), amount),
            ..valid_payload(sender_key)
        };
        apply_in_next_block(
            ledger,
            peer_key,
            signed_transaction(sender_key, to_protobuf_bytes(&transaction_payload)),
        )
    }

    #[test]
    fn funded_balance_is_readable() {
        let peer_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let ledger = funded_ledger(&[(&account_key, 500)], &[], &peer_key);

        assert_eq!(ledger.balance(&account_key.public_key()), 500);
        assert_eq!(ledger.balance(&KeyPair::generate().public_key()), 0);
    }

    #[test]
    fn transfer_moves_amount() {
        let peer_key = KeyPair::generate();
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100), (&recipient_key, 0)], &[], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 30, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), 70);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 30);
    }

    #[test]
    fn transfer_of_full_balance() {
        let peer_key = KeyPair::generate();
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 100), (&recipient_key, 0)], &[], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 100, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), 0);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 100);
    }

    #[test]
    fn insufficient_balance_is_rejected() {
        let peer_key = KeyPair::generate();
        let sender_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&sender_key, 50), (&recipient_key, 0)], &[], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 100, 1),
            Err(ValidationError::InsufficientBalance)
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), 50);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 0);
        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 50, 1),
            Ok(())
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
            Err(ValidationError::InvalidSender)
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
            Err(ValidationError::BalanceOverflow)
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), 100);
        assert_eq!(ledger.balance(&recipient_key.public_key()), u64::MAX);
        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &other_key, 1, 1),
            Ok(())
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
            Ok(())
        );
        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 100, 1),
            Err(ValidationError::InvalidNonce)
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
            Err(ValidationError::InvalidNonce)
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
            Ok(())
        );
        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 1, 3),
            Err(ValidationError::InvalidNonce)
        );
        assert_eq!(
            transfer(&mut ledger, &peer_key, &sender_key, &recipient_key, 1, 2),
            Ok(())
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
            Ok(())
        );
        assert_eq!(
            transfer(&mut ledger, &peer_key, &second_key, &recipient_key, 1, 1),
            Ok(())
        );
    }

    #[test]
    fn admin_mints_to_own_account() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &admin_key, 100, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 100);
    }

    #[test]
    fn funded_admin_mints() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&admin_key, 100)], &[&admin_key], &peer_key);

        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &admin_key, 50, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 150);
    }

    #[test]
    fn non_admin_mint_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let user_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(
            &[(&user_key, 100), (&recipient_key, 0)],
            &[&admin_key],
            &peer_key,
        );

        assert_eq!(
            mint(&mut ledger, &peer_key, &user_key, &recipient_key, 10, 1),
            Err(ValidationError::NotAdmin)
        );
        assert_eq!(
            mint(&mut ledger, &peer_key, &user_key, &recipient_key, 10, 2),
            Err(ValidationError::NotAdmin)
        );
        assert_eq!(ledger.balance(&recipient_key.public_key()), 0);
        assert_eq!(
            transfer(&mut ledger, &peer_key, &user_key, &recipient_key, 10, 1),
            Ok(())
        );
    }

    #[test]
    fn admin_mints_to_other_account() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(
            &[(&admin_key, 5), (&recipient_key, 0)],
            &[&admin_key],
            &peer_key,
        );

        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &recipient_key, 100, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 5);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 100);
        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &recipient_key, 100, 1),
            Err(ValidationError::InvalidNonce)
        );
    }

    #[test]
    fn admin_self_transfer_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&admin_key, 100)], &[&admin_key], &peer_key);

        assert_eq!(
            transfer(&mut ledger, &peer_key, &admin_key, &admin_key, 10, 1),
            Err(ValidationError::SenderIsRecipient)
        );
    }

    #[test]
    fn replayed_mint_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &admin_key, 100, 1),
            Ok(())
        );
        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &admin_key, 100, 1),
            Err(ValidationError::InvalidNonce)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 100);
    }

    #[test]
    fn mint_overflow_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(
            &[(&admin_key, u64::MAX), (&recipient_key, 0)],
            &[&admin_key],
            &peer_key,
        );

        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &admin_key, 1, 1),
            Err(ValidationError::BalanceOverflow)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), u64::MAX);
        assert_eq!(
            transfer(&mut ledger, &peer_key, &admin_key, &recipient_key, 1, 1),
            Ok(())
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
            Ok(())
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 70);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 30);
    }

    #[test]
    fn admin_registers_account() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            register(&mut ledger, &peer_key, &admin_key, &account_key, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&account_key.public_key()), 0);
        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &account_key, 10, 2),
            Ok(())
        );
        assert_eq!(ledger.balance(&account_key.public_key()), 10);
    }

    #[test]
    fn non_admin_registration_is_rejected() {
        let peer_key = KeyPair::generate();
        let user_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&user_key, 100)], &[], &peer_key);

        assert_eq!(
            register(&mut ledger, &peer_key, &user_key, &account_key, 1),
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
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&account_key, 100)], &[&admin_key], &peer_key);

        assert_eq!(
            register(&mut ledger, &peer_key, &admin_key, &account_key, 1),
            Err(ValidationError::AccountAlreadyRegistered)
        );
        assert_eq!(ledger.balance(&account_key.public_key()), 100);
        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &admin_key, 1, 1),
            Ok(())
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
            Ok(())
        );
        assert_eq!(
            register(&mut ledger, &peer_key, &admin_key, &account_key, 1),
            Err(ValidationError::InvalidNonce)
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
            Err(ValidationError::InvalidRecipient)
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), 100);
    }

    #[test]
    fn mint_to_unregistered_recipient_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &recipient_key, 10, 1),
            Err(ValidationError::InvalidRecipient)
        );
    }

    #[test]
    fn new_ledger_has_height_zero() {
        let peer_key = KeyPair::generate();
        let ledger = funded_ledger(&[], &[], &peer_key);

        assert_eq!(ledger.height(), 0);
    }

    #[test]
    fn first_block_has_height_one() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1)).encode_to_vec(),
                &[&peer_key]
            )),
            Ok(())
        );
        assert_eq!(ledger.height(), 1);
    }

    #[test]
    fn height_grows_by_one_for_each_block() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1)).encode_to_vec(),
                &[&peer_key]
            )),
            Ok(())
        );
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 2, signed_transaction_mint(&admin_key, 2)).encode_to_vec(),
                &[&peer_key]
            )),
            Ok(())
        );
        assert_eq!(ledger.height(), 2);
    }

    #[test]
    fn block_with_height_zero_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 0, signed_transaction_mint(&admin_key, 1)).encode_to_vec(),
                &[&peer_key]
            )),
            Err(ValidationError::InvalidHeight)
        );
        assert_eq!(ledger.height(), 0);
    }

    #[test]
    fn block_with_height_gap_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 2, signed_transaction_mint(&admin_key, 1)).encode_to_vec(),
                &[&peer_key]
            )),
            Err(ValidationError::InvalidHeight)
        );
        assert_eq!(ledger.height(), 0);
    }

    #[test]
    fn block_with_repeated_height_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1)).encode_to_vec(),
                &[&peer_key]
            )),
            Ok(())
        );
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 2)).encode_to_vec(),
                &[&peer_key]
            )),
            Err(ValidationError::InvalidHeight)
        );
        assert_eq!(ledger.height(), 1);
    }

    #[test]
    fn invalid_height_keeps_state() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 5, signed_transaction_mint(&admin_key, 1)).encode_to_vec(),
                &[&peer_key]
            )),
            Err(ValidationError::InvalidHeight)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 0);
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1)).encode_to_vec(),
                &[&peer_key]
            )),
            Ok(())
        );
    }

    #[test]
    fn rejected_transaction_keeps_height() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 2)).encode_to_vec(),
                &[&peer_key]
            )),
            Err(ValidationError::InvalidNonce)
        );
        assert_eq!(ledger.height(), 0);
    }

    #[test]
    fn genesis_registers_admins() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key], &peer_key);

        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &admin_key, 10, 1),
            Ok(())
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 10);
    }

    #[test]
    fn malformed_genesis_is_rejected() {
        let result = Ledger::with_genesis(&[0xff]);

        assert_eq!(result.err(), Some(ValidationError::InvalidGenesis));
    }

    #[test]
    fn genesis_with_short_admin_key_is_rejected() {
        let genesis = Genesis {
            created_at_ms: 100_000_000,
            admins_public_keys: vec![vec![1; 31]],
            peers_public_keys: vec![],
        };

        let result = Ledger::with_genesis(&genesis.encode_to_vec());

        assert_eq!(result.err(), Some(ValidationError::InvalidAccount));
    }

    #[test]
    fn added_admin_can_mint() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let new_admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&new_admin_key, 0)], &[&admin_key], &peer_key);

        assert_eq!(
            add_admin(&mut ledger, &peer_key, &admin_key, &new_admin_key, 1),
            Ok(())
        );

        assert_eq!(
            mint(
                &mut ledger,
                &peer_key,
                &new_admin_key,
                &new_admin_key,
                10,
                1
            ),
            Ok(())
        );
        assert_eq!(ledger.balance(&new_admin_key.public_key()), 10);
    }

    #[test]
    fn non_admin_add_admin_is_rejected() {
        let peer_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&account_key, 0)], &[], &peer_key);

        assert_eq!(
            add_admin(&mut ledger, &peer_key, &account_key, &account_key, 1),
            Err(ValidationError::NotAdmin)
        );
        assert_eq!(
            mint(&mut ledger, &peer_key, &account_key, &account_key, 10, 1),
            Err(ValidationError::NotAdmin)
        );
    }

    #[test]
    fn removed_admin_cannot_mint() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let removed_admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key, &removed_admin_key], &peer_key);

        assert_eq!(
            remove_admin(&mut ledger, &peer_key, &admin_key, &removed_admin_key, 1),
            Ok(())
        );

        assert_eq!(
            mint(
                &mut ledger,
                &peer_key,
                &removed_admin_key,
                &removed_admin_key,
                10,
                1
            ),
            Err(ValidationError::NotAdmin)
        );
    }

    #[test]
    fn non_admin_remove_admin_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&account_key, 0)], &[&admin_key], &peer_key);

        assert_eq!(
            remove_admin(&mut ledger, &peer_key, &account_key, &admin_key, 1),
            Err(ValidationError::NotAdmin)
        );
        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &admin_key, 10, 1),
            Ok(())
        );
    }

    #[test]
    fn removal_of_unknown_admin_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&account_key, 0)], &[&admin_key], &peer_key);

        assert_eq!(
            remove_admin(&mut ledger, &peer_key, &admin_key, &account_key, 1),
            Err(ValidationError::NotAdmin)
        );
        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &admin_key, 10, 1),
            Ok(())
        );
    }

    #[test]
    fn last_admin_can_remove_own_key() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key], &peer_key);

        assert_eq!(
            remove_admin(&mut ledger, &peer_key, &admin_key, &admin_key, 1),
            Ok(())
        );

        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &admin_key, 10, 2),
            Err(ValidationError::NotAdmin)
        );
    }

    #[test]
    fn genesis_bytes_are_the_first_block() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let genesis = genesis_bytes(&[&admin_key], &[&peer_key]);

        let ledger = Ledger::with_genesis(&genesis).expect("genesis is valid");

        assert_eq!(ledger.blocks, vec![genesis]);
    }

    #[test]
    fn genesis_stays_first_after_a_block() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let genesis = genesis_bytes(&[&admin_key], &[&peer_key]);
        let mut ledger = Ledger::with_genesis(&genesis).expect("genesis is valid");

        assert_eq!(
            mint(&mut ledger, &peer_key, &admin_key, &admin_key, 10, 1),
            Ok(())
        );

        assert_eq!(ledger.blocks.len(), 2);
        assert_eq!(ledger.blocks[0], genesis);
    }

    #[test]
    fn genesis_with_no_admins_is_valid() {
        let peer_key = KeyPair::generate();
        let ledger = ledger_with_admins(&[], &peer_key);

        assert_eq!(ledger.height(), 0);
    }

    #[test]
    fn add_admin_for_unregistered_account_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let unregistered_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key], &peer_key);

        assert_eq!(
            add_admin(&mut ledger, &peer_key, &admin_key, &unregistered_key, 1),
            Err(ValidationError::InvalidAccount)
        );
        assert_eq!(
            add_admin(&mut ledger, &peer_key, &admin_key, &admin_key, 1),
            Ok(()),
            "the rejected transaction must not use the nonce"
        );
    }

    #[test]
    fn repeated_add_admin_is_accepted() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let new_admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&new_admin_key, 0)], &[&admin_key], &peer_key);

        assert_eq!(
            add_admin(&mut ledger, &peer_key, &admin_key, &new_admin_key, 1),
            Ok(())
        );
        assert_eq!(
            add_admin(&mut ledger, &peer_key, &admin_key, &new_admin_key, 2),
            Ok(())
        );

        assert_eq!(
            remove_admin(&mut ledger, &peer_key, &admin_key, &new_admin_key, 3),
            Ok(())
        );
        assert_eq!(
            mint(
                &mut ledger,
                &peer_key,
                &new_admin_key,
                &new_admin_key,
                10,
                1
            ),
            Err(ValidationError::NotAdmin)
        );
    }

    #[test]
    fn replayed_add_admin_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let new_admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&new_admin_key, 0)], &[&admin_key], &peer_key);

        assert_eq!(
            add_admin(&mut ledger, &peer_key, &admin_key, &new_admin_key, 1),
            Ok(())
        );
        assert_eq!(
            add_admin(&mut ledger, &peer_key, &admin_key, &new_admin_key, 1),
            Err(ValidationError::InvalidNonce)
        );
    }

    #[test]
    fn removed_admin_keeps_account() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let removed_admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&removed_admin_key, 100)], &[&admin_key], &peer_key);
        assert_eq!(
            add_admin(&mut ledger, &peer_key, &admin_key, &removed_admin_key, 1),
            Ok(())
        );

        assert_eq!(
            remove_admin(&mut ledger, &peer_key, &admin_key, &removed_admin_key, 2),
            Ok(())
        );

        assert_eq!(ledger.balance(&removed_admin_key.public_key()), 100);
        assert_eq!(
            transfer(
                &mut ledger,
                &peer_key,
                &removed_admin_key,
                &admin_key,
                40,
                1
            ),
            Ok(())
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 40);
    }

    #[test]
    fn rejected_remove_admin_keeps_admin_list() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let other_admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key, &other_admin_key], &peer_key);

        assert_eq!(
            remove_admin(&mut ledger, &peer_key, &admin_key, &other_admin_key, 5),
            Err(ValidationError::InvalidNonce)
        );

        assert_eq!(
            mint(
                &mut ledger,
                &peer_key,
                &other_admin_key,
                &other_admin_key,
                10,
                1
            ),
            Ok(())
        );
    }

    #[test]
    fn first_block_links_to_genesis() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let genesis = genesis_bytes(&[&admin_key], &[&peer_key]);
        let mut ledger = Ledger::with_genesis(&genesis).expect("genesis is valid");
        let block = Block {
            height: 1,
            previous_block_hash: hash(&genesis).to_vec(),
            transactions: vec![signed_transaction_mint(&admin_key, 1)],
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Ok(())
        );
    }

    #[test]
    fn second_block_links_to_first_block() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let first_block = block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1));
        let first_block_hash = hash(&first_block.encode_to_vec()).to_vec();
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                first_block.encode_to_vec(),
                &[&peer_key]
            )),
            Ok(())
        );
        let second_block = Block {
            height: 2,
            previous_block_hash: first_block_hash,
            transactions: vec![signed_transaction_mint(&admin_key, 2)],
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                second_block.encode_to_vec(),
                &[&peer_key]
            )),
            Ok(())
        );
    }

    #[test]
    fn second_block_with_genesis_hash_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let genesis_hash = ledger.last_block_hash.to_vec();
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1)).encode_to_vec(),
                &[&peer_key]
            )),
            Ok(())
        );
        let second_block = Block {
            height: 2,
            previous_block_hash: genesis_hash,
            transactions: vec![signed_transaction_mint(&admin_key, 2)],
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                second_block.encode_to_vec(),
                &[&peer_key]
            )),
            Err(ValidationError::InvalidPreviousHash)
        );
    }

    #[test]
    fn block_with_modified_previous_hash_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let mut block = block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1));
        block.previous_block_hash[0] ^= 1;

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Err(ValidationError::InvalidPreviousHash)
        );
    }

    #[test]
    fn block_with_empty_previous_hash_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let block = Block {
            previous_block_hash: vec![],
            ..block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1))
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Err(ValidationError::InvalidPreviousHash)
        );
    }

    #[test]
    fn block_with_zero_previous_hash_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let block = Block {
            previous_block_hash: vec![0; 32],
            ..block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1))
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Err(ValidationError::InvalidPreviousHash)
        );
    }

    #[test]
    fn wrong_previous_hash_keeps_state() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let block = Block {
            previous_block_hash: vec![0; 32],
            ..block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1))
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Err(ValidationError::InvalidPreviousHash)
        );

        assert_eq!(ledger.height(), 0);
        assert_eq!(ledger.balance(&admin_key.public_key()), 0);
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1)).encode_to_vec(),
                &[&peer_key]
            )),
            Ok(())
        );
    }

    #[test]
    fn malformed_block_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            ledger.apply_block(vec![0xff]),
            Err(ValidationError::InvalidBlock)
        );
        assert_eq!(ledger.height(), 0);
    }

    fn block_payload_with_unknown_field(block: &Block) -> Vec<u8> {
        let mut block_payload = block.encode_to_vec();
        block_payload.extend([0x78, 0x01]);
        block_payload
    }

    #[test]
    fn block_bytes_are_stored_as_received() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let block = block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1));
        let block_bytes =
            signed_block_bytes(block_payload_with_unknown_field(&block), &[&peer_key]);
        assert_ne!(
            block_bytes,
            signed_block_bytes(block.encode_to_vec(), &[&peer_key])
        );

        assert_eq!(ledger.apply_block(block_bytes.clone()), Ok(()));

        assert_eq!(ledger.blocks.last(), Some(&block_bytes));
    }

    #[test]
    fn next_block_links_to_received_bytes() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let first_block = block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1));
        let first_block_payload = block_payload_with_unknown_field(&first_block);
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                first_block_payload.clone(),
                &[&peer_key]
            )),
            Ok(())
        );
        let second_block = Block {
            height: 2,
            previous_block_hash: hash(&first_block_payload).to_vec(),
            transactions: vec![signed_transaction_mint(&admin_key, 2)],
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                second_block.encode_to_vec(),
                &[&peer_key]
            )),
            Ok(())
        );
    }

    #[test]
    fn empty_block_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let block = Block {
            height: 1,
            previous_block_hash: ledger.last_block_hash.to_vec(),
            transactions: vec![],
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Err(ValidationError::EmptyBlock)
        );
    }

    #[test]
    fn empty_block_keeps_state() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let genesis_hash = ledger.last_block_hash.to_vec();
        let block = Block {
            height: 1,
            previous_block_hash: genesis_hash.clone(),
            transactions: vec![],
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Err(ValidationError::EmptyBlock)
        );

        assert_eq!(ledger.height(), 0);
        assert_eq!(ledger.last_block_hash.to_vec(), genesis_hash);
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_mint(&admin_key, 1)).encode_to_vec(),
                &[&peer_key]
            )),
            Ok(())
        );
    }

    #[test]
    fn empty_bytes_are_an_unsigned_block() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            ledger.apply_block(vec![]),
            Err(ValidationError::UnsignedBlock)
        );
    }

    fn ledger_with_peers(admin_key: &KeyPair, peers: &[&KeyPair]) -> Ledger {
        Ledger::with_genesis(&genesis_bytes(&[admin_key], peers))
            .expect("test setup genesis failed")
    }

    fn first_block_payload(ledger: &Ledger, admin_key: &KeyPair) -> Vec<u8> {
        block_at_height(ledger, 1, signed_transaction_mint(admin_key, 1)).encode_to_vec()
    }

    #[test]
    fn unsigned_block_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let payload = first_block_payload(&ledger, &admin_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(payload, &[])),
            Err(ValidationError::UnsignedBlock)
        );
    }

    #[test]
    fn block_signed_by_unknown_peer_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let payload = first_block_payload(&ledger, &admin_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(payload, &[&KeyPair::generate()])),
            Err(ValidationError::NotPeerSignature)
        );
    }

    #[test]
    fn admin_signature_on_block_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let payload = first_block_payload(&ledger, &admin_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(payload, &[&admin_key])),
            Err(ValidationError::NotPeerSignature)
        );
    }

    #[test]
    fn modified_block_signature_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let payload = first_block_payload(&ledger, &admin_key);
        let mut signature = block_signature(&peer_key, &payload);
        signature.signature[0] ^= 1;
        let signed_block = SignedBlock {
            payload,
            signatures: vec![signature],
        };

        assert_eq!(
            ledger.apply_block(signed_block.encode_to_vec()),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn signature_for_other_payload_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let payload = first_block_payload(&ledger, &admin_key);
        let signed_block = SignedBlock {
            signatures: vec![block_signature(&peer_key, b"other payload")],
            payload,
        };

        assert_eq!(
            ledger.apply_block(signed_block.encode_to_vec()),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn block_signature_with_short_length_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let payload = first_block_payload(&ledger, &admin_key);
        let mut signature = block_signature(&peer_key, &payload);
        signature.signature.pop();
        let signed_block = SignedBlock {
            payload,
            signatures: vec![signature],
        };

        assert_eq!(
            ledger.apply_block(signed_block.encode_to_vec()),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn majority_of_peers_signs_block() {
        let admin_key = KeyPair::generate();
        let peer_keys = [
            KeyPair::generate(),
            KeyPair::generate(),
            KeyPair::generate(),
        ];
        let mut ledger =
            ledger_with_peers(&admin_key, &[&peer_keys[0], &peer_keys[1], &peer_keys[2]]);
        let payload = first_block_payload(&ledger, &admin_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(payload, &[&peer_keys[0], &peer_keys[2]])),
            Ok(())
        );
        assert_eq!(ledger.height(), 1);
    }

    #[test]
    fn minority_of_peers_is_rejected() {
        let admin_key = KeyPair::generate();
        let peer_keys = [
            KeyPair::generate(),
            KeyPair::generate(),
            KeyPair::generate(),
        ];
        let mut ledger =
            ledger_with_peers(&admin_key, &[&peer_keys[0], &peer_keys[1], &peer_keys[2]]);
        let payload = first_block_payload(&ledger, &admin_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(payload, &[&peer_keys[1]])),
            Err(ValidationError::NotEnoughSignatures)
        );
        assert_eq!(ledger.height(), 0);
    }

    #[test]
    fn repeated_peer_signature_counts_once() {
        let admin_key = KeyPair::generate();
        let peer_keys = [
            KeyPair::generate(),
            KeyPair::generate(),
            KeyPair::generate(),
        ];
        let mut ledger =
            ledger_with_peers(&admin_key, &[&peer_keys[0], &peer_keys[1], &peer_keys[2]]);
        let payload = first_block_payload(&ledger, &admin_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(payload, &[&peer_keys[0], &peer_keys[0]])),
            Err(ValidationError::NotEnoughSignatures)
        );
    }

    #[test]
    fn half_of_peers_is_not_a_majority() {
        let admin_key = KeyPair::generate();
        let peer_keys = [KeyPair::generate(), KeyPair::generate()];
        let mut ledger = ledger_with_peers(&admin_key, &[&peer_keys[0], &peer_keys[1]]);
        let payload = first_block_payload(&ledger, &admin_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(payload.clone(), &[&peer_keys[0]])),
            Err(ValidationError::NotEnoughSignatures)
        );
        assert_eq!(
            ledger.apply_block(signed_block_bytes(payload, &[&peer_keys[0], &peer_keys[1]])),
            Ok(())
        );
    }

    #[test]
    fn genesis_with_short_peer_key_is_rejected() {
        let genesis = Genesis {
            created_at_ms: 100_000_000,
            admins_public_keys: vec![],
            peers_public_keys: vec![vec![1; 31]],
        };

        let result = Ledger::with_genesis(&genesis.encode_to_vec());

        assert_eq!(result.err(), Some(ValidationError::InvalidAccount));
    }

    #[test]
    fn genesis_with_no_peers_is_rejected() {
        let admin_key = KeyPair::generate();

        let result = Ledger::with_genesis(&genesis_bytes(&[&admin_key], &[]));

        assert_eq!(result.err(), Some(ValidationError::InvalidGenesis));
    }

    #[test]
    fn chain_link_does_not_depend_on_signatures() {
        let admin_key = KeyPair::generate();
        let peer_keys = [
            KeyPair::generate(),
            KeyPair::generate(),
            KeyPair::generate(),
        ];
        let genesis = genesis_bytes(
            &[&admin_key],
            &[&peer_keys[0], &peer_keys[1], &peer_keys[2]],
        );
        let mut first_ledger = Ledger::with_genesis(&genesis).expect("genesis is valid");
        let mut second_ledger = Ledger::with_genesis(&genesis).expect("genesis is valid");
        let first_block_payload =
            block_at_height(&first_ledger, 1, signed_transaction_mint(&admin_key, 1))
                .encode_to_vec();
        assert_eq!(
            first_ledger.apply_block(signed_block_bytes(
                first_block_payload.clone(),
                &[&peer_keys[0], &peer_keys[1]]
            )),
            Ok(())
        );
        assert_eq!(
            second_ledger.apply_block(signed_block_bytes(
                first_block_payload,
                &[&peer_keys[2], &peer_keys[1], &peer_keys[0]]
            )),
            Ok(())
        );
        assert_ne!(first_ledger.blocks.last(), second_ledger.blocks.last());

        let second_block_payload =
            block_at_height(&first_ledger, 2, signed_transaction_mint(&admin_key, 2))
                .encode_to_vec();

        assert_eq!(
            first_ledger.apply_block(signed_block_bytes(
                second_block_payload.clone(),
                &[&peer_keys[0], &peer_keys[1]]
            )),
            Ok(())
        );
        assert_eq!(
            second_ledger.apply_block(signed_block_bytes(
                second_block_payload,
                &[&peer_keys[0], &peer_keys[1]]
            )),
            Ok(())
        );
    }
}
