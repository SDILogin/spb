mod block;
mod governance;
mod transaction;

#[cfg(test)]
mod test_support;

use std::collections::{HashMap, HashSet};

use crypto::hash;
use data_model::spb::governance::v1::governance_proposal_payload::Kind;
use data_model::spb::transfer::v1::SignedTransaction;
use data_model::spb::v1::block::Content;
use data_model::spb::v1::{Genesis, SignedTransactionList};
use prost::Message;

pub use block::{BlockApplyResult, BlockError};
use block::{content_or_err, signed_block_or_err};
pub use governance::ProposalError;
use governance::proposal_kind_or_err;
use transaction::{ParsedTransaction, TransactionKind, parse_transaction};

pub(crate) const TRANSFER_LABEL: &[u8] = b"spb.transfer.v1.TransactionPayload";

#[derive(Debug, PartialEq)]
pub enum GenesisError {
    InvalidFormat,
    InvalidAdminKeyFormat,
    InvalidPeerKeyFormat,
    MissedPeers,
}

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

#[derive(Clone, Default)]
struct AccountState {
    balance: u64,
    nonce: u64,
}

pub struct Ledger {
    blocks: Vec<Vec<u8>>,
    governance_nonce: u64,
    last_block_hash: [u8; 32],
    account_id_to_account: HashMap<[u8; 32], AccountState>,
    admins_pub_keys: HashSet<[u8; 32]>,
    peers_pub_keys: HashSet<[u8; 32]>,
}

impl Ledger {
    pub fn with_genesis(genesis_bytes: &[u8]) -> Result<Ledger, GenesisError> {
        let genesis = Genesis::decode(genesis_bytes).map_err(|_| GenesisError::InvalidFormat)?;
        let mut admins_pub_keys: HashSet<[u8; 32]> = HashSet::new();
        for admin_public_key in genesis.admins_public_keys {
            let admin_public_key: [u8; 32] = <[u8; 32]>::try_from(admin_public_key.as_slice())
                .map_err(|_| GenesisError::InvalidAdminKeyFormat)?;

            admins_pub_keys.insert(admin_public_key);
        }

        let mut peers_pub_keys: HashSet<[u8; 32]> = HashSet::new();
        for peer_pub_key in genesis.peers_public_keys {
            let peer_pub_key: [u8; 32] = <[u8; 32]>::try_from(peer_pub_key.as_slice())
                .map_err(|_| GenesisError::InvalidPeerKeyFormat)?;

            peers_pub_keys.insert(peer_pub_key);
        }

        if peers_pub_keys.is_empty() {
            return Err(GenesisError::MissedPeers);
        }

        let ledger = Ledger {
            governance_nonce: 0,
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

    pub fn apply_block(
        &mut self,
        signed_block_bytes: Vec<u8>,
    ) -> Result<BlockApplyResult, BlockError> {
        let signed_block = signed_block_or_err(&signed_block_bytes, &self.peers_pub_keys)?;
        let content = content_or_err(&signed_block, self.height(), &self.last_block_hash)?;

        match content {
            Content::SignedTransactionList(signed_transaction_list) => {
                self.account_id_to_account = apply_transfers_or_err(
                    &signed_transaction_list,
                    &self.account_id_to_account,
                    &self.admins_pub_keys,
                )?;

                self.blocks.push(signed_block_bytes);
                self.last_block_hash = hash(&signed_block.payload);
                Ok(BlockApplyResult::Applied)
            }

            Content::SignedGovernanceProposal(signed_governance_proposal) => {
                let proposal_kind = proposal_kind_or_err(
                    &signed_governance_proposal,
                    self.governance_nonce,
                    &self.admins_pub_keys,
                )?;

                self.governance_nonce += 1;

                let proposal_result = match proposal_kind {
                    Kind::AddAdmin(add_admin) => self.add_admin_or_err(&add_admin),
                    Kind::RemoveAdmin(remove_admin) => self.remove_admin_or_err(&remove_admin),
                    Kind::AddPeer(add_peer) => self.add_peer_or_err(&add_peer),
                    Kind::RemovePeer(remove_peer) => self.remove_peer_or_err(&remove_peer),
                    Kind::Mint(mint) => self.mint_or_err(mint),
                };

                self.blocks.push(signed_block_bytes);
                self.last_block_hash = hash(&signed_block.payload);

                match proposal_result {
                    Ok(()) => Ok(BlockApplyResult::Applied),
                    Err(error) => Ok(BlockApplyResult::ProposalFailed(error)),
                }
            }
        }
    }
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

fn apply_transfers_or_err(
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
    use crypto::KeyPair;
    use data_model::spb::governance::v1::Mint;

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
            Ok(BlockApplyResult::Applied)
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
            Ok(BlockApplyResult::Applied)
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
            Err(BlockError::Transaction(
                TransactionError::InsufficientBalance
            ))
        );
        assert_eq!(ledger.balance(&sender_key.public_key()), 50);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 0);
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
        assert_eq!(ledger.balance(&sender_key.public_key()), 100);
        assert_eq!(ledger.balance(&recipient_key.public_key()), u64::MAX);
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
            Kind::Mint(Mint {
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
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&account_key.public_key()), 0);
        assert_eq!(
            mint(&mut ledger, &peer_key, &[&admin_key], &account_key, 10),
            Ok(BlockApplyResult::Applied)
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
        assert_eq!(ledger.balance(&account_key.public_key()), 100);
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
        assert_eq!(ledger.balance(&sender_key.public_key()), 100);
    }

    #[test]
    fn genesis_registers_admins() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key], &peer_key);

        assert_eq!(
            mint(&mut ledger, &peer_key, &[&admin_key], &admin_key, 10),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 10);
    }

    #[test]
    fn malformed_genesis_is_rejected() {
        let result = Ledger::with_genesis(&[0xff]);

        assert_eq!(result.err(), Some(GenesisError::InvalidFormat));
    }

    #[test]
    fn genesis_with_short_admin_key_is_rejected() {
        let genesis = Genesis {
            created_at_ms: 100_000_000,
            admins_public_keys: vec![vec![1; 31]],
            peers_public_keys: vec![],
        };

        let result = Ledger::with_genesis(&genesis.encode_to_vec());

        assert_eq!(result.err(), Some(GenesisError::InvalidAdminKeyFormat));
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
            apply_in_next_block(
                &mut ledger,
                &peer_key,
                signed_transaction_registration(&admin_key, 1)
            ),
            Ok(BlockApplyResult::Applied)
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
    fn genesis_with_short_peer_key_is_rejected() {
        let genesis = Genesis {
            created_at_ms: 100_000_000,
            admins_public_keys: vec![],
            peers_public_keys: vec![vec![1; 31]],
        };

        let result = Ledger::with_genesis(&genesis.encode_to_vec());

        assert_eq!(result.err(), Some(GenesisError::InvalidPeerKeyFormat));
    }

    #[test]
    fn genesis_with_no_peers_is_rejected() {
        let admin_key = KeyPair::generate();

        let result = Ledger::with_genesis(&genesis_bytes(&[&admin_key], &[]));

        assert_eq!(result.err(), Some(GenesisError::MissedPeers));
    }
}
