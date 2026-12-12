mod block;
mod genesis;
mod governance;
mod transaction;

#[cfg(test)]
mod test_support;

use std::collections::{HashMap, HashSet};

pub use block::{BlockApplyResult, BlockError};
pub use genesis::GenesisError;
pub use governance::ProposalError;
pub use transaction::TransactionError;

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
    pub fn height(&self) -> u64 {
        self.blocks.len() as u64 - 1
    }

    pub fn block_at(&self, height: u64) -> Option<Vec<u8>> {
        let index = usize::try_from(height).ok()?;
        self.blocks.get(index).cloned()
    }

    pub fn last_block_hash(&self) -> [u8; 32] {
        self.last_block_hash
    }

    pub fn balance(&self, account: &[u8; 32]) -> Option<u64> {
        self.account_id_to_account
            .get(account)
            .map(|account_state| account_state.balance)
    }

    pub fn nonce(&self, account: &[u8; 32]) -> u64 {
        self.account_id_to_account
            .get(account)
            .map_or(0, |state| state.nonce)
    }

    pub fn governance_nonce(&self) -> u64 {
        self.governance_nonce
    }

    pub fn has_peer(&self, public_key: &[u8; 32]) -> bool {
        self.peers_pub_keys.contains(public_key)
    }
}

#[cfg(test)]
mod tests {
    use crate::Ledger;
    use crate::test_support::*;
    use crypto::{KeyPair, hash};
    use data_model::spb::v1::SignedBlock;
    use prost::Message;

    #[test]
    fn funded_balance_is_readable() {
        let peer_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let ledger = funded_ledger(&[(&account_key, 500)], &[], &peer_key);

        assert_eq!(ledger.balance(&account_key.public_key()), Some(500));
        assert_eq!(ledger.balance(&KeyPair::generate().public_key()), None);
    }

    #[test]
    fn nonce_is_the_last_nonce_of_the_account() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key], &peer_key);

        assert_eq!(ledger.nonce(&admin_key.public_key()), 0);
        apply_in_next_block(
            &mut ledger,
            &peer_key,
            signed_transaction_registration(&admin_key, 1),
        )
        .expect("block is valid");

        assert_eq!(ledger.nonce(&admin_key.public_key()), 1);
        assert_eq!(ledger.nonce(&KeyPair::generate().public_key()), 0);
    }

    #[test]
    fn has_peer_returns_true_only_for_genesis_peers() {
        let peer_key = KeyPair::generate();
        let ledger = ledger_with_admins(&[], &peer_key);

        assert!(ledger.has_peer(&peer_key.public_key()));
        assert!(!ledger.has_peer(&KeyPair::generate().public_key()));
    }

    #[test]
    fn block_at_returns_stored_bytes_and_none_past_the_end() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let genesis = genesis_bytes(&[&admin_key], &[&peer_key]);
        let mut ledger = Ledger::with_genesis(&genesis).expect("genesis is valid");
        apply_in_next_block(
            &mut ledger,
            &peer_key,
            signed_transaction_registration(&admin_key, 1),
        )
        .expect("block is valid");

        assert_eq!(ledger.block_at(0), Some(genesis));
        assert_eq!(
            ledger.block_at(1),
            ledger.blocks_after(0).into_iter().next()
        );
        assert_eq!(ledger.block_at(2), None);
        assert_eq!(ledger.block_at(u64::MAX), None);
    }

    #[test]
    fn last_block_hash_is_the_genesis_hash_then_the_payload_hash_of_the_last_block() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let genesis = genesis_bytes(&[&admin_key], &[&peer_key]);
        let mut ledger = Ledger::with_genesis(&genesis).expect("genesis is valid");

        assert_eq!(ledger.last_block_hash(), hash(&genesis));

        apply_in_next_block(
            &mut ledger,
            &peer_key,
            signed_transaction_registration(&admin_key, 1),
        )
        .expect("block is valid");
        let stored_block = ledger.block_at(1).expect("block 1 is stored");
        let signed_block =
            SignedBlock::decode(stored_block.as_slice()).expect("stored block is valid");

        assert_eq!(ledger.last_block_hash(), hash(&signed_block.payload));
    }
}
