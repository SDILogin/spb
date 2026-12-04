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

    pub fn balance(&self, account: &[u8; 32]) -> u64 {
        self.account_id_to_account
            .get(account)
            .map_or(0, |state| state.balance)
    }

    pub fn has_peer(&self, public_key: &[u8; 32]) -> bool {
        self.peers_pub_keys.contains(public_key)
    }
}

#[cfg(test)]
mod tests {
    use crate::test_support::*;
    use crypto::KeyPair;

    #[test]
    fn funded_balance_is_readable() {
        let peer_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let ledger = funded_ledger(&[(&account_key, 500)], &[], &peer_key);

        assert_eq!(ledger.balance(&account_key.public_key()), 500);
        assert_eq!(ledger.balance(&KeyPair::generate().public_key()), 0);
    }

    #[test]
    fn has_peer_returns_true_only_for_genesis_peers() {
        let peer_key = KeyPair::generate();
        let ledger = ledger_with_admins(&[], &peer_key);

        assert!(ledger.has_peer(&peer_key.public_key()));
        assert!(!ledger.has_peer(&KeyPair::generate().public_key()));
    }
}
