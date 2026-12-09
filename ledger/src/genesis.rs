use std::collections::HashSet;

use crypto::hash;
use data_model::spb::v1::Genesis;
use prost::Message;

use crate::{AccountState, Ledger};

#[derive(Debug, PartialEq)]
pub enum GenesisError {
    InvalidFormat,
    InvalidAdminKeyFormat,
    InvalidPeerKeyFormat,
    MissedPeers,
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::*;
    use crate::*;
    use crypto::KeyPair;

    #[test]
    fn genesis_registers_admins() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key], &peer_key);

        assert_eq!(
            mint(&mut ledger, &peer_key, &[&admin_key], &admin_key, 10),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), Some(10));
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
