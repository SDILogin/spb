mod block;
mod genesis;
mod governance;
mod transaction;

#[cfg(test)]
mod test_support;

use std::collections::{HashMap, HashSet};

use crypto::hash;
use data_model::spb::governance::v1::governance_proposal_payload::Kind;
use data_model::spb::v1::block::Content;

pub use block::{BlockApplyResult, BlockError};
use block::{content_or_err, signed_block_or_err};
pub use genesis::GenesisError;
pub use governance::ProposalError;
use governance::proposal_kind_or_err;
pub use transaction::TransactionError;
use transaction::apply_transfers_or_err;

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
}
