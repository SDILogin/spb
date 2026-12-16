use std::collections::HashSet;
use std::error::Error;
use std::fmt::Display;

use crypto::{hash, verify_signature};
use data_model::spb::governance::v1::governance_proposal_payload::Kind;
use data_model::spb::v1::block::Content;
use data_model::spb::v1::{Block, SignedBlock};
use prost::Message;

use crate::governance::proposal_kind_or_err;
use crate::transaction::apply_transfers_or_err;
use crate::{Ledger, ProposalError, TransactionError};

#[derive(Debug, PartialEq)]
pub enum BlockError {
    InvalidFormat,
    UnsignedBlock,
    InvalidPeerKey,
    NotPeerSignature,
    InvalidSignature,
    NotEnoughSignatures,
    InvalidHeight,
    InvalidPreviousHash,
    EmptyBlock,
    Transaction(TransactionError),
    Proposal(ProposalError),
}

impl Display for BlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let error_text = match self {
            Self::InvalidFormat => "cannot decode the signed block or its payload",
            Self::UnsignedBlock => "the block has no signatures",
            Self::InvalidPeerKey => "the peer public key must be 32 bytes",
            Self::NotPeerSignature => "a block signer is not a current peer",
            Self::InvalidSignature => "a block signature is invalid",
            Self::NotEnoughSignatures => "the block requires signatures from a majority of peers",
            Self::InvalidHeight => "the block height must be one greater than the ledger height",
            Self::InvalidPreviousHash => "the previous hash does not match the ledger's last hash",
            Self::EmptyBlock => "the block contains no transactions or governance proposal",
            Self::Transaction(_) => "invalid transaction",
            Self::Proposal(_) => "invalid governance proposal",
        };
        f.write_str(error_text)
    }
}

impl Error for BlockError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            BlockError::Transaction(transaction_error) => Some(transaction_error),
            BlockError::Proposal(proposal_error) => Some(proposal_error),
            _ => None,
        }
    }
}

impl From<TransactionError> for BlockError {
    fn from(error: TransactionError) -> Self {
        BlockError::Transaction(error)
    }
}

impl From<ProposalError> for BlockError {
    fn from(error: ProposalError) -> Self {
        BlockError::Proposal(error)
    }
}

#[derive(Debug, PartialEq)]
pub enum BlockApplyResult {
    Applied,
    ProposalFailed(ProposalError),
}

impl Ledger {
    pub fn blocks_after(&self, height: u64) -> Vec<Vec<u8>> {
        let height = height as usize;
        self.blocks
            .iter()
            .skip(height.saturating_add(1))
            .cloned()
            .collect()
    }
}

pub(crate) fn signed_block_or_err(
    signed_block_bytes: &[u8],
    peers_pub_keys: &HashSet<[u8; 32]>,
) -> Result<SignedBlock, BlockError> {
    let signed_block =
        SignedBlock::decode(signed_block_bytes).map_err(|_| BlockError::InvalidFormat)?;

    if signed_block.signatures.is_empty() {
        return Err(BlockError::UnsignedBlock);
    }

    let mut valid_signers_pub_keys: HashSet<[u8; 32]> = HashSet::new();
    for signature_info in &signed_block.signatures {
        let peer_pub_key: [u8; 32] = <[u8; 32]>::try_from(signature_info.public_key.as_slice())
            .map_err(|_| BlockError::InvalidPeerKey)?;

        if !peers_pub_keys.contains(&peer_pub_key) {
            return Err(BlockError::NotPeerSignature);
        }

        let signature: [u8; 64] = <[u8; 64]>::try_from(signature_info.signature.as_slice())
            .map_err(|_| BlockError::InvalidSignature)?;

        let valid = verify_signature(&peer_pub_key, &signed_block.payload, &signature);

        if !valid {
            return Err(BlockError::InvalidSignature);
        }

        valid_signers_pub_keys.insert(peer_pub_key);
    }

    let number_of_peers: usize = peers_pub_keys.len();
    let min_number_of_signatures: usize = number_of_peers / 2 + 1;
    let number_of_signatures: usize = valid_signers_pub_keys.len();
    if number_of_signatures < min_number_of_signatures {
        return Err(BlockError::NotEnoughSignatures);
    }

    Ok(signed_block)
}

pub(crate) fn content_or_err(
    signed_block: &SignedBlock,
    ledger_current_height: u64,
    last_block_hash: &[u8; 32],
) -> Result<Content, BlockError> {
    let block =
        Block::decode(signed_block.payload.as_slice()).map_err(|_| BlockError::InvalidFormat)?;

    if block.height != ledger_current_height + 1 {
        return Err(BlockError::InvalidHeight);
    }

    if block.previous_block_hash != last_block_hash {
        return Err(BlockError::InvalidPreviousHash);
    }

    let Some(content) = block.content else {
        return Err(BlockError::EmptyBlock);
    };

    Ok(content)
}

impl Ledger {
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
    use super::*;
    use crate::test_support::*;
    use crate::*;
    use crypto::KeyPair;
    use data_model::spb::v1::SignedTransactionList;

    #[test]
    fn block_error_separates_context_from_the_underlying_cause() {
        let transaction = BlockError::Transaction(TransactionError::InvalidNonce);
        assert_eq!(transaction.to_string(), "invalid transaction");
        assert_eq!(
            transaction
                .source()
                .unwrap()
                .downcast_ref::<TransactionError>(),
            Some(&TransactionError::InvalidNonce)
        );

        let proposal = BlockError::Proposal(ProposalError::InvalidNonce);
        assert_eq!(proposal.to_string(), "invalid governance proposal");
        assert_eq!(
            proposal.source().unwrap().downcast_ref::<ProposalError>(),
            Some(&ProposalError::InvalidNonce)
        );
        assert!(BlockError::InvalidHeight.source().is_none());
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
                block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Ok(BlockApplyResult::Applied)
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
                block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 2, signed_transaction_registration(&admin_key, 2))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Ok(BlockApplyResult::Applied)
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
                block_at_height(&ledger, 0, signed_transaction_registration(&admin_key, 1))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Err(BlockError::InvalidHeight)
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
                block_at_height(&ledger, 2, signed_transaction_registration(&admin_key, 1))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Err(BlockError::InvalidHeight)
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
                block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 2))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Err(BlockError::InvalidHeight)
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
                block_at_height(&ledger, 5, signed_transaction_registration(&admin_key, 1))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Err(BlockError::InvalidHeight)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), Some(0));
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Ok(BlockApplyResult::Applied)
        );
    }

    #[test]
    fn rejected_transaction_keeps_height() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 2))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Err(BlockError::Transaction(TransactionError::InvalidNonce))
        );
        assert_eq!(ledger.height(), 0);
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
            content: Some(Content::SignedTransactionList(SignedTransactionList {
                transactions: vec![signed_transaction_registration(&admin_key, 1)],
            })),
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Ok(BlockApplyResult::Applied)
        );
    }

    #[test]
    fn second_block_links_to_first_block() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let first_block =
            block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1));
        let first_block_hash = hash(&first_block.encode_to_vec()).to_vec();
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                first_block.encode_to_vec(),
                &[&peer_key]
            )),
            Ok(BlockApplyResult::Applied)
        );
        let second_block = Block {
            height: 2,
            previous_block_hash: first_block_hash,
            content: Some(Content::SignedTransactionList(SignedTransactionList {
                transactions: vec![signed_transaction_registration(&admin_key, 2)],
            })),
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                second_block.encode_to_vec(),
                &[&peer_key]
            )),
            Ok(BlockApplyResult::Applied)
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
                block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Ok(BlockApplyResult::Applied)
        );
        let second_block = Block {
            height: 2,
            previous_block_hash: genesis_hash,
            content: Some(Content::SignedTransactionList(SignedTransactionList {
                transactions: vec![signed_transaction_registration(&admin_key, 2)],
            })),
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                second_block.encode_to_vec(),
                &[&peer_key]
            )),
            Err(BlockError::InvalidPreviousHash)
        );
    }

    #[test]
    fn block_with_modified_previous_hash_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let mut block = block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1));
        block.previous_block_hash[0] ^= 1;

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Err(BlockError::InvalidPreviousHash)
        );
    }

    #[test]
    fn block_with_empty_previous_hash_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let block = Block {
            previous_block_hash: vec![],
            ..block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1))
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Err(BlockError::InvalidPreviousHash)
        );
    }

    #[test]
    fn block_with_zero_previous_hash_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let block = Block {
            previous_block_hash: vec![0; 32],
            ..block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1))
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Err(BlockError::InvalidPreviousHash)
        );
    }

    #[test]
    fn wrong_previous_hash_keeps_state() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let block = Block {
            previous_block_hash: vec![0; 32],
            ..block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1))
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Err(BlockError::InvalidPreviousHash)
        );

        assert_eq!(ledger.height(), 0);
        assert_eq!(ledger.balance(&admin_key.public_key()), Some(0));
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Ok(BlockApplyResult::Applied)
        );
    }

    #[test]
    fn malformed_block_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            ledger.apply_block(vec![0xff]),
            Err(BlockError::InvalidFormat)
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
        let block = block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1));
        let block_bytes =
            signed_block_bytes(block_payload_with_unknown_field(&block), &[&peer_key]);
        assert_ne!(
            block_bytes,
            signed_block_bytes(block.encode_to_vec(), &[&peer_key])
        );

        assert_eq!(
            ledger.apply_block(block_bytes.clone()),
            Ok(BlockApplyResult::Applied)
        );

        assert_eq!(ledger.blocks.last(), Some(&block_bytes));
    }

    #[test]
    fn blocks_after_returns_later_blocks_in_order() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let first_block_bytes = signed_block_bytes(
            block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1))
                .encode_to_vec(),
            &[&peer_key],
        );
        assert_eq!(
            ledger.apply_block(first_block_bytes.clone()),
            Ok(BlockApplyResult::Applied)
        );
        let second_block_bytes = signed_block_bytes(
            block_at_height(&ledger, 2, signed_transaction_registration(&admin_key, 2))
                .encode_to_vec(),
            &[&peer_key],
        );
        assert_eq!(
            ledger.apply_block(second_block_bytes.clone()),
            Ok(BlockApplyResult::Applied)
        );

        assert_eq!(
            ledger.blocks_after(0),
            vec![first_block_bytes, second_block_bytes.clone()]
        );
        assert_eq!(ledger.blocks_after(1), vec![second_block_bytes]);
    }

    #[test]
    fn blocks_after_last_height_is_empty() {
        let peer_key = KeyPair::generate();
        let ledger = funded_ledger(&[], &[], &peer_key);

        assert!(ledger.blocks_after(0).is_empty());
    }

    #[test]
    fn blocks_after_height_past_end_is_empty() {
        let peer_key = KeyPair::generate();
        let ledger = funded_ledger(&[], &[], &peer_key);

        assert!(ledger.blocks_after(10).is_empty());
    }

    #[test]
    fn blocks_after_max_height_is_empty() {
        let peer_key = KeyPair::generate();
        let ledger = funded_ledger(&[], &[], &peer_key);

        assert!(ledger.blocks_after(u64::MAX).is_empty());
    }

    #[test]
    fn next_block_links_to_received_bytes() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let first_block =
            block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1));
        let first_block_payload = block_payload_with_unknown_field(&first_block);
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                first_block_payload.clone(),
                &[&peer_key]
            )),
            Ok(BlockApplyResult::Applied)
        );
        let second_block = Block {
            height: 2,
            previous_block_hash: hash(&first_block_payload).to_vec(),
            content: Some(Content::SignedTransactionList(SignedTransactionList {
                transactions: vec![signed_transaction_registration(&admin_key, 2)],
            })),
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                second_block.encode_to_vec(),
                &[&peer_key]
            )),
            Ok(BlockApplyResult::Applied)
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
            content: Some(Content::SignedTransactionList(SignedTransactionList {
                transactions: vec![],
            })),
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Err(BlockError::EmptyBlock)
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
            content: Some(Content::SignedTransactionList(SignedTransactionList {
                transactions: vec![],
            })),
        };

        assert_eq!(
            ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[&peer_key])),
            Err(BlockError::EmptyBlock)
        );

        assert_eq!(ledger.height(), 0);
        assert_eq!(ledger.last_block_hash.to_vec(), genesis_hash);
        assert_eq!(
            ledger.apply_block(signed_block_bytes(
                block_at_height(&ledger, 1, signed_transaction_registration(&admin_key, 1))
                    .encode_to_vec(),
                &[&peer_key]
            )),
            Ok(BlockApplyResult::Applied)
        );
    }

    #[test]
    fn empty_bytes_are_an_unsigned_block() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(ledger.apply_block(vec![]), Err(BlockError::UnsignedBlock));
    }

    fn ledger_with_peers(admin_key: &KeyPair, peers: &[&KeyPair]) -> Ledger {
        Ledger::with_genesis(&genesis_bytes(&[admin_key], peers))
            .expect("test setup genesis failed")
    }

    fn first_block_payload(ledger: &Ledger, admin_key: &KeyPair) -> Vec<u8> {
        block_at_height(ledger, 1, signed_transaction_registration(admin_key, 1)).encode_to_vec()
    }

    #[test]
    fn unsigned_block_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let payload = first_block_payload(&ledger, &admin_key);

        assert_eq!(
            ledger.apply_block(signed_block_bytes(payload, &[])),
            Err(BlockError::UnsignedBlock)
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
            Err(BlockError::NotPeerSignature)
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
            Err(BlockError::NotPeerSignature)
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
            Err(BlockError::InvalidSignature)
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
            Err(BlockError::InvalidSignature)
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
            Err(BlockError::InvalidSignature)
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
            Ok(BlockApplyResult::Applied)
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
            Err(BlockError::NotEnoughSignatures)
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
            Err(BlockError::NotEnoughSignatures)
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
            Err(BlockError::NotEnoughSignatures)
        );
        assert_eq!(
            ledger.apply_block(signed_block_bytes(payload, &[&peer_keys[0], &peer_keys[1]])),
            Ok(BlockApplyResult::Applied)
        );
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
        let first_block_payload = block_at_height(
            &first_ledger,
            1,
            signed_transaction_registration(&admin_key, 1),
        )
        .encode_to_vec();
        assert_eq!(
            first_ledger.apply_block(signed_block_bytes(
                first_block_payload.clone(),
                &[&peer_keys[0], &peer_keys[1]]
            )),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(
            second_ledger.apply_block(signed_block_bytes(
                first_block_payload,
                &[&peer_keys[2], &peer_keys[1], &peer_keys[0]]
            )),
            Ok(BlockApplyResult::Applied)
        );
        assert_ne!(first_ledger.blocks.last(), second_ledger.blocks.last());

        let second_block_payload = block_at_height(
            &first_ledger,
            2,
            signed_transaction_registration(&admin_key, 2),
        )
        .encode_to_vec();

        assert_eq!(
            first_ledger.apply_block(signed_block_bytes(
                second_block_payload.clone(),
                &[&peer_keys[0], &peer_keys[1]]
            )),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(
            second_ledger.apply_block(signed_block_bytes(
                second_block_payload,
                &[&peer_keys[0], &peer_keys[1]]
            )),
            Ok(BlockApplyResult::Applied)
        );
    }
}
