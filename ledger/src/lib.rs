mod transaction;

#[cfg(test)]
mod test_support;

use std::collections::{HashMap, HashSet};

use crypto::{hash, verify_signature};
use data_model::spb::governance::v1::governance_proposal_payload::Kind;
use data_model::spb::governance::v1::{
    AddAdmin, AddPeer, GovernanceProposalPayload, Mint, RemoveAdmin, RemovePeer,
    SignedGovernanceProposal,
};
use data_model::spb::transfer::v1::SignedTransaction;
use data_model::spb::v1::block::Content;
use data_model::spb::v1::{Block, Genesis, SignedBlock, SignedTransactionList};
use prost::Message;

use transaction::{ParsedTransaction, TransactionKind, parse_transaction};

const PROPOSAL_LABEL: &[u8] = b"spb.governance.v1.GovernanceProposalPayload";
pub(crate) const TRANSFER_LABEL: &[u8] = b"spb.transfer.v1.TransactionPayload";

#[derive(Debug, PartialEq)]
pub enum ProposalError {
    InvalidFormat,
    InvalidLabel,
    UnsignedProposal,
    NotEnoughVotes,
    InvalidNonce,
    MissingKind,
    InvalidAdminKey,
    AdminAlreadyExists,
    NotAdmin,
    InvalidPeerKey,
    PeerAlreadyExists,
    NotPeer,
    LastPeer,
    InvalidRecipient,
    ZeroAmount,
    BalanceOverflow,
}

#[derive(Debug, PartialEq)]
pub enum GenesisError {
    InvalidFormat,
    InvalidAdminKeyFormat,
    InvalidPeerKeyFormat,
    MissedPeers,
}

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

#[derive(Debug, PartialEq)]
pub enum BlockApplyResult {
    Applied,
    ProposalFailed(ProposalError),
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

    fn add_admin_or_err(&mut self, add_admin: &AddAdmin) -> Result<(), ProposalError> {
        let Ok(new_admin_public_key) = <[u8; 32]>::try_from(add_admin.admin_public_key.as_slice())
        else {
            return Err(ProposalError::InvalidAdminKey);
        };
        if !self.admins_pub_keys.insert(new_admin_public_key) {
            return Err(ProposalError::AdminAlreadyExists);
        }
        self.account_id_to_account
            .entry(new_admin_public_key)
            .or_default();

        Ok(())
    }

    fn remove_admin_or_err(&mut self, remove_admin: &RemoveAdmin) -> Result<(), ProposalError> {
        let Ok(public_key) = <[u8; 32]>::try_from(remove_admin.admin_public_key.as_slice()) else {
            return Err(ProposalError::InvalidAdminKey);
        };
        if !self.admins_pub_keys.remove(&public_key) {
            return Err(ProposalError::NotAdmin);
        }

        Ok(())
    }

    fn add_peer_or_err(&mut self, add_peer: &AddPeer) -> Result<(), ProposalError> {
        let Ok(peer_public_key) = <[u8; 32]>::try_from(add_peer.peer_public_key.as_slice()) else {
            return Err(ProposalError::InvalidPeerKey);
        };
        if !self.peers_pub_keys.insert(peer_public_key) {
            return Err(ProposalError::PeerAlreadyExists);
        }

        Ok(())
    }

    fn remove_peer_or_err(&mut self, remove_peer: &RemovePeer) -> Result<(), ProposalError> {
        let Ok(peer_public_key) = <[u8; 32]>::try_from(remove_peer.peer_public_key.as_slice())
        else {
            return Err(ProposalError::InvalidPeerKey);
        };
        if !self.peers_pub_keys.contains(&peer_public_key) {
            return Err(ProposalError::NotPeer);
        }
        if self.peers_pub_keys.len() == 1 {
            return Err(ProposalError::LastPeer);
        }
        self.peers_pub_keys.remove(&peer_public_key);

        Ok(())
    }

    fn mint_or_err(&mut self, mint: Mint) -> Result<(), ProposalError> {
        let Ok(recipient_pub_key) = <[u8; 32]>::try_from(mint.recipient.as_slice()) else {
            return Err(ProposalError::InvalidRecipient);
        };
        if mint.amount == 0 {
            return Err(ProposalError::ZeroAmount);
        }
        let Some(account_state) = self.account_id_to_account.get_mut(&recipient_pub_key) else {
            return Err(ProposalError::InvalidRecipient);
        };
        let Some(new_balance) = account_state.balance.checked_add(mint.amount) else {
            return Err(ProposalError::BalanceOverflow);
        };
        account_state.balance = new_balance;

        Ok(())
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

fn signed_block_or_err(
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

fn content_or_err(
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

fn proposal_kind_or_err(
    signed_governance_proposal: &SignedGovernanceProposal,
    ledger_current_governance_nonce: u64,
    admins_pub_keys: &HashSet<[u8; 32]>,
) -> Result<Kind, ProposalError> {
    let Ok(governance_proposal_payload) =
        GovernanceProposalPayload::decode(signed_governance_proposal.payload.as_slice())
    else {
        return Err(ProposalError::InvalidFormat);
    };

    if governance_proposal_payload.label != PROPOSAL_LABEL {
        return Err(ProposalError::InvalidLabel);
    }

    if governance_proposal_payload.nonce != ledger_current_governance_nonce + 1 {
        return Err(ProposalError::InvalidNonce);
    };

    if signed_governance_proposal.signatures.is_empty() {
        return Err(ProposalError::UnsignedProposal);
    }

    let mut votes: HashSet<[u8; 32]> = HashSet::new();
    for admin_signature in &signed_governance_proposal.signatures {
        let Ok(ed25519_public_key) = <[u8; 32]>::try_from(admin_signature.public_key.as_slice())
        else {
            continue;
        };
        if votes.contains(&ed25519_public_key) {
            continue;
        }
        if !admins_pub_keys.contains(&ed25519_public_key) {
            continue;
        }
        let message = &signed_governance_proposal.payload;
        let Ok(signature) = <[u8; 64]>::try_from(admin_signature.signature.as_slice()) else {
            continue;
        };
        let valid = verify_signature(&ed25519_public_key, message, &signature);
        if valid {
            votes.insert(ed25519_public_key);
        }
    }

    let number_of_admins = admins_pub_keys.len();
    let quorum = number_of_admins / 2 + 1;
    let number_of_valid_votes = votes.len();
    if number_of_valid_votes < quorum {
        return Err(ProposalError::NotEnoughVotes);
    }

    let Some(kind) = governance_proposal_payload.kind else {
        return Err(ProposalError::MissingKind);
    };

    Ok(kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        account_registration_kind, signed_transaction, transfer_kind, valid_payload,
    };
    use crypto::KeyPair;
    use data_model::spb::governance::v1::{AddAdmin, AdminSignature, Mint, RemoveAdmin};
    use data_model::spb::transfer::v1::TransactionPayload;
    use data_model::spb::v1::BlockSignature;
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
            content: Some(Content::SignedTransactionList(SignedTransactionList {
                transactions: vec![transaction],
            })),
        }
    }

    fn apply_in_next_block(
        ledger: &mut Ledger,
        peer_key: &KeyPair,
        transaction: SignedTransaction,
    ) -> Result<BlockApplyResult, BlockError> {
        let next_height = ledger.height() + 1;
        let block = block_at_height(ledger, next_height, transaction);
        ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[peer_key]))
    }

    fn signed_transaction_registration(admin_key: &KeyPair, nonce: u64) -> SignedTransaction {
        let transaction_payload = TransactionPayload {
            nonce,
            kind: account_registration_kind(KeyPair::generate().public_key().to_vec()),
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
        if accounts.is_empty() {
            return ledger_with_admins(admins, peer_key);
        }
        let test_setup_admin_key = KeyPair::generate();
        let setup_admins: Vec<&KeyPair> = admins
            .iter()
            .copied()
            .chain([&test_setup_admin_key])
            .collect();
        let mut ledger = ledger_with_admins(&setup_admins, peer_key);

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
                assert_eq!(
                    mint(&mut ledger, peer_key, &setup_admins, account_key, *balance),
                    Ok(BlockApplyResult::Applied)
                );
            }
        }
        assert_eq!(
            remove_admin(&mut ledger, peer_key, &setup_admins, &test_setup_admin_key),
            Ok(BlockApplyResult::Applied)
        );

        ledger
    }

    fn transfer(
        ledger: &mut Ledger,
        peer_key: &KeyPair,
        sender_key: &KeyPair,
        recipient_key: &KeyPair,
        amount: u64,
        nonce: u64,
    ) -> Result<BlockApplyResult, BlockError> {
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

    fn register(
        ledger: &mut Ledger,
        peer_key: &KeyPair,
        sender_key: &KeyPair,
        account_key: &KeyPair,
        nonce: u64,
    ) -> Result<BlockApplyResult, BlockError> {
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

    fn governance_proposal_payload_bytes(nonce: u64, kind: Kind) -> Vec<u8> {
        GovernanceProposalPayload {
            label: PROPOSAL_LABEL.to_vec(),
            created_at_ms: 100_000_000,
            sender: vec![],
            nonce,
            kind: Some(kind),
        }
        .encode_to_vec()
    }

    fn signed_proposal(
        proposal_payload: Vec<u8>,
        admin_keys: &[&KeyPair],
    ) -> SignedGovernanceProposal {
        SignedGovernanceProposal {
            signatures: admin_keys
                .iter()
                .map(|admin_key| AdminSignature {
                    public_key: admin_key.public_key().to_vec(),
                    signature: admin_key.sign(&proposal_payload).to_vec(),
                })
                .collect(),
            payload: proposal_payload,
        }
    }

    fn next_signed_proposal(
        ledger: &Ledger,
        admin_keys: &[&KeyPair],
        kind: Kind,
    ) -> SignedGovernanceProposal {
        signed_proposal(
            governance_proposal_payload_bytes(ledger.governance_nonce + 1, kind),
            admin_keys,
        )
    }

    fn propose(
        ledger: &mut Ledger,
        peer_key: &KeyPair,
        proposal: SignedGovernanceProposal,
    ) -> Result<BlockApplyResult, BlockError> {
        let block = Block {
            height: ledger.height() + 1,
            previous_block_hash: ledger.last_block_hash.to_vec(),
            content: Some(Content::SignedGovernanceProposal(proposal)),
        };
        ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[peer_key]))
    }

    fn mint(
        ledger: &mut Ledger,
        peer_key: &KeyPair,
        admin_keys: &[&KeyPair],
        recipient_key: &KeyPair,
        amount: u64,
    ) -> Result<BlockApplyResult, BlockError> {
        let mint_kind = Kind::Mint(Mint {
            recipient: recipient_key.public_key().to_vec(),
            amount,
        });
        propose(
            ledger,
            peer_key,
            next_signed_proposal(ledger, admin_keys, mint_kind),
        )
    }

    fn add_admin(
        ledger: &mut Ledger,
        peer_key: &KeyPair,
        admin_keys: &[&KeyPair],
        new_admin_key: &KeyPair,
    ) -> Result<BlockApplyResult, BlockError> {
        let add_admin_kind = Kind::AddAdmin(AddAdmin {
            admin_public_key: new_admin_key.public_key().to_vec(),
        });
        propose(
            ledger,
            peer_key,
            next_signed_proposal(ledger, admin_keys, add_admin_kind),
        )
    }

    fn remove_admin(
        ledger: &mut Ledger,
        peer_key: &KeyPair,
        admin_keys: &[&KeyPair],
        removed_admin_key: &KeyPair,
    ) -> Result<BlockApplyResult, BlockError> {
        let remove_admin_kind = Kind::RemoveAdmin(RemoveAdmin {
            admin_public_key: removed_admin_key.public_key().to_vec(),
        });
        propose(
            ledger,
            peer_key,
            next_signed_proposal(ledger, admin_keys, remove_admin_kind),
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
    fn admin_mints_to_own_account() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            mint(&mut ledger, &peer_key, &[&admin_key], &admin_key, 100),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 100);
    }

    #[test]
    fn funded_admin_mints() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&admin_key, 100)], &[&admin_key], &peer_key);

        assert_eq!(
            mint(&mut ledger, &peer_key, &[&admin_key], &admin_key, 50),
            Ok(BlockApplyResult::Applied)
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
            mint(&mut ledger, &peer_key, &[&user_key], &recipient_key, 10),
            Err(BlockError::Proposal(ProposalError::NotEnoughVotes))
        );
        assert_eq!(ledger.balance(&recipient_key.public_key()), 0);
        assert_eq!(
            transfer(&mut ledger, &peer_key, &user_key, &recipient_key, 10, 1),
            Ok(BlockApplyResult::Applied)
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
            mint(&mut ledger, &peer_key, &[&admin_key], &recipient_key, 100),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 5);
        assert_eq!(ledger.balance(&recipient_key.public_key()), 100);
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
    fn signed_transfer_is_not_a_proposal() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&recipient_key, 0)], &[&admin_key], &peer_key);
        let transaction_payload = TransactionPayload {
            nonce: ledger.governance_nonce + 1,
            kind: transfer_kind(recipient_key.public_key().to_vec(), 10),
            ..valid_payload(&admin_key)
        };

        assert_eq!(
            propose(
                &mut ledger,
                &peer_key,
                signed_proposal(to_protobuf_bytes(&transaction_payload), &[&admin_key])
            ),
            Err(BlockError::Proposal(ProposalError::InvalidLabel))
        );
        assert!(!ledger.admins_pub_keys.contains(&recipient_key.public_key()));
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
    fn replayed_mint_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let proposal = next_signed_proposal(
            &ledger,
            &[&admin_key],
            Kind::Mint(Mint {
                recipient: admin_key.public_key().to_vec(),
                amount: 100,
            }),
        );

        assert_eq!(
            propose(&mut ledger, &peer_key, proposal.clone()),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(
            propose(&mut ledger, &peer_key, proposal),
            Err(BlockError::Proposal(ProposalError::InvalidNonce))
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
            mint(&mut ledger, &peer_key, &[&admin_key], &admin_key, 1),
            Ok(BlockApplyResult::ProposalFailed(
                ProposalError::BalanceOverflow
            ))
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), u64::MAX);
        assert_eq!(
            transfer(&mut ledger, &peer_key, &admin_key, &recipient_key, 1, 1),
            Ok(BlockApplyResult::Applied)
        );
    }

    #[test]
    fn mint_with_zero_amount_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            mint(&mut ledger, &peer_key, &[&admin_key], &admin_key, 0),
            Ok(BlockApplyResult::ProposalFailed(ProposalError::ZeroAmount))
        );
    }

    #[test]
    fn mint_with_short_recipient_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let proposal = next_signed_proposal(
            &ledger,
            &[&admin_key],
            Kind::Mint(Mint {
                recipient: vec![1; 31],
                amount: 10,
            }),
        );

        assert_eq!(
            propose(&mut ledger, &peer_key, proposal),
            Ok(BlockApplyResult::ProposalFailed(
                ProposalError::InvalidRecipient
            ))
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
    fn mint_to_unregistered_recipient_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);

        assert_eq!(
            mint(&mut ledger, &peer_key, &[&admin_key], &recipient_key, 10),
            Ok(BlockApplyResult::ProposalFailed(
                ProposalError::InvalidRecipient
            ))
        );
    }

    #[test]
    fn failed_proposal_is_stored_and_uses_nonce() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let recipient_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[], &[&admin_key], &peer_key);
        let proposal = next_signed_proposal(
            &ledger,
            &[&admin_key],
            Kind::Mint(Mint {
                recipient: recipient_key.public_key().to_vec(),
                amount: 10,
            }),
        );

        assert_eq!(
            propose(&mut ledger, &peer_key, proposal.clone()),
            Ok(BlockApplyResult::ProposalFailed(
                ProposalError::InvalidRecipient
            ))
        );
        assert_eq!(ledger.height(), 1);
        assert_eq!(ledger.governance_nonce, 1);
        assert_eq!(
            register(&mut ledger, &peer_key, &admin_key, &recipient_key, 1),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(
            propose(&mut ledger, &peer_key, proposal),
            Err(BlockError::Proposal(ProposalError::InvalidNonce))
        );
        assert_eq!(ledger.balance(&recipient_key.public_key()), 0);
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
        assert_eq!(ledger.balance(&admin_key.public_key()), 0);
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
    fn added_admin_vote_counts() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let new_admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&new_admin_key, 0)], &[&admin_key], &peer_key);

        assert_eq!(
            add_admin(&mut ledger, &peer_key, &[&admin_key], &new_admin_key),
            Ok(BlockApplyResult::Applied)
        );

        assert_eq!(
            mint(&mut ledger, &peer_key, &[&admin_key], &new_admin_key, 10),
            Err(BlockError::Proposal(ProposalError::NotEnoughVotes))
        );
        assert_eq!(
            mint(
                &mut ledger,
                &peer_key,
                &[&admin_key, &new_admin_key],
                &new_admin_key,
                10
            ),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&new_admin_key.public_key()), 10);
    }

    #[test]
    fn non_admin_add_admin_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&account_key, 0)], &[&admin_key], &peer_key);

        assert_eq!(
            add_admin(&mut ledger, &peer_key, &[&account_key], &account_key),
            Err(BlockError::Proposal(ProposalError::NotEnoughVotes))
        );
        assert!(!ledger.admins_pub_keys.contains(&account_key.public_key()));
    }

    #[test]
    fn add_admin_with_short_key_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key], &peer_key);
        let proposal = next_signed_proposal(
            &ledger,
            &[&admin_key],
            Kind::AddAdmin(AddAdmin {
                admin_public_key: vec![1; 31],
            }),
        );

        assert_eq!(
            propose(&mut ledger, &peer_key, proposal),
            Ok(BlockApplyResult::ProposalFailed(
                ProposalError::InvalidAdminKey
            ))
        );
    }

    #[test]
    fn removed_admin_vote_is_ignored() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let removed_admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key, &removed_admin_key], &peer_key);

        assert_eq!(
            remove_admin(
                &mut ledger,
                &peer_key,
                &[&admin_key, &removed_admin_key],
                &removed_admin_key
            ),
            Ok(BlockApplyResult::Applied)
        );

        assert_eq!(
            mint(
                &mut ledger,
                &peer_key,
                &[&removed_admin_key],
                &removed_admin_key,
                10
            ),
            Err(BlockError::Proposal(ProposalError::NotEnoughVotes))
        );
    }

    #[test]
    fn non_admin_remove_admin_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&account_key, 0)], &[&admin_key], &peer_key);

        assert_eq!(
            remove_admin(&mut ledger, &peer_key, &[&account_key], &admin_key),
            Err(BlockError::Proposal(ProposalError::NotEnoughVotes))
        );
        assert_eq!(
            mint(&mut ledger, &peer_key, &[&admin_key], &admin_key, 10),
            Ok(BlockApplyResult::Applied)
        );
    }

    #[test]
    fn removal_of_unknown_admin_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let account_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&account_key, 0)], &[&admin_key], &peer_key);

        assert_eq!(
            remove_admin(&mut ledger, &peer_key, &[&admin_key], &account_key),
            Ok(BlockApplyResult::ProposalFailed(ProposalError::NotAdmin))
        );
        assert_eq!(
            mint(&mut ledger, &peer_key, &[&admin_key], &admin_key, 10),
            Ok(BlockApplyResult::Applied)
        );
    }

    #[test]
    fn remove_admin_with_long_key_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key], &peer_key);
        let proposal = next_signed_proposal(
            &ledger,
            &[&admin_key],
            Kind::RemoveAdmin(RemoveAdmin {
                admin_public_key: vec![1; 33],
            }),
        );

        assert_eq!(
            propose(&mut ledger, &peer_key, proposal),
            Ok(BlockApplyResult::ProposalFailed(
                ProposalError::InvalidAdminKey
            ))
        );
    }

    #[test]
    fn last_admin_can_remove_own_key() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key], &peer_key);

        assert_eq!(
            remove_admin(&mut ledger, &peer_key, &[&admin_key], &admin_key),
            Ok(BlockApplyResult::Applied)
        );

        assert_eq!(
            mint(&mut ledger, &peer_key, &[&admin_key], &admin_key, 10),
            Err(BlockError::Proposal(ProposalError::NotEnoughVotes))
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
    fn add_admin_registers_account() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let new_admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key], &peer_key);

        assert_eq!(
            add_admin(&mut ledger, &peer_key, &[&admin_key], &new_admin_key),
            Ok(BlockApplyResult::Applied)
        );
        assert!(ledger.admins_pub_keys.contains(&new_admin_key.public_key()));
        assert_eq!(
            mint(
                &mut ledger,
                &peer_key,
                &[&admin_key, &new_admin_key],
                &new_admin_key,
                10
            ),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&new_admin_key.public_key()), 10);
    }

    #[test]
    fn repeated_add_admin_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let new_admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&new_admin_key, 0)], &[&admin_key], &peer_key);

        assert_eq!(
            add_admin(&mut ledger, &peer_key, &[&admin_key], &new_admin_key),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(
            add_admin(
                &mut ledger,
                &peer_key,
                &[&admin_key, &new_admin_key],
                &new_admin_key
            ),
            Ok(BlockApplyResult::ProposalFailed(
                ProposalError::AdminAlreadyExists
            ))
        );
    }

    #[test]
    fn replayed_add_admin_is_rejected() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let other_admin_key = KeyPair::generate();
        let new_admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key, &other_admin_key], &peer_key);
        let proposal = next_signed_proposal(
            &ledger,
            &[&admin_key, &other_admin_key],
            Kind::AddAdmin(AddAdmin {
                admin_public_key: new_admin_key.public_key().to_vec(),
            }),
        );

        assert_eq!(
            propose(&mut ledger, &peer_key, proposal.clone()),
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(
            propose(&mut ledger, &peer_key, proposal),
            Err(BlockError::Proposal(ProposalError::InvalidNonce))
        );
    }

    #[test]
    fn removed_admin_keeps_account() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let removed_admin_key = KeyPair::generate();
        let mut ledger = funded_ledger(&[(&removed_admin_key, 100)], &[&admin_key], &peer_key);
        assert_eq!(
            add_admin(&mut ledger, &peer_key, &[&admin_key], &removed_admin_key),
            Ok(BlockApplyResult::Applied)
        );

        assert_eq!(
            remove_admin(
                &mut ledger,
                &peer_key,
                &[&admin_key, &removed_admin_key],
                &removed_admin_key
            ),
            Ok(BlockApplyResult::Applied)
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
            Ok(BlockApplyResult::Applied)
        );
        assert_eq!(ledger.balance(&admin_key.public_key()), 40);
    }

    #[test]
    fn rejected_remove_admin_keeps_admin_list() {
        let peer_key = KeyPair::generate();
        let admin_key = KeyPair::generate();
        let other_admin_key = KeyPair::generate();
        let mut ledger = ledger_with_admins(&[&admin_key, &other_admin_key], &peer_key);
        let proposal = signed_proposal(
            governance_proposal_payload_bytes(
                5,
                Kind::RemoveAdmin(RemoveAdmin {
                    admin_public_key: other_admin_key.public_key().to_vec(),
                }),
            ),
            &[&admin_key, &other_admin_key],
        );

        assert_eq!(
            propose(&mut ledger, &peer_key, proposal),
            Err(BlockError::Proposal(ProposalError::InvalidNonce))
        );
        assert!(
            ledger
                .admins_pub_keys
                .contains(&other_admin_key.public_key())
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
        assert_eq!(ledger.balance(&admin_key.public_key()), 0);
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
