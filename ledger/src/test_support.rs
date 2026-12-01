use crate::governance::PROPOSAL_LABEL;
use crate::transaction::TRANSFER_LABEL;
use crate::{BlockApplyResult, BlockError, Ledger};
use crypto::{KeyPair, hash};
use data_model::spb::governance::v1::governance_proposal_payload::Kind as ProposalKind;
use data_model::spb::governance::v1::{
    AddAdmin, AdminSignature, GovernanceProposalPayload, Mint, RemoveAdmin,
    SignedGovernanceProposal,
};
use data_model::spb::transfer::v1::transaction_payload::Kind;
use data_model::spb::transfer::v1::{
    AccountRegistration, SignedTransaction, TransactionPayload, Transfer,
};
use data_model::spb::v1::block::Content;
use data_model::spb::v1::{Block, BlockSignature, Genesis, SignedBlock, SignedTransactionList};
use data_model::to_protobuf_bytes;
use prost::Message;

pub(crate) fn valid_payload(sender_key: &KeyPair) -> TransactionPayload {
    TransactionPayload {
        label: TRANSFER_LABEL.to_vec(),
        created_at_ms: 100_000_000,
        sender: sender_key.public_key().to_vec(),
        nonce: 1,
        kind: transfer_kind(KeyPair::generate().public_key().to_vec(), 100),
    }
}

pub(crate) fn transfer_kind(recipient: Vec<u8>, amount: u64) -> Option<Kind> {
    Some(Kind::Transfer(Transfer { recipient, amount }))
}

pub(crate) fn account_registration_kind(account: Vec<u8>) -> Option<Kind> {
    Some(Kind::AccountRegistration(AccountRegistration { account }))
}

pub(crate) fn signed_transaction(
    signer: &KeyPair,
    transaction_payload: Vec<u8>,
) -> SignedTransaction {
    SignedTransaction {
        hash: hash(&transaction_payload).to_vec(),
        signature: signer.sign(&transaction_payload).to_vec(),
        payload: transaction_payload,
    }
}

pub(crate) fn block_signature(peer_key: &KeyPair, payload: &[u8]) -> BlockSignature {
    BlockSignature {
        public_key: peer_key.public_key().to_vec(),
        signature: peer_key.sign(payload).to_vec(),
    }
}

pub(crate) fn signed_block_bytes(payload: Vec<u8>, peer_keys: &[&KeyPair]) -> Vec<u8> {
    SignedBlock {
        signatures: peer_keys
            .iter()
            .map(|peer_key| block_signature(peer_key, &payload))
            .collect(),
        payload,
    }
    .encode_to_vec()
}

pub(crate) fn block_at_height(
    ledger: &Ledger,
    height: u64,
    transaction: SignedTransaction,
) -> Block {
    Block {
        height,
        previous_block_hash: ledger.last_block_hash.to_vec(),
        content: Some(Content::SignedTransactionList(SignedTransactionList {
            transactions: vec![transaction],
        })),
    }
}

pub(crate) fn apply_in_next_block(
    ledger: &mut Ledger,
    peer_key: &KeyPair,
    transaction: SignedTransaction,
) -> Result<BlockApplyResult, BlockError> {
    let next_height = ledger.height() + 1;
    let block = block_at_height(ledger, next_height, transaction);
    ledger.apply_block(signed_block_bytes(block.encode_to_vec(), &[peer_key]))
}

pub(crate) fn signed_transaction_registration(
    admin_key: &KeyPair,
    nonce: u64,
) -> SignedTransaction {
    let transaction_payload = TransactionPayload {
        nonce,
        kind: account_registration_kind(KeyPair::generate().public_key().to_vec()),
        ..valid_payload(admin_key)
    };
    signed_transaction(admin_key, to_protobuf_bytes(&transaction_payload))
}

pub(crate) fn genesis_bytes(admins: &[&KeyPair], peers: &[&KeyPair]) -> Vec<u8> {
    Genesis {
        created_at_ms: 100_000_000,
        admins_public_keys: admins.iter().map(|key| key.public_key().to_vec()).collect(),
        peers_public_keys: peers.iter().map(|key| key.public_key().to_vec()).collect(),
    }
    .encode_to_vec()
}

pub(crate) fn ledger_with_admins(admins: &[&KeyPair], peer_key: &KeyPair) -> Ledger {
    Ledger::with_genesis(&genesis_bytes(admins, &[peer_key])).expect("test setup genesis failed")
}

pub(crate) fn funded_ledger(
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

pub(crate) fn transfer(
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

pub(crate) fn register(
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

pub(crate) fn governance_proposal_payload_bytes(nonce: u64, kind: ProposalKind) -> Vec<u8> {
    GovernanceProposalPayload {
        label: PROPOSAL_LABEL.to_vec(),
        created_at_ms: 100_000_000,
        sender: vec![],
        nonce,
        kind: Some(kind),
    }
    .encode_to_vec()
}

pub(crate) fn signed_proposal(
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

pub(crate) fn next_signed_proposal(
    ledger: &Ledger,
    admin_keys: &[&KeyPair],
    kind: ProposalKind,
) -> SignedGovernanceProposal {
    signed_proposal(
        governance_proposal_payload_bytes(ledger.governance_nonce + 1, kind),
        admin_keys,
    )
}

pub(crate) fn propose(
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

pub(crate) fn mint(
    ledger: &mut Ledger,
    peer_key: &KeyPair,
    admin_keys: &[&KeyPair],
    recipient_key: &KeyPair,
    amount: u64,
) -> Result<BlockApplyResult, BlockError> {
    let mint_kind = ProposalKind::Mint(Mint {
        recipient: recipient_key.public_key().to_vec(),
        amount,
    });
    propose(
        ledger,
        peer_key,
        next_signed_proposal(ledger, admin_keys, mint_kind),
    )
}

pub(crate) fn add_admin(
    ledger: &mut Ledger,
    peer_key: &KeyPair,
    admin_keys: &[&KeyPair],
    new_admin_key: &KeyPair,
) -> Result<BlockApplyResult, BlockError> {
    let add_admin_kind = ProposalKind::AddAdmin(AddAdmin {
        admin_public_key: new_admin_key.public_key().to_vec(),
    });
    propose(
        ledger,
        peer_key,
        next_signed_proposal(ledger, admin_keys, add_admin_kind),
    )
}

pub(crate) fn remove_admin(
    ledger: &mut Ledger,
    peer_key: &KeyPair,
    admin_keys: &[&KeyPair],
    removed_admin_key: &KeyPair,
) -> Result<BlockApplyResult, BlockError> {
    let remove_admin_kind = ProposalKind::RemoveAdmin(RemoveAdmin {
        admin_public_key: removed_admin_key.public_key().to_vec(),
    });
    propose(
        ledger,
        peer_key,
        next_signed_proposal(ledger, admin_keys, remove_admin_kind),
    )
}
