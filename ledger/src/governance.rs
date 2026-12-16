use std::collections::HashSet;
use std::fmt;

use crypto::verify_signature;
use data_model::spb::governance::v1::governance_proposal_payload::Kind;
use data_model::spb::governance::v1::{
    AddAdmin, AddPeer, GovernanceProposalPayload, Mint, RemoveAdmin, RemovePeer,
    SignedGovernanceProposal,
};
use prost::Message;

use crate::Ledger;

pub(crate) const PROPOSAL_LABEL: &[u8] = b"spb.governance.v1.GovernanceProposalPayload";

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

impl std::error::Error for ProposalError {}

impl fmt::Display for ProposalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let error_text = match self {
            Self::InvalidFormat => "cannot decode the governance proposal payload",
            Self::InvalidLabel => "the governance proposal payload label is invalid",
            Self::UnsignedProposal => "the proposal has no signatures",
            Self::NotEnoughVotes => {
                "the proposal requires valid signatures from a majority of admins"
            }
            Self::InvalidNonce => {
                "the proposal nonce must be one greater than the last governance nonce"
            }
            Self::MissingKind => "the governance proposal kind is missing",
            Self::InvalidAdminKey => "the admin public key must be 32 bytes",
            Self::AdminAlreadyExists => "the public key already belongs to an admin",
            Self::NotAdmin => "the public key to remove is not in the admin list",
            Self::InvalidPeerKey => "the peer public key must be 32 bytes",
            Self::PeerAlreadyExists => "the public key already belongs to a peer",
            Self::NotPeer => "the public key to remove is not in the peer list",
            Self::LastPeer => "cannot remove the last peer",
            Self::InvalidRecipient => {
                "the mint recipient must be the 32-byte public key of a registered account"
            }
            Self::ZeroAmount => "the mint amount must be greater than zero",
            Self::BalanceOverflow => "minting would exceed the recipient's maximum balance",
        };
        f.write_str(error_text)
    }
}

impl Ledger {
    pub(crate) fn add_admin_or_err(&mut self, add_admin: &AddAdmin) -> Result<(), ProposalError> {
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

    pub(crate) fn remove_admin_or_err(
        &mut self,
        remove_admin: &RemoveAdmin,
    ) -> Result<(), ProposalError> {
        let Ok(public_key) = <[u8; 32]>::try_from(remove_admin.admin_public_key.as_slice()) else {
            return Err(ProposalError::InvalidAdminKey);
        };
        if !self.admins_pub_keys.remove(&public_key) {
            return Err(ProposalError::NotAdmin);
        }

        Ok(())
    }

    pub(crate) fn add_peer_or_err(&mut self, add_peer: &AddPeer) -> Result<(), ProposalError> {
        let Ok(peer_public_key) = <[u8; 32]>::try_from(add_peer.peer_public_key.as_slice()) else {
            return Err(ProposalError::InvalidPeerKey);
        };
        if !self.peers_pub_keys.insert(peer_public_key) {
            return Err(ProposalError::PeerAlreadyExists);
        }

        Ok(())
    }

    pub(crate) fn remove_peer_or_err(
        &mut self,
        remove_peer: &RemovePeer,
    ) -> Result<(), ProposalError> {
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

    pub(crate) fn mint_or_err(&mut self, mint: Mint) -> Result<(), ProposalError> {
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
}

pub(crate) fn proposal_kind_or_err(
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
    use crate::test_support::*;
    use crate::{BlockApplyResult, BlockError};
    use crypto::KeyPair;
    use data_model::spb::transfer::v1::TransactionPayload;
    use data_model::to_protobuf_bytes;

    #[test]
    fn not_admin_message_explains_which_key_is_missing() {
        assert_eq!(
            ProposalError::NotAdmin.to_string(),
            "the public key to remove is not in the admin list"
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
        assert_eq!(ledger.balance(&admin_key.public_key()), Some(100));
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
        assert_eq!(ledger.balance(&admin_key.public_key()), Some(150));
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
        assert_eq!(ledger.balance(&recipient_key.public_key()), Some(0));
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
        assert_eq!(ledger.balance(&admin_key.public_key()), Some(5));
        assert_eq!(ledger.balance(&recipient_key.public_key()), Some(100));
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
        assert_eq!(ledger.balance(&admin_key.public_key()), Some(100));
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
        assert_eq!(ledger.balance(&admin_key.public_key()), Some(u64::MAX));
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
        assert_eq!(ledger.balance(&recipient_key.public_key()), Some(0));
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
        assert_eq!(ledger.balance(&new_admin_key.public_key()), Some(10));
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
        assert_eq!(ledger.balance(&new_admin_key.public_key()), Some(10));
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

        assert_eq!(ledger.balance(&removed_admin_key.public_key()), Some(100));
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
        assert_eq!(ledger.balance(&admin_key.public_key()), Some(40));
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
}
