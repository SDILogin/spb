use crypto::KeyPair;
use data_model::spb::governance::v1::governance_proposal_payload::Kind;
use data_model::spb::governance::v1::{
    AdminSignature, GovernanceProposalPayload, Mint, SignedGovernanceProposal,
};
use data_model::spb::v1::Genesis;
use ledger::Ledger;
use prost::Message;
use tonic::{Code, Request};
use transport::peer_service::SpbTransport;
use transport::spb::transport::v1::peer_service_server::PeerService;
use transport::spb::transport::v1::{
    GetGovernanceNonceRequest, GetHeightRequest, SubmitProposalRequest,
};

fn service(peer_count: usize) -> (SpbTransport, KeyPair) {
    let peer = KeyPair::generate();
    let admin = KeyPair::generate();
    let mut peers = vec![peer.public_key().to_vec()];
    peers.extend((1..peer_count).map(|_| KeyPair::generate().public_key().to_vec()));
    let genesis = Genesis {
        admins_public_keys: vec![admin.public_key().to_vec()],
        peers_public_keys: peers,
        created_at_ms: 1,
    };
    let ledger = Ledger::with_genesis(&genesis.encode_to_vec()).unwrap();
    (SpbTransport::with_ledger(ledger, peer), admin)
}

fn mint(admin: &KeyPair, amount: u64) -> SignedGovernanceProposal {
    let payload = GovernanceProposalPayload {
        label: b"spb.governance.v1.GovernanceProposalPayload".to_vec(),
        sender: admin.public_key().to_vec(),
        nonce: 1,
        created_at_ms: 2,
        kind: Some(Kind::Mint(Mint {
            recipient: admin.public_key().to_vec(),
            amount,
        })),
    }
    .encode_to_vec();
    let vote = AdminSignature {
        public_key: admin.public_key().to_vec(),
        signature: admin.sign(&payload).to_vec(),
    };
    SignedGovernanceProposal {
        payload,
        signatures: vec![vote],
    }
}

async fn height_and_nonce(peer: &SpbTransport) -> (u64, u64) {
    let height = peer
        .get_height(Request::new(GetHeightRequest {}))
        .await
        .unwrap()
        .into_inner()
        .height;
    let nonce = peer
        .get_governance_nonce(Request::new(GetGovernanceNonceRequest {}))
        .await
        .unwrap()
        .into_inner()
        .nonce;
    (height, nonce)
}

#[tokio::test]
async fn malformed_proposal_does_not_create_a_block() {
    let (peer, _) = service(1);
    let error = peer
        .submit_proposal(Request::new(SubmitProposalRequest {
            payload: vec![0xff],
        }))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert_eq!(height_and_nonce(&peer).await, (0, 0));
}

#[tokio::test]
async fn invalid_admin_signature_does_not_consume_the_nonce() {
    let (peer, admin) = service(1);
    let mut proposal = mint(&admin, 100);
    proposal.signatures[0].signature[0] ^= 1;
    let error = peer
        .submit_proposal(Request::new(SubmitProposalRequest {
            payload: proposal.encode_to_vec(),
        }))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert!(error.message().contains("NotEnoughVotes"));
    assert_eq!(height_and_nonce(&peer).await, (0, 0));
}

#[tokio::test]
async fn one_peer_signature_is_insufficient_for_two_peers() {
    let (peer, admin) = service(2);
    let error = peer
        .submit_proposal(Request::new(SubmitProposalRequest {
            payload: mint(&admin, 100).encode_to_vec(),
        }))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::Internal);
    assert!(error.message().contains("NotEnoughSignatures"));
    assert_eq!(height_and_nonce(&peer).await, (0, 0));
}

#[tokio::test]
async fn failed_mint_stores_one_block_even_after_replay() {
    let (peer, admin) = service(1);
    let request = SubmitProposalRequest {
        payload: mint(&admin, 0).encode_to_vec(),
    };
    let response = peer
        .submit_proposal(Request::new(request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.error.as_deref(), Some("ZeroAmount"));
    assert_eq!(height_and_nonce(&peer).await, (1, 1));

    let error = peer
        .submit_proposal(Request::new(request))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert!(error.message().contains("InvalidNonce"));
    assert_eq!(height_and_nonce(&peer).await, (1, 1));
}
