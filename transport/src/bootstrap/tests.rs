use super::*;
use crypto::KeyPair;
use data_model::spb::governance::v1::governance_proposal_payload::Kind;
use data_model::spb::governance::v1::{
    AddPeer, AdminSignature, GovernanceProposalPayload, Mint, SignedGovernanceProposal,
};
use data_model::spb::v1::Genesis;
use ledger::BlockError;
use prost::Message;
use tonic::transport::{Server, server::TcpIncoming};
use transport::peer_service::SpbTransport;
use transport::spb::transport::v1::SubmitProposalRequest;
use transport::spb::transport::v1::peer_service_server::{PeerService, PeerServiceServer};

fn genesis(peer: &KeyPair, admin: &KeyPair) -> Vec<u8> {
    Genesis {
        created_at_ms: 1,
        peers_public_keys: vec![peer.public_key().to_vec()],
        admins_public_keys: vec![admin.public_key().to_vec()],
    }
    .encode_to_vec()
}

async fn submit(peer: &SpbTransport, admin: &KeyPair, nonce: u64, kind: Kind) -> Option<String> {
    let payload = GovernanceProposalPayload {
        label: b"spb.governance.v1.GovernanceProposalPayload".to_vec(),
        created_at_ms: 2,
        sender: admin.public_key().to_vec(),
        nonce,
        kind: Some(kind),
    }
    .encode_to_vec();
    let vote = AdminSignature {
        public_key: admin.public_key().to_vec(),
        signature: admin.sign(&payload).to_vec(),
    };
    let proposal = SignedGovernanceProposal {
        payload,
        signatures: vec![vote],
    };
    peer.submit_proposal(tonic::Request::new(SubmitProposalRequest {
        payload: proposal.encode_to_vec(),
    }))
    .await
    .unwrap()
    .into_inner()
    .error
}

#[tokio::test]
async fn first_peer_starts_from_genesis_without_a_bootstrap_url() {
    let peer = KeyPair::generate();
    let genesis = genesis(&peer, &KeyPair::generate());
    let ledger = load_ledger(&genesis, &peer.public_key(), None)
        .await
        .unwrap();
    assert_eq!(ledger.height(), 0);
    assert!(
        load_ledger(&genesis, &KeyPair::generate().public_key(), None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn joining_peer_replays_failed_changes_before_checking_membership() {
    let first = KeyPair::generate();
    let second = KeyPair::generate();
    let admin = KeyPair::generate();
    let genesis = genesis(&first, &admin);
    let peer = SpbTransport::with_ledger(Ledger::with_genesis(&genesis).unwrap(), first);
    let mint = |amount| {
        Kind::Mint(Mint {
            recipient: admin.public_key().to_vec(),
            amount,
        })
    };
    assert_eq!(
        submit(&peer, &admin, 1, mint(0)).await.as_deref(),
        Some("ZeroAmount")
    );
    assert_eq!(submit(&peer, &admin, 2, mint(25)).await, None);
    let add = Kind::AddPeer(AddPeer {
        peer_public_key: second.public_key().to_vec(),
    });
    assert_eq!(submit(&peer, &admin, 3, add).await, None);

    let incoming = TcpIncoming::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let url = format!("http://{}", incoming.local_addr().unwrap());
    let server = tokio::spawn(
        Server::builder()
            .add_service(PeerServiceServer::new(peer))
            .serve_with_incoming(incoming),
    );

    let mut ledger = load_ledger(&genesis, &second.public_key(), Some(&url))
        .await
        .unwrap();
    assert_eq!(ledger.height(), 3);
    assert_eq!(ledger.governance_nonce(), 3);
    assert_eq!(ledger.balance(&admin.public_key()), Some(25));
    assert!(ledger.has_peer(&second.public_key()));

    let last_hash = ledger.last_block_hash();
    sync_from_peer(&mut ledger, &url).await.unwrap();
    assert_eq!(ledger.last_block_hash(), last_hash);

    let mut partial = Ledger::with_genesis(&genesis).unwrap();
    partial.apply_block(ledger.block_at(1).unwrap()).unwrap();
    sync_from_peer(&mut partial, &url).await.unwrap();
    assert_eq!(partial.last_block_hash(), last_hash);
    assert_eq!(partial.balance(&admin.public_key()), Some(25));

    let unknown = KeyPair::generate().public_key();
    let error = load_ledger(&genesis, &unknown, Some(&url))
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("current peer list"));

    let mut different = Genesis::decode(genesis.as_slice()).unwrap();
    different.created_at_ms += 1;
    let error = load_ledger(&different.encode_to_vec(), &second.public_key(), Some(&url))
        .await
        .err()
        .unwrap();
    assert_eq!(
        error.downcast_ref::<BlockError>(),
        Some(&BlockError::InvalidPreviousHash)
    );
    server.abort();
}

#[tokio::test]
async fn malformed_block_stops_bootstrap() {
    let mut ledger =
        Ledger::with_genesis(&genesis(&KeyPair::generate(), &KeyPair::generate())).unwrap();
    let blocks = tokio_stream::iter([Ok(GetBlocksResponse { block: vec![0xff] })]);
    let error = apply_blocks(&mut ledger, blocks, 1).await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<BlockError>(),
        Some(&BlockError::InvalidFormat)
    );
    assert_eq!(ledger.height(), 0);
}

#[tokio::test]
async fn interrupted_stream_preserves_the_rpc_error() {
    let mut ledger =
        Ledger::with_genesis(&genesis(&KeyPair::generate(), &KeyPair::generate())).unwrap();
    let blocks = tokio_stream::iter([Err(tonic::Status::unavailable("connection lost"))]);
    let error = apply_blocks(&mut ledger, blocks, 1).await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<tonic::Status>().unwrap().code(),
        tonic::Code::Unavailable
    );
}

#[tokio::test]
async fn clean_end_before_the_advertised_height_is_an_error() {
    let mut ledger =
        Ledger::with_genesis(&genesis(&KeyPair::generate(), &KeyPair::generate())).unwrap();
    let error = apply_blocks(&mut ledger, tokio_stream::empty(), 2)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("expected at least height 2, reached 0")
    );
}
