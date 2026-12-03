use std::net::SocketAddr;

use crypto::KeyPair;
use data_model::spb::v1::Genesis;
use ledger::Ledger;
use prost::Message;
use transport::peer_service::SpbTransport;
use transport::spb::transport::v1::peer_service_server::PeerServiceServer;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let address: SocketAddr = std::env::var("SPB_LISTEN_ADDRESS")
        .unwrap_or_else(|_| "0.0.0.0:50051".to_string())
        .parse()?;

    let peer_pub_key = KeyPair::generate().public_key().to_vec();
    let demo_genesis = Genesis {
        created_at_ms: 0,
        admins_public_keys: vec![],
        peers_public_keys: vec![peer_pub_key],
    };
    let genesis_vec = demo_genesis.encode_to_vec();
    let genesis_bytes = genesis_vec.as_slice();
    let ledger = Ledger::with_genesis(genesis_bytes).unwrap();
    let spb_transport = SpbTransport::with_ledger(ledger);

    tonic::transport::Server::builder()
        .add_service(PeerServiceServer::new(spb_transport))
        .serve(address)
        .await?;

    Ok(())
}
