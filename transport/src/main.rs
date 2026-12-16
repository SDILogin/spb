mod bootstrap;

use std::net::SocketAddr;
use std::path::Path;

use crypto::KeyPair;
use crypto::read_private_key_from_file;
use transport::peer_service::SpbTransport;
use transport::spb::transport::v1::peer_service_server::PeerServiceServer;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listen_address: SocketAddr = read_peer_address_from_env()?;
    let bootstrap_url = read_bootstrap_peer_url_from_env()?;

    let peer_private_key: [u8; 32] = read_peer_private_key_from_env()?;
    let peer_key_pair: KeyPair = KeyPair::from_secret_bytes(&peer_private_key);
    let peer_public_key: [u8; 32] = peer_key_pair.public_key();

    let genesis_vec: Vec<u8> = read_genesis_bytes_from_env()?;
    let ledger =
        bootstrap::load_ledger(&genesis_vec, &peer_public_key, bootstrap_url.as_deref()).await?;

    let spb_transport = SpbTransport::with_ledger(ledger, peer_key_pair);

    tonic::transport::Server::builder()
        .add_service(PeerServiceServer::new(spb_transport))
        .serve(listen_address)
        .await?;

    Ok(())
}

fn read_bootstrap_peer_url_from_env() -> Result<Option<String>, std::env::VarError> {
    match std::env::var("SPB_BOOTSTRAP_PEER_ADDRESS") {
        Ok(url) => Ok(Some(url)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_peer_address_from_env() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let socket_addr: SocketAddr = std::env::var("SPB_LISTEN_ADDRESS")
        .unwrap_or_else(|_| "0.0.0.0:50051".to_string())
        .parse()?;

    Ok(socket_addr)
}

fn read_peer_private_key_from_env() -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let text: String = std::env::var("SPB_PEER_PRIVATE_KEY_FILE")?;
    let file: &Path = Path::new(&text);
    read_private_key_from_file(file)
}

fn read_genesis_bytes_from_env() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let text: String = std::env::var("SPB_GENESIS_FILE")?;
    let file: &Path = Path::new(&text);
    Ok(std::fs::read(file)?)
}
