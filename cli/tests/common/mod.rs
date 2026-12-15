use crypto::KeyPair;
use data_model::spb::v1::Genesis;
use ledger::Ledger;
use prost::Message;
use std::path::Path;
use std::process::Command;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use transport::peer_service::SpbTransport;
use transport::spb::transport::v1::peer_service_server::PeerServiceServer;

pub fn spb(dir: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(env!("CARGO_BIN_EXE_spb"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    if output.status.success() {
        Ok(String::from_utf8(output.stdout).unwrap().trim().to_owned())
    } else {
        let error = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{error}");
        Err(error)
    }
}

pub async fn start_peer(
    admin: &str,
) -> (
    String,
    tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
) {
    start_peer_with_key(admin, KeyPair::generate()).await
}

pub async fn start_peer_with_key(
    admin: &str,
    peer: KeyPair,
) -> (
    String,
    tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
) {
    let genesis = Genesis {
        admins_public_keys: vec![hex::decode(admin).unwrap()],
        peers_public_keys: vec![peer.public_key().to_vec()],
        created_at_ms: 1,
    };
    let ledger = Ledger::with_genesis(&genesis.encode_to_vec()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(
        Server::builder()
            .add_service(PeerServiceServer::new(SpbTransport::with_ledger(
                ledger, peer,
            )))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );

    (url, server)
}
