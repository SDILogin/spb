use std::sync::Arc;

use crate::spb::transport::v1::peer_service_server::PeerService;
use crate::spb::transport::v1::{
    GetBlocksRequest, GetBlocksResponse, GetHeightRequest, GetHeightResponse,
};
use ledger::Ledger;
use tokio::sync::{RwLock, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Response, Status};

pub struct SpbTransport {
    ledger: Arc<RwLock<Ledger>>,
}

impl SpbTransport {
    pub fn with_ledger(ledger: Ledger) -> SpbTransport {
        SpbTransport {
            ledger: Arc::new(RwLock::new(ledger)),
        }
    }
}

#[tonic::async_trait]
impl PeerService for SpbTransport {
    type GetBlocksStream = ReceiverStream<Result<GetBlocksResponse, Status>>;

    async fn get_height(
        &self,
        _: tonic::Request<GetHeightRequest>,
    ) -> Result<tonic::Response<GetHeightResponse>, tonic::Status> {
        let current_ledger_height = self.ledger.read().await.height();
        let body = GetHeightResponse {
            height: current_ledger_height,
        };
        Ok(tonic::Response::new(body))
    }

    async fn get_blocks(
        &self,
        request: tonic::Request<GetBlocksRequest>,
    ) -> Result<Response<Self::GetBlocksStream>, Status> {
        let request_body: GetBlocksRequest = request.into_inner();
        let mut i = request_body.height.saturating_add(1);
        let (tx, rx) = mpsc::channel(32);
        let ledger = Arc::clone(&self.ledger);
        tokio::spawn(async move {
            loop {
                let block = ledger.read().await.block_at(i);
                let Some(block) = block else {
                    break;
                };
                let get_block_response = GetBlocksResponse { block };
                let is_err = tx.send(Ok(get_block_response)).await.is_err();
                if is_err {
                    break;
                };

                i += 1;
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}
