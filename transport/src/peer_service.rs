use crate::spb::transport::v1::peer_service_server::PeerService;
use crate::spb::transport::v1::{GetHeightRequest, GetHeightResponse};
use ledger::Ledger;

pub struct SpbTransport {
    ledger: Ledger,
}

impl SpbTransport {
    pub fn with_ledger(ledger: Ledger) -> SpbTransport {
        SpbTransport { ledger }
    }
}

#[tonic::async_trait]
impl PeerService for SpbTransport {
    async fn get_height(
        &self,
        _: tonic::Request<GetHeightRequest>,
    ) -> Result<tonic::Response<GetHeightResponse>, tonic::Status> {
        let current_ledger_height = self.ledger.height();
        let body = GetHeightResponse {
            height: current_ledger_height,
        };
        Ok(tonic::Response::new(body))
    }
}
