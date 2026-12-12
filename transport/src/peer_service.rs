use data_model::spb::governance::v1::SignedGovernanceProposal;
use data_model::spb::transfer::v1::SignedTransaction;
use ledger::BlockApplyResult::ProposalFailed;
use prost::Message;
use std::sync::Arc;

use crate::spb::transport::v1::peer_service_server::PeerService;
use crate::spb::transport::v1::{
    GetAccountRequest, GetAccountResponse, GetBlocksRequest, GetBlocksResponse,
    GetGovernanceNonceRequest, GetGovernanceNonceResponse, GetHeightRequest, GetHeightResponse,
    SubmitProposalRequest, SubmitProposalResponse, SubmitTransactionRequest,
    SubmitTransactionResponse,
};
use crypto::KeyPair;
use data_model::spb::v1::SignedTransactionList;
use data_model::spb::v1::block::Content;
use data_model::spb::v1::{Block, BlockSignature, SignedBlock};
use ledger::{BlockError, Ledger};
use tokio::sync::{RwLock, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Response, Status};

pub struct SpbTransport {
    ledger: Arc<RwLock<Ledger>>,
    peer_key_pair: KeyPair,
}

impl SpbTransport {
    pub fn with_ledger(ledger: Ledger, peer_key_pair: KeyPair) -> SpbTransport {
        SpbTransport {
            ledger: Arc::new(RwLock::new(ledger)),
            peer_key_pair,
        }
    }
}

#[tonic::async_trait]
impl PeerService for SpbTransport {
    type GetBlocksStream = ReceiverStream<Result<GetBlocksResponse, Status>>;

    async fn submit_proposal(
        &self,
        request: tonic::Request<SubmitProposalRequest>,
    ) -> Result<tonic::Response<SubmitProposalResponse>, tonic::Status> {
        let mut ledger = self.ledger.write().await;
        let submit_proposal_request: SubmitProposalRequest = request.into_inner();
        let Ok(signed_governance_proposal) =
            SignedGovernanceProposal::decode(submit_proposal_request.payload.as_slice())
        else {
            return Err(tonic::Status::invalid_argument("invalid proposal bytes"));
        };
        let current_height: u64 = ledger.height();
        let previous_block_hash: [u8; 32] = ledger.last_block_hash();
        let new_block: Block = Block {
            height: current_height + 1,
            previous_block_hash: previous_block_hash.to_vec(),
            content: Some(Content::SignedGovernanceProposal(
                signed_governance_proposal,
            )),
        };

        let new_block_bytes = new_block.encode_to_vec();
        let signature: [u8; 64] = self.peer_key_pair.sign(&new_block_bytes);
        let peer_public_key: [u8; 32] = self.peer_key_pair.public_key();
        let new_block_signature = BlockSignature {
            public_key: peer_public_key.to_vec(),
            signature: signature.to_vec(),
        };
        let signed_block = SignedBlock {
            payload: new_block_bytes,
            signatures: vec![new_block_signature],
        };
        let signed_block_bytes = signed_block.encode_to_vec();
        let apply_block_result = ledger.apply_block(signed_block_bytes);

        match apply_block_result {
            Ok(ProposalFailed(error)) => {
                let error_text = format!("{error:?}");
                Ok(tonic::Response::new(SubmitProposalResponse {
                    error: Some(error_text),
                }))
            }
            Ok(_) => Ok(tonic::Response::new(SubmitProposalResponse { error: None })),
            Err(BlockError::Proposal(proposal_error)) => Err(tonic::Status::invalid_argument(
                format!("invalid proposal: {proposal_error:?}"),
            )),
            Err(block_error) => Err(tonic::Status::internal(format!(
                "the peer made an invalid block: {block_error:?}"
            ))),
        }
    }

    async fn submit_transaction(
        &self,
        request: tonic::Request<SubmitTransactionRequest>,
    ) -> Result<tonic::Response<SubmitTransactionResponse>, tonic::Status> {
        let mut ledger = self.ledger.write().await;
        let submit_transaction_request: SubmitTransactionRequest = request.into_inner();
        let peer_public_key: [u8; 32] = self.peer_key_pair.public_key();
        let current_height: u64 = ledger.height();
        let previous_block_hash: [u8; 32] = ledger.last_block_hash();
        let Ok(transaction) =
            SignedTransaction::decode(submit_transaction_request.transaction.as_slice())
        else {
            return Err(tonic::Status::invalid_argument("invalid transaction bytes"));
        };
        let new_block_transactions: SignedTransactionList = SignedTransactionList {
            transactions: vec![transaction],
        };
        let new_block: Block = Block {
            height: current_height + 1,
            previous_block_hash: previous_block_hash.to_vec(),
            content: Some(Content::SignedTransactionList(new_block_transactions)),
        };
        let new_block_bytes = new_block.encode_to_vec();
        let signature: [u8; 64] = self.peer_key_pair.sign(&new_block_bytes);
        let new_block_signature = BlockSignature {
            public_key: peer_public_key.to_vec(),
            signature: signature.to_vec(),
        };
        let signed_block = SignedBlock {
            payload: new_block_bytes,
            signatures: vec![new_block_signature],
        };
        let signed_block_bytes = signed_block.encode_to_vec();
        let apply_block_result = ledger.apply_block(signed_block_bytes);
        match apply_block_result {
            Ok(_) => Ok(tonic::Response::new(SubmitTransactionResponse {})),
            Err(BlockError::Transaction(transaction_error)) => {
                Err(tonic::Status::invalid_argument(format!(
                    "invalid transaction: {transaction_error:?}"
                )))
            }
            Err(block_error) => Err(tonic::Status::internal(format!(
                "the peer made an invalid block: {block_error:?}"
            ))),
        }
    }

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

    async fn get_account(
        &self,
        request: tonic::Request<GetAccountRequest>,
    ) -> Result<Response<GetAccountResponse>, Status> {
        let get_account_request = request.into_inner();
        let Ok(address) = <[u8; 32]>::try_from(get_account_request.address) else {
            return Err(Status::invalid_argument(
                "invalid address: the address must be 32 bytes",
            ));
        };

        let ledger = self.ledger.read().await;
        let Some(balance) = ledger.balance(&address) else {
            return Err(Status::not_found("account not found"));
        };
        let nonce = ledger.nonce(&address);
        let response = GetAccountResponse { nonce, balance };
        Ok(Response::new(response))
    }

    async fn get_governance_nonce(
        &self,
        _: tonic::Request<GetGovernanceNonceRequest>,
    ) -> Result<tonic::Response<GetGovernanceNonceResponse>, tonic::Status> {
        let nonce = self.ledger.read().await.governance_nonce();
        Ok(Response::new(GetGovernanceNonceResponse { nonce }))
    }
}
