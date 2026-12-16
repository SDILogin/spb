use std::error::Error;

use ledger::{BlockApplyResult, Ledger};
use tokio_stream::{Stream, StreamExt};
use transport::spb::transport::v1::peer_service_client::PeerServiceClient;
use transport::spb::transport::v1::{GetBlocksRequest, GetBlocksResponse, GetHeightRequest};

pub(super) async fn load_ledger(
    genesis: &[u8],
    public_key: &[u8; 32],
    bootstrap_url: Option<&str>,
) -> Result<Ledger, Box<dyn Error>> {
    let mut ledger =
        Ledger::with_genesis(genesis).map_err(|error| format!("invalid genesis: {error:?}"))?;
    if let Some(url) = bootstrap_url {
        sync_from_peer(&mut ledger, url).await?;
    }

    // A governance proposal can add or remove this peer after genesis.
    if !ledger.has_peer(public_key) {
        return Err("the local peer's public key is not in the current peer list".into());
    }
    Ok(ledger)
}

async fn sync_from_peer(ledger: &mut Ledger, url: &str) -> Result<(), Box<dyn Error>> {
    let mut client = PeerServiceClient::connect(url.to_owned())
        .await
        .map_err(|error| format!("cannot connect to bootstrap peer {url}: {error}"))?;

    loop {
        let target = client
            .get_height(GetHeightRequest {})
            .await?
            .into_inner()
            .height;
        let height = ledger.height();
        if height >= target {
            println!("Bootstrap completed at height {height}");
            return Ok(());
        }

        // The peer may have added blocks since the previous stream ended.
        let blocks = client
            .get_blocks(GetBlocksRequest { height })
            .await?
            .into_inner();
        apply_blocks(ledger, blocks, target).await?;
    }
}

async fn apply_blocks(
    ledger: &mut Ledger,
    mut blocks: impl Stream<Item = Result<GetBlocksResponse, tonic::Status>> + Unpin,
    target: u64,
) -> Result<(), Box<dyn Error>> {
    while let Some(response) = blocks.next().await {
        let block = response?.block;
        let height = ledger.height() + 1;
        let result = ledger.apply_block(block).inspect_err(|error| {
            eprintln!("Failed to apply block at height {height}: {error}");
        })?;
        if let BlockApplyResult::ProposalFailed(error) = result {
            // Failed changes still consume a governance nonce and occupy a block.
            println!("Applied block at height {height} with a failed proposal: {error}");
        }
    }

    if ledger.height() < target {
        return Err(format!(
            "incomplete bootstrap: expected at least height {target}, reached {}",
            ledger.height()
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
