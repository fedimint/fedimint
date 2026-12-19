#[cfg(test)]
mod tests;

use anyhow::anyhow;
use bitcoin::{BlockHash, Transaction, Txid};
use bitcoincore_rpc::Error::JsonRpc;
use bitcoincore_rpc::bitcoincore_rpc_json::EstimateMode;
use bitcoincore_rpc::jsonrpc::Error::Rpc;
use bitcoincore_rpc::{Client, RpcApi};
use fedimint_core::envs::BitcoinRpcConfig;
use fedimint_core::runtime::block_in_place;
use fedimint_core::util::SafeUrl;
use fedimint_core::{ChainId, Feerate};
use fedimint_logging::LOG_SERVER;
use fedimint_server_core::bitcoin_rpc::IServerBitcoinRpc;
use jsonrpc::minreq_http::MinreqHttpTransport;
use tracing::info;

#[derive(Debug)]
pub struct BitcoindClient {
    client: Client,
    url: SafeUrl,
}

impl BitcoindClient {
    pub fn new(username: String, password: String, url: &SafeUrl) -> anyhow::Result<Self> {
        let url = url
            .without_auth()
            .map_err(|()| anyhow!("Failed to strip auth from Bitcoin Rpc Url"))?;

        info!(
            target: LOG_SERVER,
            %url,
            "Initializing bitcoin bitcoind backend"
        );

        // The default transport of `Client::new` rejects chunked responses, which
        // HTTP/1.1 servers such as libbitcoin-server send
        let transport = MinreqHttpTransport::builder()
            .url(url.as_str())?
            .basic_auth(username, Some(password))
            .build();

        Ok(Self {
            client: Client::from_jsonrpc(jsonrpc::Client::with_transport(transport)),
            url,
        })
    }
}

#[async_trait::async_trait]
impl IServerBitcoinRpc for BitcoindClient {
    fn get_bitcoin_rpc_config(&self) -> BitcoinRpcConfig {
        BitcoinRpcConfig {
            kind: "bitcoind".to_string(),
            url: self.url.clone(),
        }
    }

    fn get_url(&self) -> SafeUrl {
        self.url.clone()
    }

    async fn get_block_count(&self) -> anyhow::Result<u64> {
        // The RPC function is confusingly named and actually returns the block height
        block_in_place(|| self.client.get_block_count())
            .map(|height| height + 1)
            .map_err(anyhow::Error::from)
    }

    async fn get_block_count_and_initial_block_download(&self) -> anyhow::Result<(u64, bool)> {
        let info = block_in_place(|| self.client.get_blockchain_info())?;
        Ok((info.blocks + 1, info.initial_block_download))
    }

    async fn get_block_hash(&self, height: u64) -> anyhow::Result<BlockHash> {
        block_in_place(|| self.client.get_block_hash(height)).map_err(anyhow::Error::from)
    }

    async fn get_block(&self, hash: &BlockHash) -> anyhow::Result<bitcoin::Block> {
        block_in_place(|| self.client.get_block(hash)).map_err(anyhow::Error::from)
    }

    async fn get_feerate(&self) -> anyhow::Result<Option<Feerate>> {
        let feerate = block_in_place(|| {
            self.client
                .estimate_smart_fee(1, Some(EstimateMode::Conservative))
        })?
        .fee_rate
        .map(|per_kb| Feerate {
            sats_per_kvb: per_kb.to_sat(),
        });

        Ok(feerate)
    }

    async fn submit_transaction(&self, transaction: Transaction) -> anyhow::Result<()> {
        match block_in_place(|| self.client.send_raw_transaction(&transaction)) {
            // Bitcoin core's RPC will return error code -27 if a transaction is already in a block.
            // This is considered a success case, so we don't surface it as an error.
            //
            // https://github.com/bitcoin/bitcoin/blob/daa56f7f665183bcce3df146f143be37f33c123e/src/rpc/protocol.h#L48
            Err(JsonRpc(Rpc(e))) if e.code == -27 => Ok(()),
            Err(e) => Err(e.into()),
            Ok(_) => Ok(()),
        }
    }

    async fn get_sync_progress(&self) -> anyhow::Result<Option<f64>> {
        Ok(Some(
            block_in_place(|| self.client.get_blockchain_info())?.verification_progress,
        ))
    }

    async fn get_mempool_txids(&self) -> anyhow::Result<Option<Vec<Txid>>> {
        block_in_place(|| self.client.get_raw_mempool())
            .map(Some)
            .map_err(anyhow::Error::from)
    }

    async fn get_mempool_tx(&self, txid: &Txid) -> anyhow::Result<Option<Transaction>> {
        // Bitcoin Core resolves the mempool before the block index, so this
        // works without `txindex`. Error code -5 is the node saying it has no
        // such transaction, which for a mempool read is an ordinary outcome:
        // the transaction was mined or evicted since it was listed.
        match block_in_place(|| self.client.get_raw_transaction(txid, None)) {
            Ok(tx) => Ok(Some(tx)),
            Err(JsonRpc(Rpc(e))) if e.code == -5 => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn get_chain_id(&self) -> anyhow::Result<ChainId> {
        self.get_block_hash(1).await.map(ChainId::new)
    }
}
