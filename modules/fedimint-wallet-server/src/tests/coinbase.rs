use std::sync::Arc;
use std::time::Duration;

use bitcoin::hashes::Hash;
use bitcoin::{Amount, Block, BlockHash, Network, Transaction};
use fedimint_core::db::Database;
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::envs::BitcoinRpcConfig;
use fedimint_core::module::{ApiEndpointContext, ApiRequestErased};
use fedimint_core::task::TaskGroup;
use fedimint_core::util::SafeUrl;
use fedimint_core::{ChainId, Feerate, InPoint, OutPoint, PeerId, TransactionId};
use fedimint_server_core::bitcoin_rpc::{IServerBitcoinRpc, ServerBitcoinRpcMonitor};
use fedimint_server_core::{ConfigGenModuleArgs, ServerModule, ServerModuleInit};
use fedimint_wallet_common::config::WalletConfig;
use fedimint_wallet_common::endpoint_constants::{
    PEG_OUT_FEES_ENDPOINT, WALLET_SUMMARY_ENDPOINT, WALLET_SUMMARY_WITH_MATURITY_ENDPOINT,
};
use fedimint_wallet_common::tweakable::Tweakable;
use fedimint_wallet_common::{
    COINBASE_MATURITY_MODULE_CONSENSUS_VERSION, PegOutFees, WalletConsensusItem, WalletInput,
    WalletInputV1, WalletOutput, WalletOutputError, WalletSummary,
};

use crate::{ModuleConsensusVersion, Wallet, WalletInit};

/// A fixed chain lets each block-count vote drive the production scanner
/// without depending on a live node or racing a miner.
#[derive(Debug)]
struct Chain(Vec<Block>);

#[async_trait::async_trait]
impl IServerBitcoinRpc for Chain {
    fn get_bitcoin_rpc_config(&self) -> BitcoinRpcConfig {
        BitcoinRpcConfig {
            kind: "mock".into(),
            url: self.get_url(),
        }
    }
    fn get_url(&self) -> SafeUrl {
        "http://mock".parse().unwrap()
    }
    async fn get_block_count(&self) -> anyhow::Result<u64> {
        Ok(self.0.len() as u64)
    }
    async fn get_block_hash(&self, height: u64) -> anyhow::Result<BlockHash> {
        Ok(self.0[usize::try_from(height)?].block_hash())
    }
    async fn get_block(&self, hash: &BlockHash) -> anyhow::Result<Block> {
        Ok(self
            .0
            .iter()
            .find(|b| b.block_hash() == *hash)
            .unwrap()
            .clone())
    }
    async fn get_feerate(&self) -> anyhow::Result<Option<Feerate>> {
        Ok(None)
    }
    async fn submit_transaction(&self, _: Transaction) -> anyhow::Result<()> {
        unreachable!("no broadcaster in fixture")
    }
    async fn get_sync_progress(&self) -> anyhow::Result<Option<f64>> {
        Ok(Some(1.0))
    }
    async fn get_chain_id(&self) -> anyhow::Result<ChainId> {
        Ok(ChainId(self.0[1].block_hash()))
    }
}

async fn query(wallet: &Wallet, path: &str, params: impl serde::Serialize) -> serde_json::Value {
    let endpoint = wallet
        .api_endpoints()
        .into_iter()
        .find(|ep| ep.path == path)
        .unwrap();
    (endpoint.handler)(
        wallet,
        ApiEndpointContext::new(wallet.db.clone(), false),
        ApiRequestErased::new(params),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn sync_and_peg_out_across_coinbase_maturity_activation() {
    let network = Network::Regtest;
    let peer = PeerId::from(0);
    let cfg: WalletConfig = WalletInit.trusted_dealer_gen(
        &[peer],
        &ConfigGenModuleArgs {
            network,
            disable_base_fees: false,
        },
    )[&peer]
        .to_typed()
        .unwrap();
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let tweak = cfg.private.peg_in_key.public_key(&secp);
    let recipient = cfg
        .consensus
        .peg_in_descriptor
        .tweak(&tweak, &secp)
        .address(network)
        .unwrap();
    let reward = Amount::from_sat(100_000);
    let mut blocks = vec![bitcoin::constants::genesis_block(network)];
    for height in 1..=102 {
        let mut block = blocks[0].clone();
        block.header.prev_blockhash = blocks.last().unwrap().block_hash();
        block.txdata[0].input[0].script_sig = bitcoin::script::Builder::new()
            .push_int(height)
            .into_script();
        if height <= 2 {
            block.txdata[0].output[0] = bitcoin::TxOut {
                value: reward,
                script_pubkey: recipient.script_pubkey(),
            };
        }
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        blocks.push(block);
    }
    let claims = [1, 2].map(|i| {
        let tx = &blocks[i].txdata[0];
        WalletInputV1 {
            outpoint: bitcoin::OutPoint {
                txid: tx.compute_txid(),
                vout: 0,
            },
            tweak_key: tweak,
            tx_out: tx.output[0].clone(),
        }
    });
    let tasks = TaskGroup::new();
    let btc_rpc =
        ServerBitcoinRpcMonitor::new(Chain(blocks).into_dyn(), Duration::from_secs(60), &tasks);
    btc_rpc
        .subscribe_status()
        .wait_for(Option::is_some)
        .await
        .unwrap();
    let db = Database::new(MemDatabase::new(), Default::default());
    let wallet = Wallet {
        cfg,
        db: db.clone(),
        secp,
        btc_rpc,
        our_peer_id: peer,
        broadcast_pending: Arc::default(),
        task_group: tasks.clone(),
        peer_supported_consensus_version: tokio::sync::watch::channel(None).1,
    };
    let mut setup = db.begin_transaction().await;
    let mut dbtx = setup.to_ref_nc();
    let txid = TransactionId::from_byte_array([1; 32]);
    for item in [
        WalletConsensusItem::BlockCount(1),
        WalletConsensusItem::ModuleConsensusVersion(ModuleConsensusVersion::new(2, 3)),
        WalletConsensusItem::BlockCount(2),
        WalletConsensusItem::ModuleConsensusVersion(COINBASE_MATURITY_MODULE_CONSENSUS_VERSION),
        WalletConsensusItem::BlockCount(3),
    ] {
        wallet
            .process_consensus_item(&mut dbtx, item, peer)
            .await
            .unwrap();
    }
    // Claim both after activation: eligibility follows the scan, not claim time.
    for (idx, claim) in claims.iter().enumerate() {
        wallet
            .process_input(
                &mut dbtx,
                &WalletInput::V1(claim.clone()),
                InPoint {
                    txid,
                    in_idx: idx as u64,
                },
            )
            .await
            .unwrap();
    }
    drop(dbtx);
    setup.commit_tx().await;
    let legacy = query(&wallet, WALLET_SUMMARY_ENDPOINT, ()).await;
    assert!(legacy.get("immature_coinbase_utxos").is_none());
    let legacy: WalletSummary = serde_json::from_value(legacy).unwrap();
    assert_eq!(legacy.total_spendable_balance(), reward + reward);
    let summary: WalletSummary =
        serde_json::from_value(query(&wallet, WALLET_SUMMARY_WITH_MATURITY_ENDPOINT, ()).await)
            .unwrap();
    assert_eq!(summary.total_owned_balance(), reward + reward);
    assert_eq!(summary.total_spendable_balance(), reward);
    assert_eq!(summary.spendable_utxos[0].outpoint, claims[0].outpoint);
    assert_eq!(
        summary.immature_coinbase_utxos[0].outpoint,
        claims[1].outpoint
    );
    let amount = Amount::from_sat(10_000);
    let fees: PegOutFees = serde_json::from_value(
        query(
            &wallet,
            PEG_OUT_FEES_ENDPOINT,
            (&recipient, amount.to_sat()),
        )
        .await,
    )
    .unwrap();
    let mut dbtx = db.begin_transaction_nc().await;
    let output = WalletOutput::new_v0_peg_out(recipient, amount, fees);
    wallet
        .process_output(&mut dbtx, &output, OutPoint { txid, out_idx: 0 })
        .await
        .unwrap();
    // Height 2 matures for the next block at scanned height 91 (tip >= 101).
    wallet
        .process_consensus_item(&mut dbtx, WalletConsensusItem::BlockCount(91), peer)
        .await
        .unwrap();
    let before = wallet.get_wallet_summary(&mut dbtx).await;
    assert_eq!(before.total_spendable_balance(), Amount::ZERO);
    assert_eq!(before.total_immature_coinbase_balance(), reward);
    assert_eq!(
        wallet
            .process_output(&mut dbtx, &output, OutPoint { txid, out_idx: 1 })
            .await
            .unwrap_err(),
        WalletOutputError::NotEnoughSpendableUTXO
    );
    wallet
        .process_consensus_item(&mut dbtx, WalletConsensusItem::BlockCount(92), peer)
        .await
        .unwrap();
    let after = wallet.get_wallet_summary(&mut dbtx).await;
    assert_eq!(before.total_owned_balance(), after.total_owned_balance());
    assert_eq!(after.total_spendable_balance(), reward);
    assert!(after.immature_coinbase_utxos.is_empty());
    wallet
        .process_output(&mut dbtx, &output, OutPoint { txid, out_idx: 1 })
        .await
        .unwrap();
    tasks.shutdown_join_all(None).await.unwrap();
}
