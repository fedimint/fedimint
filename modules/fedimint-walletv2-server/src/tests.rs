use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bitcoin::hashes::Hash;
use bitcoin::{Block, BlockHash, Network, Transaction};
use fedimint_core::db::Database;
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::envs::BitcoinRpcConfig;
use fedimint_core::module::registry::ModuleRegistry;
use fedimint_core::task::TaskGroup;
use fedimint_core::util::SafeUrl;
use fedimint_core::{ChainId, Feerate, PeerId};
use fedimint_server_core::bitcoin_rpc::{IServerBitcoinRpc, ServerBitcoinRpcMonitor};
use fedimint_server_core::{ConfigGenModuleArgs, ServerModule, ServerModuleInit};
use fedimint_walletv2_common::WalletConsensusItem;

use super::{Wallet, WalletInit, feerate_proposal};

#[test]
fn feerate_is_only_proposed_while_it_differs_from_the_recorded_vote() {
    // nothing recorded yet, so we propose our vote
    assert_eq!(
        feerate_proposal(None, Some(2000)),
        Some(WalletConsensusItem::Feerate(Some(2000)))
    );

    // once it is recorded we stay silent while the source is unchanged
    assert_eq!(feerate_proposal(Some(Some(2000)), Some(2000)), None);

    // a changed fee rate is proposed again
    assert_eq!(
        feerate_proposal(Some(Some(2000)), Some(3000)),
        Some(WalletConsensusItem::Feerate(Some(3000)))
    );

    // losing the source retracts the recorded vote
    assert_eq!(
        feerate_proposal(Some(Some(2000)), None),
        Some(WalletConsensusItem::Feerate(None))
    );

    // once the retraction is recorded we stay silent again, which tells a
    // recorded retraction apart from a vote that was never recorded
    assert_eq!(feerate_proposal(Some(None), None), None);
    assert_eq!(
        feerate_proposal(None, None),
        Some(WalletConsensusItem::Feerate(None))
    );
}

/// A Bitcoin backend that can be disconnected. It reports regtest, for which
/// the status monitor uses a fixed fee rate of 1000 sat/kvB.
#[derive(Debug)]
struct FeeSource {
    connected: Arc<AtomicBool>,
}

impl FeeSource {
    fn ensure_connected(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.connected.load(Ordering::SeqCst), "Disconnected");

        Ok(())
    }
}

#[async_trait::async_trait]
impl IServerBitcoinRpc for FeeSource {
    fn get_bitcoin_rpc_config(&self) -> BitcoinRpcConfig {
        BitcoinRpcConfig {
            kind: "test".to_string(),
            url: self.get_url(),
        }
    }

    fn get_url(&self) -> SafeUrl {
        SafeUrl::parse("http://test").expect("valid URL")
    }

    async fn get_block_count(&self) -> anyhow::Result<u64> {
        self.ensure_connected()?;

        Ok(1000)
    }

    async fn get_block_hash(&self, _height: u64) -> anyhow::Result<BlockHash> {
        anyhow::bail!("Not needed by the test")
    }

    async fn get_block(&self, _block_hash: &BlockHash) -> anyhow::Result<Block> {
        anyhow::bail!("Not needed by the test")
    }

    async fn get_feerate(&self) -> anyhow::Result<Option<Feerate>> {
        anyhow::bail!("Not called on regtest")
    }

    async fn submit_transaction(&self, _transaction: Transaction) -> anyhow::Result<()> {
        Ok(())
    }

    async fn get_sync_progress(&self) -> anyhow::Result<Option<f64>> {
        self.ensure_connected()?;

        Ok(None)
    }

    async fn get_chain_id(&self) -> anyhow::Result<ChainId> {
        self.ensure_connected()?;

        // an unknown chain id is treated as regtest
        Ok(ChainId(BlockHash::from_byte_array([1; 32])))
    }
}

async fn feerate_proposals(wallet: &Wallet, db: &Database) -> Vec<WalletConsensusItem> {
    let mut dbtx = db.begin_transaction_nc().await;

    wallet
        .consensus_proposal(&mut dbtx)
        .await
        .into_iter()
        .filter(|item| matches!(item, WalletConsensusItem::Feerate(..)))
        .collect()
}

async fn apply(wallet: &Wallet, db: &Database, items: Vec<WalletConsensusItem>, peer: PeerId) {
    let mut dbtx = db.begin_transaction().await;

    for item in items {
        wallet
            .process_consensus_item(&mut dbtx.to_ref_nc(), item, peer)
            .await
            .expect("Proposed items are accepted");
    }

    dbtx.commit_tx().await;
}

async fn wait_for_status(monitor: &ServerBitcoinRpcMonitor, connected: bool) {
    let mut status = monitor.subscribe_status();

    status
        .wait_for(|status| status.is_some() == connected)
        .await
        .expect("Monitor is running");
}

/// The proposals of the module itself are silent for a fee rate vote that is
/// already recorded, including a recorded retraction.
#[tokio::test]
async fn wallet_proposes_fee_rate_votes_only_until_they_are_recorded() {
    let peers = (0..4).map(PeerId::from).collect::<Vec<_>>();
    let args = ConfigGenModuleArgs {
        network: Network::Regtest,
        disable_base_fees: false,
    };
    let cfg = ServerModuleInit::trusted_dealer_gen(&WalletInit, &peers, &args)
        .remove(&PeerId::from(0))
        .expect("Config for our peer")
        .to_typed()
        .expect("Config was just generated");

    let connected = Arc::new(AtomicBool::new(true));
    let task_group = TaskGroup::new();
    let monitor = ServerBitcoinRpcMonitor::new(
        FeeSource {
            connected: connected.clone(),
        }
        .into_dyn(),
        Duration::from_millis(10),
        &task_group,
    );
    let db = Database::new(MemDatabase::new(), ModuleRegistry::default());
    let wallet = Wallet::new(cfg, PeerId::from(0), &db, &task_group, monitor.clone());

    wait_for_status(&monitor, true).await;

    let proposals = feerate_proposals(&wallet, &db).await;

    assert_eq!(proposals, vec![WalletConsensusItem::Feerate(Some(1000))]);

    apply(&wallet, &db, proposals, PeerId::from(0)).await;

    // the source is unchanged and our vote is recorded
    assert_eq!(feerate_proposals(&wallet, &db).await, vec![]);

    connected.store(false, Ordering::SeqCst);

    wait_for_status(&monitor, false).await;

    let proposals = feerate_proposals(&wallet, &db).await;

    assert_eq!(proposals, vec![WalletConsensusItem::Feerate(None)]);

    apply(&wallet, &db, proposals, PeerId::from(0)).await;

    // the retraction is recorded, so we stay silent while disconnected
    assert_eq!(feerate_proposals(&wallet, &db).await, vec![]);

    task_group
        .shutdown_join_all(None)
        .await
        .expect("Tasks shut down");
}
