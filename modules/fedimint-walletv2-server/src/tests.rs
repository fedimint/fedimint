use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bitcoin::hashes::Hash;
use bitcoin::{Block, BlockHash, Network, Transaction, Txid};
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{Database, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::envs::BitcoinRpcConfig;
use fedimint_core::module::registry::ModuleRegistry;
use fedimint_core::task::TaskGroup;
use fedimint_core::util::SafeUrl;
use fedimint_core::{ChainId, Feerate, PeerId};
use fedimint_server_core::bitcoin_rpc::{IServerBitcoinRpc, ServerBitcoinRpcMonitor};
use fedimint_server_core::{ConfigGenModuleArgs, ServerModule, ServerModuleInit};
use fedimint_walletv2_common::WalletConsensusItem;

use super::{
    FEERATE_FLOOR_FLAT_STACK, FederationTx, FeeRateVoteKey, UnsignedTxKey, Wallet, WalletInit,
    feerate_proposal,
};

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

/// A wallet with four peers and a recorded consensus feerate, ready to answer
/// fee queries. Returns the wallet, its database, the task group and the vbytes
/// of a send transaction.
async fn wallet_with_feerate(feerate: u64) -> (Wallet, Database, TaskGroup, u64) {
    let peers = (0..4).map(PeerId::from).collect::<Vec<_>>();
    let args = ConfigGenModuleArgs {
        network: Network::Regtest,
        disable_base_fees: false,
    };
    let cfg: fedimint_walletv2_common::config::WalletConfig =
        ServerModuleInit::trusted_dealer_gen(&WalletInit, &peers, &args)
            .remove(&PeerId::from(0))
            .expect("Config for our peer")
            .to_typed()
            .expect("Config was just generated");

    let send_vbytes = cfg.consensus.send_tx_vbytes;

    let connected = Arc::new(AtomicBool::new(true));
    let task_group = TaskGroup::new();
    let monitor = ServerBitcoinRpcMonitor::new(
        FeeSource { connected }.into_dyn(),
        Duration::from_millis(10),
        &task_group,
    );
    let db = Database::new(MemDatabase::new(), ModuleRegistry::default());
    let wallet = Wallet::new(cfg, PeerId::from(0), &db, &task_group, monitor);

    let mut dbtx = db.begin_transaction().await;

    for peer in &peers {
        dbtx.insert_new_entry(&FeeRateVoteKey(*peer), &Some(feerate))
            .await;
    }

    dbtx.commit_tx().await;

    (wallet, db, task_group, send_vbytes)
}

/// Records a pending federation transaction of `vbytes` that paid `fee`, as a
/// peg-out or claim that has been ordered by consensus but not confirmed yet.
async fn add_pending_tx(db: &Database, index: u8, vbytes: u64, fee: bitcoin::Amount) {
    let tx = Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![],
        output: vec![],
    };

    let mut dbtx = db.begin_transaction().await;

    dbtx.insert_new_entry(
        &UnsignedTxKey(Txid::from_byte_array([index; 32])),
        &FederationTx {
            tx,
            spent_tx_outs: vec![],
            vbytes,
            fee,
        },
    )
    .await;

    dbtx.commit_tx().await;
}

async fn send_fee(wallet: &Wallet, db: &Database) -> bitcoin::Amount {
    let mut dbtx = db.begin_transaction_nc().await;

    wallet
        .send_fee(&mut dbtx)
        .await
        .expect("Consensus feerate is recorded")
}

/// A fee quote stays valid for the sends that reach consensus ahead of it as
/// long as they fit in the floor's flat region.
///
/// This is the race from issue #9704: a client reads `send_fee` and submits an
/// output carrying that fee, while other users' sends land first and grow the
/// pending stack. Before the flat region, the fourth transaction of a stack at
/// the 1 sat/vB vote floor was required to pay `feerate_base << 3` (2 sat/vB)
/// and was rejected with `InsufficientTotalFee`; the quote for the first four
/// transactions now stays the same.
#[tokio::test]
async fn fee_quote_stays_valid_for_a_short_pending_stack() {
    let (wallet, db, task_group, send_vbytes) = wallet_with_feerate(1000).await;

    let quote = send_fee(&wallet, &db).await;

    // At the 1 sat/vB vote floor the quote is the send transaction's size.
    assert_eq!(quote, bitcoin::Amount::from_sat(send_vbytes));

    // Three other transactions can land ahead of this one and the quote still
    // covers the stack: the fourth transaction is the last one inside the flat
    // region.
    for pending in 0..u8::try_from(FEERATE_FLOOR_FLAT_STACK - 1).expect("Flat stack fits in u8") {
        add_pending_tx(&db, pending, send_vbytes, quote).await;

        assert_eq!(
            send_fee(&wallet, &db).await,
            quote,
            "fee required with {} pending transactions",
            pending + 1
        );
    }

    task_group
        .shutdown_join_all(None)
        .await
        .expect("Tasks shut down");
}

/// Past the flat region the feerate floor doubles with every pending
/// transaction, so a stack cannot be extended at the same fee forever.
#[tokio::test]
async fn fee_floor_doubles_past_the_flat_stack() {
    let (wallet, db, task_group, send_vbytes) = wallet_with_feerate(1000).await;

    let feerate_base = wallet.cfg.consensus.feerate_base;
    let quote = send_fee(&wallet, &db).await;

    // The floor overtakes the 1 sat/vB consensus feerate once the stack is
    // `FEERATE_FLOOR_FLAT_STACK + 3` transactions long, i.e. with six pending
    // transactions before the new one.
    let flat_stack = u64::try_from(FEERATE_FLOOR_FLAT_STACK).expect("Flat stack fits in u64");
    let floor_depth = 3u32;
    let pending_num = flat_stack - 1 + u64::from(floor_depth);
    let floor = feerate_base << floor_depth;
    assert!(floor > 1000, "The floor must overtake the vote floor");

    for index in 0..pending_num {
        add_pending_tx(
            &db,
            u8::try_from(index).expect("Pending count fits in u8"),
            send_vbytes,
            quote,
        )
        .await;
    }

    let tx_fee = send_vbytes * floor / 1000;
    let stack_vbytes = (pending_num + 1) * send_vbytes;
    let stack_fee = stack_vbytes * floor / 1000 - pending_num * quote.to_sat();

    assert_eq!(
        send_fee(&wallet, &db).await,
        bitcoin::Amount::from_sat(tx_fee.max(stack_fee))
    );
    assert!(send_fee(&wallet, &db).await > quote);

    task_group
        .shutdown_join_all(None)
        .await
        .expect("Tasks shut down");
}
