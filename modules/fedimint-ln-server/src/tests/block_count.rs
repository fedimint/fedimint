use fedimint_core::NumPeers;
use fedimint_core::config::TypedServerModuleConfig;
use fedimint_core::db::Database;
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::module::ModuleConsensusVersion;
use fedimint_core::module::registry::ModuleRegistry;
use fedimint_core::task::TaskGroup;
use fedimint_ln_common::LightningConsensusItem;
use fedimint_server_core::ServerModule;

use super::{build_configs, build_configs_for, mock_server};

#[test]
fn setup_keeps_the_v012_config_version() {
    let (configs, _) = build_configs();
    for config in configs {
        assert_eq!(
            config.to_erased().consensus.version,
            ModuleConsensusVersion::new(2, 1)
        );
    }
}

#[test_log::test(tokio::test)]
async fn block_count_padding_switches_at_consensus_v22() -> anyhow::Result<()> {
    let task_group = TaskGroup::new();
    for (peer_count, old_median, new_median) in [(4, 2, 2), (5, 1, 2), (6, 2, 3)] {
        let (configs, _) = build_configs_for(peer_count);
        let mut server = mock_server(&configs[0], &task_group);
        server.num_peers = NumPeers::from(configs.len());
        let db = Database::new(MemDatabase::new(), ModuleRegistry::default());
        let mut dbtx = db.begin_transaction_nc().await;
        let mut tx = dbtx.to_ref_with_prefix_module_id(42).0.into_nc();

        // Peer 0 hasn't voted. Its missing vote still counts as zero.
        for peer in 1..peer_count {
            server
                .process_consensus_item(
                    &mut tx,
                    LightningConsensusItem::BlockCount(u64::from(peer)),
                    peer.into(),
                )
                .await?;
        }
        assert_eq!(server.consensus_block_count(&mut tx).await, old_median);

        let threshold = server.num_peers.threshold();
        for minor in [1, 2] {
            let version = ModuleConsensusVersion::new(2, minor);
            for peer in server.num_peers.peer_ids().take(threshold) {
                assert_eq!(server.consensus_block_count(&mut tx).await, old_median);
                server
                    .process_consensus_item(
                        &mut tx,
                        LightningConsensusItem::ModuleConsensusVersion(version),
                        peer,
                    )
                    .await?;
            }
            assert_eq!(
                server.consensus_module_consensus_version(&mut tx).await,
                version
            );
        }
        assert_eq!(server.consensus_block_count(&mut tx).await, new_median);
    }
    Ok(())
}
