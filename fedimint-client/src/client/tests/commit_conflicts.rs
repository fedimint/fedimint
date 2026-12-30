use std::collections::BTreeMap;
use std::sync::Mutex;

use fedimint_client_module::module::recovery::RecoveryProgress;
use fedimint_core::db::mem_impl::{MemDatabase, MemTransaction};
use fedimint_core::db::{
    Database, DatabaseResult, IDatabaseTransactionOpsCoreTyped as _, IRawDatabase,
};
use fedimint_core::runtime::timeout;
use fedimint_core::{PeerId, apply, async_trait_maybe_send};
use futures::poll;
use tokio::sync::{oneshot, watch};

use super::{
    Client, FAILING_MODULE_INSTANCE_ID, ModuleRecoveryFuture, RecoveryStatus, WAIT_TIMEOUT,
    api_versions_summary, client_for_lookup_test, persisted_recovery_progress,
};
use crate::db::{
    ClientModuleRecovery, ClientModuleRecoveryState, PeerLastApiVersionsSummary,
    PeerLastApiVersionsSummaryKey,
};
use crate::error::ClientSecretError;

/// Let a second writer commit after the first transaction took its snapshot.
#[derive(Debug)]
struct PauseFirstSnapshot {
    inner: MemDatabase,
    resume: Mutex<Option<oneshot::Receiver<()>>>,
}

#[apply(async_trait_maybe_send!)]
impl IRawDatabase for PauseFirstSnapshot {
    type Transaction<'a> = MemTransaction<'a>;

    async fn begin_transaction<'a>(&'a self) -> Self::Transaction<'a> {
        let snapshot = self.inner.begin_transaction().await;
        let resume = self.resume.lock().expect("Test mutex poisoned").take();
        if let Some(resume) = resume {
            resume.await.expect("The second writer must finish");
        }
        snapshot
    }

    fn checkpoint(&self, path: &std::path::Path) -> DatabaseResult<()> {
        self.inner.checkpoint(path)
    }
}

fn pause_first_snapshot() -> (Database, oneshot::Sender<()>) {
    let (resume, paused) = oneshot::channel();
    let db = PauseFirstSnapshot {
        inner: MemDatabase::new(),
        resume: Mutex::new(Some(paused)),
    };
    (db.into(), resume)
}

#[tokio::test]
async fn a_conflicting_secret_write_preserves_the_stored_secret() {
    let (db, resume) = pause_first_snapshot();
    let mut first = Box::pin(Client::store_encodable_client_secret(&db, [1u8; 64]));
    assert!(poll!(&mut first).is_pending());

    Client::store_encodable_client_secret(&db, [2u8; 64])
        .await
        .expect("The second writer commits first");
    resume.send(()).expect("The first writer is waiting");

    assert!(matches!(first.await, Err(ClientSecretError::AlreadyExists)));
    assert_eq!(
        Client::load_decodable_client_secret::<[u8; 64]>(&db)
            .await
            .expect("The committed secret can be read"),
        [2u8; 64]
    );
}

#[tokio::test]
async fn concurrent_secret_generation_returns_the_same_secret() {
    let (db, resume) = pause_first_snapshot();
    let mut first = Box::pin(Client::load_or_generate_client_secret(&db));
    assert!(poll!(&mut first).is_pending());

    let stored = Client::load_or_generate_client_secret(&db).await;
    resume.send(()).expect("The first reader is waiting");
    assert_eq!(first.await, stored);
}

#[tokio::test]
async fn a_failed_prefetch_commit_keeps_the_newer_peer_versions() {
    let client = client_for_lookup_test().await;
    let config = client.config().await;
    let (db, resume) = pause_first_snapshot();
    let peer = PeerId::from(0);
    let prefetched = BTreeMap::from([(peer, api_versions_summary(&[1]))]);
    let mut store = Box::pin(Client::store_prefetched_api_versions(
        &db,
        &config,
        &client.module_inits,
        &prefetched,
    ));
    assert!(poll!(&mut store).is_pending());

    let mut refresh = db.begin_transaction().await;
    refresh
        .insert_entry(
            &PeerLastApiVersionsSummaryKey(peer),
            &PeerLastApiVersionsSummary(api_versions_summary(&[1, 2])),
        )
        .await;
    refresh.commit_tx().await;
    resume.send(()).expect("The prefetch is waiting");
    store.await;

    let stored = db
        .begin_transaction_nc()
        .await
        .get_value(&PeerLastApiVersionsSummaryKey(peer))
        .await
        .expect("The refreshed versions are still stored");
    assert!(stored.0.modules.contains_key(&2));
}

#[tokio::test]
async fn recovery_only_reports_completion_after_the_commit_succeeds() {
    let (db, resume) = pause_first_snapshot();
    let module_instance_id = FAILING_MODULE_INSTANCE_ID;
    let progress = RecoveryProgress::none();
    let (status_tx, status_rx) = watch::channel(BTreeMap::from([(
        module_instance_id,
        RecoveryStatus::InProgress(progress),
    )]));
    let (wakeup_tx, wakeup_rx) = watch::channel(());
    let recovery: ModuleRecoveryFuture = Box::pin(async { Ok(None) });
    let mut task = Box::pin(Client::run_module_recoveries_task(
        db.clone(),
        wakeup_tx,
        status_tx,
        BTreeMap::from([(module_instance_id, recovery)]),
        BTreeMap::new(),
        BTreeMap::new(),
    ));
    assert!(poll!(&mut task).is_pending());

    let mut writer = db.begin_transaction().await;
    writer
        .insert_entry(
            &ClientModuleRecovery { module_instance_id },
            &ClientModuleRecoveryState { progress },
        )
        .await;
    writer.commit_tx().await;
    resume.send(()).expect("The recovery is waiting");

    // The stale write conflicts. Neither the status nor the event is visible
    // while the database is backing off before retrying.
    assert!(poll!(&mut task).is_pending());
    assert!(!status_rx.borrow()[&module_instance_id].is_successfully_done());
    assert!(
        !wakeup_rx
            .has_changed()
            .expect("The recovery is still running")
    );

    timeout(WAIT_TIMEOUT, task)
        .await
        .expect("The retry succeeds");
    assert!(status_rx.borrow()[&module_instance_id].is_successfully_done());
    assert!(
        persisted_recovery_progress(&db)
            .await
            .expect("Progress was stored")
            .is_done()
    );
    assert!(wakeup_rx.borrow().has_changed());
}
