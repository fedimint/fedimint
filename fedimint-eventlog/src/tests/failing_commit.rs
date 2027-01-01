use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fedimint_core::db::mem_impl::{MemDatabase, MemTransaction};
use fedimint_core::db::{
    DatabaseError, DatabaseResult, IDatabaseTransactionOps, IDatabaseTransactionOpsCore,
    IRawDatabase, IRawDatabaseExt as _, IRawDatabaseTransaction, PrefixStream,
};
use fedimint_core::runtime::sleep;
use fedimint_core::task::TaskGroup;
use fedimint_core::{apply, async_trait_maybe_send};
use tokio::sync::{broadcast, watch};

use super::ordered_kinds;
use crate::{
    DBTransactionEventLogExt as _, EventKind, EventLogId, EventPersistence, ORDERING_RETRY_DELAY,
    run_event_log_ordering_task,
};

/// Fails the next commit that removes an entry, which in these tests only the
/// ordering task does.
#[derive(Debug)]
struct FailingDatabase {
    inner: MemDatabase,
    fail_next: Arc<AtomicBool>,
}

#[derive(Debug)]
struct FailingTransaction<'a> {
    inner: MemTransaction<'a>,
    fail_next: Arc<AtomicBool>,
    removes_entry: bool,
}

#[apply(async_trait_maybe_send!)]
impl IRawDatabase for FailingDatabase {
    type Transaction<'a> = FailingTransaction<'a>;

    async fn begin_transaction<'a>(&'a self) -> Self::Transaction<'a> {
        FailingTransaction {
            inner: self.inner.begin_transaction().await,
            fail_next: self.fail_next.clone(),
            removes_entry: false,
        }
    }

    fn checkpoint(&self, path: &Path) -> DatabaseResult<()> {
        self.inner.checkpoint(path)
    }
}

#[apply(async_trait_maybe_send!)]
impl IDatabaseTransactionOpsCore for FailingTransaction<'_> {
    async fn raw_insert_bytes(
        &mut self,
        key: &[u8],
        value: &[u8],
    ) -> DatabaseResult<Option<Vec<u8>>> {
        self.inner.raw_insert_bytes(key, value).await
    }

    async fn raw_get_bytes(&mut self, key: &[u8]) -> DatabaseResult<Option<Vec<u8>>> {
        self.inner.raw_get_bytes(key).await
    }

    async fn raw_remove_entry(&mut self, key: &[u8]) -> DatabaseResult<Option<Vec<u8>>> {
        self.removes_entry = true;
        self.inner.raw_remove_entry(key).await
    }

    async fn raw_find_by_prefix(&mut self, prefix: &[u8]) -> DatabaseResult<PrefixStream<'_>> {
        self.inner.raw_find_by_prefix(prefix).await
    }

    async fn raw_find_by_prefix_sorted_descending(
        &mut self,
        prefix: &[u8],
    ) -> DatabaseResult<PrefixStream<'_>> {
        self.inner
            .raw_find_by_prefix_sorted_descending(prefix)
            .await
    }

    async fn raw_find_by_range(&mut self, range: Range<&[u8]>) -> DatabaseResult<PrefixStream<'_>> {
        self.inner.raw_find_by_range(range).await
    }

    async fn raw_remove_by_prefix(&mut self, prefix: &[u8]) -> DatabaseResult<()> {
        self.inner.raw_remove_by_prefix(prefix).await
    }
}

impl IDatabaseTransactionOps for FailingTransaction<'_> {}

#[apply(async_trait_maybe_send!)]
impl IRawDatabaseTransaction for FailingTransaction<'_> {
    async fn commit_tx(self) -> DatabaseResult<()> {
        if self.removes_entry && self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(DatabaseError::WriteConflict);
        }
        self.inner.commit_tx().await
    }
}

/// Events whose ordering failed to commit must be ordered by the retry, exactly
/// once and without another notification.
#[test_log::test(tokio::test(start_paused = true))]
async fn ordering_task_retries_failed_commit() {
    let fail_next = Arc::new(AtomicBool::new(true));
    let db = FailingDatabase {
        inner: MemDatabase::new(),
        fail_next: fail_next.clone(),
    }
    .into_database();

    let (log_event_added_tx, _log_event_added_rx) = watch::channel(());
    let (log_ordering_wakeup_tx, log_ordering_wakeup_rx) = watch::channel(());
    let (transient_tx, mut transient_rx) = broadcast::channel(1024);

    let tg = TaskGroup::new();
    tg.spawn_cancellable(
        "event log ordering task",
        run_event_log_ordering_task(
            db.clone(),
            log_ordering_wakeup_rx,
            log_event_added_tx,
            transient_tx,
        ),
    );

    // Let the task go idle first, so that a pending wakeup can't cause the retry
    sleep(Duration::from_millis(100)).await;

    let mut dbtx = db.begin_transaction().await;
    for (kind, persistence) in [
        ("first", EventPersistence::Persistent),
        ("transient", EventPersistence::Transient),
        ("second", EventPersistence::Persistent),
    ] {
        dbtx.log_event_raw(
            log_ordering_wakeup_tx.clone(),
            EventKind::from(kind.to_string()),
            None,
            None,
            vec![],
            persistence,
        )
        .await;
    }
    dbtx.commit_tx().await;

    sleep(ORDERING_RETRY_DELAY / 2).await;

    assert!(
        !fail_next.load(Ordering::SeqCst),
        "The first commit must have failed"
    );
    assert!(ordered_kinds(&db).await.is_empty());
    assert!(transient_rx.try_recv().is_err());

    sleep(ORDERING_RETRY_DELAY + Duration::from_millis(100)).await;

    assert_eq!(
        ordered_kinds(&db).await,
        vec![
            EventKind::from("first".to_string()),
            EventKind::from("second".to_string()),
        ]
    );
    assert_eq!(
        db.begin_transaction_nc()
            .await
            .get_next_event_log_id()
            .await,
        EventLogId::LOG_START.next().next(),
        "The retry must not leave a gap in the log"
    );
    assert_eq!(
        transient_rx.try_recv().expect("Transient event sent").kind,
        EventKind::from("transient".to_string())
    );
    assert!(transient_rx.try_recv().is_err());
}
