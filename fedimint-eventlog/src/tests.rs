use std::sync::Arc;
use std::sync::atomic::AtomicU8;
use std::time::Duration;

use fedimint_core::core::ModuleKind;
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{
    Database, DatabaseTransaction, IDatabaseTransactionOpsCoreTyped as _, IRawDatabaseExt as _,
    NonCommittable,
};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::runtime::sleep;
use fedimint_core::task::TaskGroup;
use fedimint_core::time::duration_since_epoch;
use fedimint_core::{apply, async_trait_maybe_send, impl_db_record};
use futures::StreamExt as _;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};
use tokio::try_join;
use tracing::info;

use super::{
    DBTransactionEventLogExt as _, Event, EventHandlerError, EventKind, EventLogEntry, EventLogId,
    EventLogTrimableId, EventLogTrimableIdPrefixAll, EventPersistence, PersistedLogEntry,
    TRIMABLE_EVENTLOG_MIN_ID_AGE, TRIMABLE_EVENTLOG_MIN_TS_AGE, UnordedEventLogId,
    UnorderedEventLogEntry, handle_events, join_events, run_event_log_ordering_task,
    trim_trimable_log,
};
use crate::{EventLogNonTrimableTracker, EventLogTrackerError};

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Encodable, Decodable)]
pub struct TestEventLogIdKey;

impl_db_record!(
    key = TestEventLogIdKey,
    value = EventLogId,
    db_prefix = 0x00,
);

struct TestEventLogTracker;

#[apply(async_trait_maybe_send!)]
impl EventLogNonTrimableTracker for TestEventLogTracker {
    // Store position in the event log
    async fn store(
        &mut self,
        dbtx: &mut DatabaseTransaction<NonCommittable>,
        pos: EventLogId,
    ) -> Result<(), EventLogTrackerError> {
        dbtx.insert_entry(&TestEventLogIdKey, &pos).await;
        Ok(())
    }

    /// Load the last previous stored position (or None if never stored)
    async fn load(
        &mut self,
        dbtx: &mut DatabaseTransaction<NonCommittable>,
    ) -> Result<Option<EventLogId>, EventLogTrackerError> {
        Ok(dbtx.get_value(&TestEventLogIdKey).await)
    }
}

/// Which of [`FailingTracker`]'s methods should fail.
#[derive(Debug, Clone, Copy)]
enum FailOn {
    Load,
    Store,
}

/// Like [`TestEventLogTracker`], but the configured method always fails.
///
/// Used to verify that a failure while loading or storing the tracked
/// position surfaces as [`EventHandlerError::Tracker`].
struct FailingTracker {
    fail_on: FailOn,
}

#[apply(async_trait_maybe_send!)]
impl EventLogNonTrimableTracker for FailingTracker {
    async fn store(
        &mut self,
        dbtx: &mut DatabaseTransaction<NonCommittable>,
        pos: EventLogId,
    ) -> Result<(), EventLogTrackerError> {
        if matches!(self.fail_on, FailOn::Store) {
            return Err(EventLogTrackerError::new("tracker failed"));
        }
        dbtx.insert_entry(&TestEventLogIdKey, &pos).await;
        Ok(())
    }

    async fn load(
        &mut self,
        dbtx: &mut DatabaseTransaction<NonCommittable>,
    ) -> Result<Option<EventLogId>, EventLogTrackerError> {
        if matches!(self.fail_on, FailOn::Load) {
            return Err(EventLogTrackerError::new("tracker failed"));
        }
        Ok(dbtx.get_value(&TestEventLogIdKey).await)
    }
}

/// The error the test handler returns to stop handling events.
#[derive(Debug, thiserror::Error)]
#[error("Time to wrap up")]
struct WrapUp;

/// Spawns the event log ordering task and returns the pieces `handle_events`
/// and the event-logging code need: the database, the receiver that wakes up
/// once new events are ordered, and the sender used to request ordering.
fn spawn_ordering_task(tg: &TaskGroup) -> (Database, watch::Receiver<()>, watch::Sender<()>) {
    let db = MemDatabase::new().into_database();

    let (log_event_added_tx, log_event_added_rx) = watch::channel(());
    let (log_ordering_wakeup_tx, log_ordering_wakeup_rx) = watch::channel(());
    let (log_event_added_transient_tx, _log_event_added_transient_rx) = broadcast::channel(1024);

    tg.spawn_cancellable(
        "event log ordering task",
        run_event_log_ordering_task(
            db.clone(),
            log_ordering_wakeup_rx,
            log_event_added_tx,
            log_event_added_transient_tx,
        ),
    );

    (db, log_event_added_rx, log_ordering_wakeup_tx)
}

#[test_log::test(tokio::test)]
async fn sanity_handle_events() {
    let tg = TaskGroup::new();
    let (db, log_event_added_rx, log_ordering_wakeup_tx) = spawn_ordering_task(&tg);

    let counter = Arc::new(AtomicU8::new(0));

    let res = try_join!(
        handle_events(
            db.clone(),
            Box::new(TestEventLogTracker),
            log_event_added_rx,
            move |_dbtx, event| {
                let counter = counter.clone();
                Box::pin(async move {
                    info!("{event:?}");

                    assert_eq!(
                        event.kind,
                        EventKind::from(format!(
                            "{}",
                            counter.load(std::sync::atomic::Ordering::Relaxed)
                        ))
                    );

                    if counter.load(std::sync::atomic::Ordering::Relaxed) == 4 {
                        return Err(WrapUp);
                    }
                    counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(())
                })
            },
        ),
        async {
            for i in 0..=4 {
                let mut dbtx = db.begin_transaction().await;
                dbtx.log_event_raw(
                    log_ordering_wakeup_tx.clone(),
                    EventKind::from(format!("{i}")),
                    None,
                    None,
                    None,
                    vec![],
                    crate::EventPersistence::Persistent,
                )
                .await;

                dbtx.commit_tx().await;
            }

            Ok(())
        }
    );

    // The handler stops the loop by returning `WrapUp` on the fifth event; make
    // sure that error actually surfaces as `EventHandlerError::Handler` instead
    // of being silently dropped.
    let Err(err) = res else {
        panic!("expected the handler's error to stop `handle_events`, got {res:?}");
    };
    assert!(matches!(err, EventHandlerError::Handler(WrapUp)));
}

#[test_log::test(tokio::test)]
async fn handle_events_tracker_failure() {
    for fail_on in [FailOn::Load, FailOn::Store] {
        let tg = TaskGroup::new();
        let (db, log_event_added_rx, log_ordering_wakeup_tx) = spawn_ordering_task(&tg);

        // The `Store` case needs an event to reach the handler (and thus the
        // tracker's `store`); the `Load` case fails before any event is needed.
        if matches!(fail_on, FailOn::Store) {
            let mut dbtx = db.begin_transaction().await;
            dbtx.log_event_raw(
                log_ordering_wakeup_tx.clone(),
                EventKind::from("0"),
                None,
                None,
                None,
                vec![],
                crate::EventPersistence::Persistent,
            )
            .await;

            dbtx.commit_tx().await;
        }

        let res = handle_events(
            db.clone(),
            Box::new(FailingTracker { fail_on }),
            log_event_added_rx,
            |_dbtx, _event| Box::pin(async { Ok::<(), WrapUp>(()) }),
        )
        .await;

        let Err(EventHandlerError::Tracker(source)) = res else {
            panic!("expected `EventHandlerError::Tracker` for {fail_on:?}, got {res:?}");
        };
        assert_eq!(source.to_string(), "tracker failed");
    }
}

#[test_log::test(tokio::test)]
async fn test_operation_event_index() {
    use std::time::Duration;

    use fedimint_core::core::OperationId;

    let db = MemDatabase::new().into_database();
    let tg = TaskGroup::new();

    let (log_event_added_tx, _log_event_added_rx) = watch::channel(());
    let (log_ordering_wakeup_tx, log_ordering_wakeup_rx) = watch::channel(());
    let (log_event_added_transient_tx, _transient_rx) = broadcast::channel(1024);

    tg.spawn_cancellable(
        "event log ordering task",
        run_event_log_ordering_task(
            db.clone(),
            log_ordering_wakeup_rx,
            log_event_added_tx,
            log_event_added_transient_tx,
        ),
    );

    let op_a = OperationId::from_encodable(&1u64);
    let op_b = OperationId::from_encodable(&2u64);

    // Interleave two operations plus an untagged event to prove isolation.
    let events = [
        ("a0", Some(op_a)),
        ("x", None),
        ("b0", Some(op_b)),
        ("a1", Some(op_a)),
    ];
    for (kind, operation) in events {
        let mut dbtx = db.begin_transaction().await;
        dbtx.log_event_raw(
            log_ordering_wakeup_tx.clone(),
            EventKind::from(kind.to_string()),
            None,
            None,
            operation,
            vec![],
            crate::EventPersistence::Persistent,
        )
        .await;
        dbtx.commit_tx().await;
    }

    // The ordering task builds the index asynchronously; poll until op_a has
    // both of its events (bounded so a regression fails instead of hanging).
    let mut entries_a = Vec::new();
    for _ in 0..100 {
        entries_a = db
            .begin_transaction_nc()
            .await
            .get_operation_event_log(op_a)
            .await;
        if entries_a.len() == 2 {
            break;
        }
        fedimint_core::task::sleep_in_test("await ordering", Duration::from_millis(20)).await;
    }

    // op_a sees exactly its two events, in event-log order, with increasing ids.
    assert_eq!(entries_a.len(), 2);
    assert_eq!(entries_a[0].kind, EventKind::from("a0".to_string()));
    assert_eq!(entries_a[1].kind, EventKind::from("a1".to_string()));
    assert!(entries_a[0].id() < entries_a[1].id());

    // op_b sees only its own event; the untagged event indexes to neither.
    let entries_b = db
        .begin_transaction_nc()
        .await
        .get_operation_event_log(op_b)
        .await;
    assert_eq!(entries_b.len(), 1);
    assert_eq!(entries_b[0].kind, EventKind::from("b0".to_string()));

    let entries_none = db
        .begin_transaction_nc()
        .await
        .get_operation_event_log(OperationId::from_encodable(&99u64))
        .await;
    assert!(entries_none.is_empty());
}

#[test_log::test(tokio::test)]
async fn test_trim_trimable_log() {
    let db = MemDatabase::new().into_database();

    // Create test data: 2 * TRIMABLE_EVENTLOG_MIN_ID_AGE entries
    let num_entries = (2 * TRIMABLE_EVENTLOG_MIN_ID_AGE) as usize;
    let base_timestamp = 1_000_000_000_000_000u64; // Some base time in microseconds
    let timestamp_increment = 60 * 1_000_000u64; // 1 minute in microseconds

    // Populate the trimable log with test entries
    {
        let mut dbtx = db.begin_transaction().await;

        for i in 0..num_entries {
            let id = EventLogTrimableId::from(i as u64);
            let entry = EventLogEntry {
                kind: EventKind::from(format!("test_event_{i}")),
                module: None,
                ts_usecs: base_timestamp + (i as u64 * timestamp_increment),
                payload: format!("test_payload_{i}").into_bytes(),
            };

            dbtx.insert_entry(&id, &entry).await;
        }

        dbtx.commit_tx().await;
    }

    // Verify all entries were inserted
    {
        let mut dbtx = db.begin_transaction_nc().await;
        let count = dbtx
            .find_by_prefix(&EventLogTrimableIdPrefixAll)
            .await
            .count()
            .await;
        assert_eq!(count, num_entries);
    }

    // Calculate current time that would make entries old enough to be trimmed
    // We want the first TRIMABLE_EVENTLOG_MIN_ID_AGE entries to be old enough
    let entries_to_trim = TRIMABLE_EVENTLOG_MIN_ID_AGE as usize;
    let last_old_entry_timestamp =
        base_timestamp + ((entries_to_trim - 1) as u64 * timestamp_increment);
    let current_time = last_old_entry_timestamp + TRIMABLE_EVENTLOG_MIN_TS_AGE + 1;

    // Call trim_trimable_log
    trim_trimable_log(&db, current_time).await;

    // Verify the expected number of entries were deleted
    {
        let mut dbtx = db.begin_transaction_nc().await;
        let remaining_count = dbtx
            .find_by_prefix(&EventLogTrimableIdPrefixAll)
            .await
            .count()
            .await;

        // Should have deleted exactly TRIMABLE_EVENTLOG_MIN_ID_AGE entries
        let expected_remaining = num_entries - entries_to_trim;
        assert_eq!(remaining_count, expected_remaining);

        // Verify the remaining entries are the newer ones
        let remaining_ids: Vec<_> = dbtx
            .find_by_prefix(&EventLogTrimableIdPrefixAll)
            .await
            .map(|(id, _)| id.0.0)
            .collect()
            .await;

        // The remaining IDs should start from TRIMABLE_EVENTLOG_MIN_ID_AGE
        let expected_start_id = TRIMABLE_EVENTLOG_MIN_ID_AGE;
        assert_eq!(remaining_ids[0], expected_start_id);
        assert_eq!(remaining_ids.len(), expected_remaining);
    }
}

/// Logs a persistent event without a module and commits it, which wakes up the
/// ordering task.
async fn log_test_event(db: &Database, log_ordering_wakeup_tx: &watch::Sender<()>, kind: &str) {
    let mut dbtx = db.begin_transaction().await;

    dbtx.log_event_raw(
        log_ordering_wakeup_tx.clone(),
        EventKind::from(kind.to_string()),
        None,
        None,
        None,
        vec![],
        crate::EventPersistence::Persistent,
    )
    .await;

    dbtx.commit_tx().await;
}

/// Kinds of all events in the ordered log, in order.
async fn ordered_kinds(db: &Database) -> Vec<EventKind> {
    db.begin_transaction_nc()
        .await
        .get_event_log(None, 100)
        .await
        .into_iter()
        .map(|entry| entry.inner.kind)
        .collect()
}

/// An event committed behind the seeking scan's watermark is only picked up by
/// the periodic full scan, and a notification just before that scan's deadline
/// must not postpone it.
#[test_log::test(tokio::test(start_paused = true))]
async fn full_scan_deadline_is_not_postponed_by_notifications() {
    let tg = TaskGroup::new();
    let (db, _log_event_added_rx, log_ordering_wakeup_tx) = spawn_ordering_task(&tg);

    // The task starts with a full scan at t=0, so the next one is due at t=60s.
    sleep(Duration::from_secs(1)).await;

    log_test_event(&db, &log_ordering_wakeup_tx, "first").await;

    sleep(Duration::from_secs(1)).await;

    let late_ts_usecs = u64::try_from(
        duration_since_epoch()
            .saturating_sub(Duration::from_mins(2))
            .as_micros(),
    )
    .expect("Fits in u64");

    let mut dbtx = db.begin_transaction().await;

    dbtx.insert_new_entry(
        &UnordedEventLogId {
            ts_usecs: late_ts_usecs,
            counter: 0,
        },
        &UnorderedEventLogEntry {
            flags: UnorderedEventLogEntry::FLAG_PERSIST,
            inner: EventLogEntry {
                kind: EventKind::from("late".to_string()),
                module: None,
                ts_usecs: late_ts_usecs,
                payload: vec![],
            },
        },
    )
    .await;

    dbtx.commit_tx().await;

    sleep(Duration::from_secs(57)).await;

    log_test_event(&db, &log_ordering_wakeup_tx, "second").await;

    sleep(Duration::from_millis(500)).await;

    assert_eq!(
        ordered_kinds(&db).await,
        vec![
            EventKind::from("first".to_string()),
            EventKind::from("second".to_string()),
        ],
        "The seeking scan at t=59s must skip the event behind its watermark"
    );

    sleep(Duration::from_secs(1)).await;

    assert_eq!(
        ordered_kinds(&db).await,
        vec![
            EventKind::from("first".to_string()),
            EventKind::from("second".to_string()),
            EventKind::from("late".to_string()),
        ],
        "The full scan due at t=60s must order the late event without another notification"
    );
}

/// `Trimable` events must land in the trimable log only, and `Persistent`
/// events in both logs. `Transient` events are not written to either.
#[test_log::test(tokio::test)]
async fn ordering_task_persists_events_by_persistence() {
    let tg = TaskGroup::new();
    let (db, mut log_event_added_rx, log_ordering_wakeup_tx) = spawn_ordering_task(&tg);

    let mut dbtx = db.begin_transaction().await;
    for (kind, persistence) in [
        ("transient", crate::EventPersistence::Transient),
        ("trimable", crate::EventPersistence::Trimable),
        ("persistent", crate::EventPersistence::Persistent),
    ] {
        dbtx.log_event_raw(
            log_ordering_wakeup_tx.clone(),
            EventKind::from(kind.to_string()),
            None,
            None,
            None,
            vec![],
            persistence,
        )
        .await;
    }
    dbtx.commit_tx().await;

    // All three are committed together, so once the persistent event is ordered
    // the others have been processed too.
    while ordered_kinds(&db).await.is_empty() {
        log_event_added_rx
            .changed()
            .await
            .expect("ordering task is running");
    }

    let trimable_kinds: Vec<EventKind> = db
        .begin_transaction_nc()
        .await
        .get_event_log_trimable(None, 100)
        .await
        .into_iter()
        .map(|entry| entry.inner.kind)
        .collect();

    assert_eq!(
        ordered_kinds(&db).await,
        vec![EventKind::from("persistent".to_string())]
    );
    assert_eq!(
        trimable_kinds,
        vec![
            EventKind::from("trimable".to_string()),
            EventKind::from("persistent".to_string()),
        ]
    );

    tg.shutdown_join_all(None)
        .await
        .expect("ordering task shuts down cleanly");
}

#[derive(Debug, Serialize, Deserialize)]
struct JoinStartEvent;

impl Event for JoinStartEvent {
    const MODULE: Option<ModuleKind> = None;
    const KIND: EventKind = EventKind::from_static("join-start");
    const PERSISTENCE: EventPersistence = EventPersistence::Persistent;
}

#[derive(Debug, Serialize, Deserialize)]
struct JoinEndEvent;

impl Event for JoinEndEvent {
    const MODULE: Option<ModuleKind> = None;
    const KIND: EventKind = EventKind::from_static("join-end");
    const PERSISTENCE: EventPersistence = EventPersistence::Persistent;
}

fn persisted_join_event(id: u64, kind: &str, ts_usecs: u64) -> PersistedLogEntry {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "kind": kind,
        "module": null,
        "ts_usecs": ts_usecs,
        "payload": null
    }))
    .expect("valid persisted log entry")
}

/// `join_events` subtracts `ts_usecs`, so a 250_000 us gap is 250 ms.
#[test]
fn join_events_reports_latency_from_microsecond_timestamps() {
    let start = persisted_join_event(1, "join-start", 1_000_000);
    let end = persisted_join_event(2, "join-end", 1_250_000);
    let starts = [&start];
    let ends = [&end];

    let latencies: Vec<Duration> = join_events::<JoinStartEvent, JoinEndEvent, Duration>(
        &starts,
        &ends,
        None,
        |_, _, latency| Some(latency),
    )
    .collect();

    assert_eq!(latencies, vec![Duration::from_millis(250)]);
}

/// `max_time_distance` is inclusive and uses the same microsecond timestamps.
#[test]
fn join_events_max_time_distance_uses_microsecond_timestamps() {
    let start = persisted_join_event(1, "join-start", 1_000_000);
    let end = persisted_join_event(2, "join-end", 1_250_000);
    let starts = [&start];
    let ends = [&end];

    let count = |max_time_distance: Duration| {
        join_events::<JoinStartEvent, JoinEndEvent, ()>(
            &starts,
            &ends,
            Some(max_time_distance),
            |_, _, _| Some(()),
        )
        .count()
    };

    assert_eq!(count(Duration::from_millis(250)), 1);
    assert_eq!(count(Duration::from_micros(250_001)), 1);
    assert_eq!(count(Duration::from_micros(249_999)), 0);
}
