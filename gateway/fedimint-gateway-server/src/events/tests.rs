use fedimint_eventlog::{EventLogId, PersistedLogEntry};

use super::collect_newest_events;

const BATCH_SIZE: u64 = 10;

fn entry(id: u64) -> PersistedLogEntry {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "kind": "test-event",
        "module": null,
        "ts_usecs": id,
        "payload": {}
    }))
    .expect("valid persisted log entry")
}

/// Runs [`collect_newest_events`] on a log holding the ids `0..log_len`.
async fn collect_ids(
    log_len: u64,
    log_end: u64,
    max_events: usize,
    matches: impl Fn(u64) -> bool,
) -> Vec<u64> {
    collect_newest_events(
        EventLogId::LOG_START.saturating_add(log_end),
        max_events,
        BATCH_SIZE,
        |start, limit| async move {
            let start = u64::from(start);
            (start..(start + limit).min(log_len)).map(entry).collect()
        },
        |entry| matches(u64::from(entry.id())),
    )
    .await
    .iter()
    .map(|entry| u64::from(entry.id()))
    .collect()
}

#[tokio::test]
async fn reads_every_event_exactly_once_back_to_the_start_of_the_log() {
    // Shorter than, equal to, and not a multiple of the batch size
    for log_len in [0, 1, 9, 10, 11, 15, 20, 25] {
        let expected = (0..log_len).rev().collect::<Vec<_>>();
        assert_eq!(
            collect_ids(log_len, log_len, 100, |_| true).await,
            expected,
            "log of {log_len} events"
        );
    }
}

#[tokio::test]
async fn finds_matches_that_are_only_in_the_oldest_batch() {
    assert_eq!(collect_ids(25, 25, 5, |id| id < 3).await, vec![2, 1, 0]);
}

#[tokio::test]
async fn pages_do_not_skip_or_repeat_events() {
    let mut log_end = 25;
    let mut seen = Vec::new();
    while 0 < log_end {
        let page = collect_ids(25, log_end, 4, |_| true).await;
        log_end = *page.last().expect("page is not empty");
        seen.extend(page);
    }
    assert_eq!(seen, (0..25).rev().collect::<Vec<_>>());
}
