use std::future::Future;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use fedimint_client::ClientHandle;
use fedimint_eventlog::{
    DBTransactionEventLogExt, Event, EventKind, EventLogId, PersistedLogEntry,
};
use fedimint_gwv2_client::events::{
    CompleteLightningPaymentSucceeded, IncomingPaymentFailed, IncomingPaymentStarted,
    IncomingPaymentSucceeded, OutgoingPaymentFailed, OutgoingPaymentStarted,
    OutgoingPaymentSucceeded,
};
use fedimint_mint_client::events::{OOBNotesReissued, OOBNotesSpent};
use fedimint_wallet_client::events::{DepositConfirmed, WithdrawRequest};

/// The set of gateway payment-related event kinds used as the default filter
/// for the `payment_log` API when no explicit `event_kinds` are provided.
///
/// This does not include all events in the log (e.g. `tx-created`,
/// `tx-accepted`, `NoteCreated`, `NoteSpent` are excluded), so paginated
/// results filtered to these kinds will have non-contiguous event IDs.
pub const ALL_GATEWAY_EVENTS: [EventKind; 11] = [
    OutgoingPaymentStarted::KIND,
    OutgoingPaymentSucceeded::KIND,
    OutgoingPaymentFailed::KIND,
    IncomingPaymentStarted::KIND,
    IncomingPaymentSucceeded::KIND,
    IncomingPaymentFailed::KIND,
    CompleteLightningPaymentSucceeded::KIND,
    OOBNotesSpent::KIND,
    OOBNotesReissued::KIND,
    WithdrawRequest::KIND,
    DepositConfirmed::KIND,
];

/// Collects up to `max_events` events accepted by `matches`, newest first, from
/// the part of the event log before `log_end` (exclusive).
///
/// The log is read backwards in batches of up to `batch_size` events, all the
/// way to its first event if necessary. `fetch` is called with the position to
/// start reading from and the number of events to read, and returns the events
/// in log order.
pub async fn collect_newest_events<Fut>(
    log_end: EventLogId,
    max_events: usize,
    batch_size: u64,
    fetch: impl Fn(EventLogId, u64) -> Fut,
    matches: impl Fn(&PersistedLogEntry) -> bool,
) -> Vec<PersistedLogEntry>
where
    Fut: Future<Output = Vec<PersistedLogEntry>>,
{
    let mut events = Vec::new();
    let mut batch_end = log_end;

    while events.len() < max_events && batch_end != EventLogId::LOG_START {
        let batch_start = batch_end.saturating_sub(batch_size);
        // The oldest batch may be shorter. Reading a full batch there would return
        // events that were already collected.
        let limit = u64::from(batch_end) - u64::from(batch_start);

        let batch = fetch(batch_start, limit).await;
        events.extend(batch.into_iter().rev().filter(|entry| matches(entry)));

        batch_end = batch_start;
    }

    events.truncate(max_events);
    events
}

/// Searches through the event log for all events that occurred within the
/// specified time bounds.
///
/// Because it is inefficient to search the log backwards, instead this function
/// traverses the log forwards, but in batches.
/// All events are appended to an array until the cutoff event where the
/// timestamp is greater than the start timestamp or the end of the log is hit.
pub async fn get_events_for_duration(
    client: &Arc<ClientHandle>,
    start: SystemTime,
    end: SystemTime,
) -> Vec<PersistedLogEntry> {
    const BATCH_SIZE: u64 = 10_000;

    let start_micros = start
        .duration_since(UNIX_EPOCH)
        .expect("before unix epoch")
        .as_micros() as u64;

    let end_micros = end
        .duration_since(UNIX_EPOCH)
        .expect("before unix epoch")
        .as_micros() as u64;

    let batch_end = {
        let mut dbtx = client.db().begin_transaction_nc().await;
        dbtx.get_next_event_log_id().await
    };

    let mut batch_start = batch_end.saturating_sub(BATCH_SIZE);

    // Find the "rough start" in the log by reading the log backwards in batches.
    // Once an event with a timestamp before our start time is found, then we start
    // traversing forward to find events that fall within our time bound.
    while batch_start != EventLogId::LOG_START {
        let batch = client.get_event_log(Some(batch_start), BATCH_SIZE).await;

        match batch.first() {
            Some(first_event) => {
                if first_event.as_raw().ts_usecs < start_micros {
                    // Found the "rough start" where we can read forward
                    break;
                }
            }
            None => {
                return vec![];
            }
        }

        batch_start = batch_start.saturating_sub(BATCH_SIZE);
    }

    let mut all_events = Vec::new();
    loop {
        let batch = client.get_event_log(Some(batch_start), BATCH_SIZE).await;

        if batch.is_empty() {
            return all_events;
        }

        for event in batch {
            if event.as_raw().ts_usecs < start_micros {
                continue;
            }

            if event.as_raw().ts_usecs >= end_micros {
                return all_events;
            }

            all_events.push(event);
        }

        batch_start = batch_start.saturating_add(BATCH_SIZE);
    }
}

#[cfg(test)]
mod tests;
