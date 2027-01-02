use std::fmt::Debug;
use std::time::Duration;

use fedimint_client_module::oplog::{
    IOperationLog, JsonStringed, OperationLogEntry, OperationOutcome, UpdateStreamOrOutcome,
};
use fedimint_core::core::{Account, OperationId};
use fedimint_core::db::{
    Database, DatabaseError, DatabaseTransaction, IDatabaseTransactionOpsCoreTyped as _,
};
use fedimint_core::task::{MaybeSend, MaybeSync};
use fedimint_core::time::UnixTimestamp;
use fedimint_core::util::{BoxStream, FmtCompact as _};
use fedimint_core::{apply, async_trait_maybe_send, maybe_add_send, maybe_add_send_sync};
use fedimint_logging::LOG_CLIENT;
use futures::StreamExt as _;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tracing::{error, instrument, warn};

use crate::db::{ChronologicalOperationLogKey, OperationLogKey};

#[cfg(test)]
mod tests;

#[derive(Debug, Clone)]
pub struct OperationLog {
    db: Database,
}

impl OperationLog {
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    pub async fn add_operation_log_entry_dbtx(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        operation_id: OperationId,
        account: Account,
        operation_type: &str,
        operation_meta: impl serde::Serialize,
    ) {
        self.add_operation_log_entry_dbtx_with_creation_time(
            dbtx,
            operation_id,
            account,
            operation_type,
            operation_meta,
            UnixTimestamp::now(),
        )
        .await;
    }

    pub async fn add_operation_log_entry_dbtx_with_creation_time(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        operation_id: OperationId,
        account: Account,
        operation_type: &str,
        operation_meta: impl serde::Serialize,
        creation_time: UnixTimestamp,
    ) {
        crate::Client::set_operation_account_dbtx(dbtx, operation_id, account).await;

        dbtx.insert_new_entry(
            &OperationLogKey { operation_id },
            &OperationLogEntry::new(
                operation_type.to_string(),
                JsonStringed(
                    serde_json::to_value(operation_meta)
                        .expect("Can only fail if meta is not serializable"),
                ),
                None,
            ),
        )
        .await;
        let chronological_operation_log_key = ChronologicalOperationLogKey {
            creation_time,
            operation_id,
        };
        dbtx.insert_new_entry(&chronological_operation_log_key, &())
            .await;
    }

    #[deprecated(since = "0.6.0", note = "Use `paginate_operations_rev` instead")]
    pub async fn list_operations(
        &self,
        limit: usize,
        last_seen: Option<ChronologicalOperationLogKey>,
    ) -> Vec<(ChronologicalOperationLogKey, OperationLogEntry)> {
        self.paginate_operations_rev(limit, last_seen).await
    }

    /// Returns the last `limit` operations. To fetch the next page, pass the
    /// last operation's [`ChronologicalOperationLogKey`] as `start_after`.
    pub async fn paginate_operations_rev(
        &self,
        limit: usize,
        last_seen: Option<ChronologicalOperationLogKey>,
    ) -> Vec<(ChronologicalOperationLogKey, OperationLogEntry)> {
        let start_after_key = last_seen.unwrap_or_else(|| ChronologicalOperationLogKey {
            // We don't expect any operations from the future to exist, since SystemTime isn't
            // monotone and CI can be overloaded at times we add a small buffer to avoid flakiness
            // in tests.
            creation_time: UnixTimestamp::now().saturating_add(Duration::from_secs(30)),
            operation_id: OperationId([0; 32]),
        });

        let first_key = ChronologicalOperationLogKey {
            creation_time: UnixTimestamp::UNIX_EPOCH,
            operation_id: OperationId([0; 32]),
        };

        let mut dbtx = self.db.begin_transaction_nc().await;
        // Use the complete cursor key as the exclusive upper bound, including
        // when other operations share its timestamp.
        let operation_log_keys = dbtx
            .find_by_range_sorted_descending(first_key..start_after_key)
            .await
            .take(limit)
            .map(|(key, ())| key)
            .collect::<Vec<_>>()
            .await;

        let mut operation_log_entries = Vec::with_capacity(operation_log_keys.len());
        for operation_log_key in operation_log_keys {
            let operation_log_entry = dbtx
                .get_value(&OperationLogKey {
                    operation_id: operation_log_key.operation_id,
                })
                .await
                .expect("Inconsistent DB");
            operation_log_entries.push((operation_log_key, operation_log_entry));
        }

        operation_log_entries
    }

    pub async fn get_operation(&self, operation_id: OperationId) -> Option<OperationLogEntry> {
        Self::get_operation_dbtx(
            &mut self.db.begin_transaction_nc().await.into_nc(),
            operation_id,
        )
        .await
    }

    pub async fn get_operation_dbtx(
        dbtx: &mut DatabaseTransaction<'_>,
        operation_id: OperationId,
    ) -> Option<OperationLogEntry> {
        dbtx.get_value(&OperationLogKey { operation_id }).await
    }

    /// Sets the outcome of an operation
    #[instrument(target = LOG_CLIENT, skip(db), level = "debug")]
    pub async fn set_operation_outcome(
        db: &Database,
        operation_id: OperationId,
        outcome: &(impl Serialize + Debug),
    ) -> Result<(), DatabaseError> {
        let outcome_json =
            JsonStringed(serde_json::to_value(outcome).expect("Outcome is not serializable"));

        let mut dbtx = db.begin_transaction().await;
        let mut operation = Self::get_operation_dbtx(&mut dbtx.to_ref_nc(), operation_id)
            .await
            .expect("Operation exists");
        operation.set_outcome(OperationOutcome {
            time: UnixTimestamp::now(),
            outcome: outcome_json,
        });
        dbtx.insert_entry(&OperationLogKey { operation_id }, &operation)
            .await;
        dbtx.commit_tx_result().await?;

        Ok(())
    }

    /// Returns an a [`UpdateStreamOrOutcome`] enum that can be converted into
    /// an update stream for easier handling using
    /// [`UpdateStreamOrOutcome::into_stream`] but can also be matched over to
    /// shortcut the handling of final outcomes.
    ///
    /// `is_terminal` reports whether a given update is a final state of the
    /// operation (no further update will ever follow it). Only terminal
    /// updates are cached as the operation's outcome — an update stream that
    /// ends early (a consumer-side error path) must not persist a
    /// non-terminal update as the durable outcome, since later subscribers
    /// would then be short-circuited to it forever. The same predicate also
    /// validates outcomes READ from the cache: a cached outcome that no
    /// longer deserializes (e.g. written by an older version with a different
    /// update type) or that is non-terminal (frozen by a previous version
    /// that cached whatever update a stream ended on) is discarded with a
    /// warning and the outcome is rebuilt from the update stream — whose
    /// terminal end then overwrites the stale cache — instead of
    /// short-circuiting subscribers to it or panicking.
    pub fn outcome_or_updates<U, S>(
        db: &Database,
        operation_id: OperationId,
        operation_log_entry: &OperationLogEntry,
        is_terminal: impl Fn(&U) -> bool + MaybeSend + MaybeSync + 'static,
        stream_gen: impl FnOnce() -> S,
    ) -> UpdateStreamOrOutcome<U>
    where
        U: Clone + Serialize + DeserializeOwned + Debug + MaybeSend + MaybeSync + 'static,
        S: futures::Stream<Item = U> + MaybeSend + 'static,
    {
        match operation_log_entry.try_outcome::<U>() {
            Ok(Some(outcome)) if is_terminal(&outcome) => {
                return UpdateStreamOrOutcome::Outcome(outcome);
            }
            Ok(Some(_non_terminal)) => {
                warn!(
                    target: LOG_CLIENT,
                    "Cached operation outcome is not a terminal update (cached by a previous \
                     version); rebuilding it from the update stream"
                );
            }
            Ok(None) => {}
            Err(err) => {
                warn!(
                    target: LOG_CLIENT,
                    err = %err.fmt_compact(),
                    "Cached operation outcome failed to deserialize; rebuilding it from the update stream"
                );
            }
        }
        UpdateStreamOrOutcome::UpdateStream(caching_operation_update_stream(
            db.clone(),
            operation_id,
            stream_gen(),
            is_terminal,
        ))
    }

    /// Tries to set the outcome of an operation, but only logs an error if it
    /// fails and does not return it. Since the outcome can always be recomputed
    /// from an update stream, failing to save it isn't a problem in cases where
    /// we do this merely for caching.
    pub async fn optimistically_set_operation_outcome(
        db: &Database,
        operation_id: OperationId,
        outcome: &(impl Serialize + Debug),
    ) {
        if let Err(e) = Self::set_operation_outcome(db, operation_id, outcome).await {
            warn!(
                target: LOG_CLIENT,
                err = %e.fmt_compact(),
                "Error setting operation outcome"
            );
        }
    }
}

#[apply(async_trait_maybe_send!)]
impl IOperationLog for OperationLog {
    async fn get_operation(&self, operation_id: OperationId) -> Option<OperationLogEntry> {
        OperationLog::get_operation(self, operation_id).await
    }

    async fn get_operation_dbtx(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        operation_id: OperationId,
    ) -> Option<OperationLogEntry> {
        OperationLog::get_operation_dbtx(dbtx, operation_id).await
    }

    async fn add_operation_log_entry_dbtx(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        operation_id: OperationId,
        account: Account,
        operation_type: &str,
        operation_meta: serde_json::Value,
    ) {
        OperationLog::add_operation_log_entry_dbtx(
            self,
            dbtx,
            operation_id,
            account,
            operation_type,
            operation_meta,
        )
        .await
    }

    fn caching_operation_update_stream(
        &self,
        operation_id: OperationId,
        stream_gen: Box<maybe_add_send!(dyn FnOnce() -> BoxStream<'static, serde_json::Value>)>,
        is_terminal: Box<maybe_add_send_sync!(dyn Fn(&serde_json::Value) -> bool)>,
    ) -> BoxStream<'static, serde_json::Value> {
        caching_operation_update_stream(self.db.clone(), operation_id, stream_gen(), is_terminal)
    }
}

/// Wraps an operation update stream such that the last update before it closes
/// is tried to be written to the operation log entry as its outcome — but only
/// if `is_terminal` reports it as a final state of the operation. A stream
/// that ends on a non-terminal update (e.g. an error-path early return in the
/// stream generator) must not have that update cached as the outcome:
/// [`OperationLog::outcome_or_updates`] short-circuits every later subscriber
/// to the cached value, so caching a non-terminal update would freeze the
/// operation's observable state before its actual end.
pub fn caching_operation_update_stream<'a, U, S>(
    db: Database,
    operation_id: OperationId,
    stream: S,
    is_terminal: impl Fn(&U) -> bool + MaybeSend + 'a,
) -> BoxStream<'a, U>
where
    U: Clone + Serialize + Debug + MaybeSend + MaybeSync + 'static,
    S: futures::Stream<Item = U> + MaybeSend + 'a,
{
    let mut stream = Box::pin(stream);
    Box::pin(async_stream::stream! {
        let mut last_update = None;
        while let Some(update) = stream.next().await {
            yield update.clone();
            last_update = Some(update);
        }

        let Some(last_update) = last_update else {
            error!(
                target: LOG_CLIENT,
                "Stream ended without any updates, this should not happen!"
            );
            return;
        };

        if !is_terminal(&last_update) {
            warn!(
                target: LOG_CLIENT,
                ?last_update,
                "Operation update stream ended on a non-terminal update; not caching an outcome"
            );
            return;
        }

        OperationLog::optimistically_set_operation_outcome(&db, operation_id, &last_update).await;
    })
}
