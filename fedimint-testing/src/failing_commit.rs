//! A database wrapper for tests that need a commit to fail.
//!
//! [`FailingCommitDatabase`] wraps any [`IRawDatabase`] and behaves exactly
//! like it, except that one chosen commit can be made to fail. It sits where
//! a storage backend such as `RocksDb` sits, below
//! [`fedimint_core::db::Database`], so code under test can't tell it apart
//! from a real database.

use std::fmt;
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use fedimint_core::db::{
    DatabaseError, DatabaseResult, IDatabaseTransactionOps, IDatabaseTransactionOpsCore,
    IRawDatabase, IRawDatabaseTransaction, PrefixStream,
};
use fedimint_core::{apply, async_trait_maybe_send};

/// Wraps a raw database and forwards everything to it, except for the commit
/// chosen with [`Self::fail_commit`].
#[derive(Debug)]
pub struct FailingCommitDatabase<DB> {
    inner: DB,
    plan: FailurePlan,
}

impl<DB: IRawDatabase> FailingCommitDatabase<DB> {
    /// Wraps `inner`. No commit fails until [`Self::fail_commit`] is called.
    pub fn new(inner: DB) -> Self {
        Self {
            inner,
            plan: FailurePlan {
                commits: AtomicUsize::new(0),
                failure: None,
            },
        }
    }

    /// Makes the `nth` commit fail, counting from 1, with the error that
    /// `make_error` builds.
    ///
    /// Every commit that reaches the database is counted, whichever
    /// transaction it comes from, so a test that has other code committing in
    /// the background should expect those commits to be counted too. A failed
    /// commit writes nothing, the same as a real one that fails.
    ///
    /// `make_error` is a function because [`DatabaseError`] can't be cloned.
    /// Calling this again replaces the earlier choice.
    ///
    /// # Panics
    ///
    /// This function panics when `nth` is zero, since no commit is the zeroth
    /// one and the test would silently never fail.
    #[must_use]
    pub fn fail_commit(
        mut self,
        nth: usize,
        make_error: impl Fn() -> DatabaseError + Send + Sync + 'static,
    ) -> Self {
        assert!(0 < nth, "commits are counted from 1");
        self.plan.failure = Some((nth, Box::new(make_error)));
        self
    }
}

/// Counts the commits of a [`FailingCommitDatabase`] and decides which one
/// fails.
struct FailurePlan {
    commits: AtomicUsize,
    failure: Option<(usize, Box<dyn Fn() -> DatabaseError + Send + Sync>)>,
}

impl FailurePlan {
    /// Counts one commit and returns the error it must fail with, if any.
    fn on_commit(&self) -> Option<DatabaseError> {
        let commit = self.commits.fetch_add(1, Ordering::SeqCst) + 1;
        self.failure
            .as_ref()
            .filter(|(nth, _)| *nth == commit)
            .map(|(_, make_error)| make_error())
    }
}

impl fmt::Debug for FailurePlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FailurePlan")
            .field("commits", &self.commits)
            .field("fail_commit", &self.failure.as_ref().map(|(nth, _)| nth))
            .finish()
    }
}

/// A transaction of a [`FailingCommitDatabase`], wrapping a transaction of the
/// database it wraps.
#[derive(Debug)]
pub struct FailingCommitTransaction<'a, Tx> {
    inner: Tx,
    plan: &'a FailurePlan,
}

#[apply(async_trait_maybe_send!)]
impl<DB: IRawDatabase> IRawDatabase for FailingCommitDatabase<DB> {
    type Transaction<'a> = FailingCommitTransaction<'a, DB::Transaction<'a>>;

    async fn begin_transaction<'a>(&'a self) -> Self::Transaction<'a> {
        FailingCommitTransaction {
            inner: self.inner.begin_transaction().await,
            plan: &self.plan,
        }
    }

    fn checkpoint(&self, backup_path: &Path) -> DatabaseResult<()> {
        self.inner.checkpoint(backup_path)
    }
}

#[apply(async_trait_maybe_send!)]
impl<Tx: IRawDatabaseTransaction> IDatabaseTransactionOpsCore for FailingCommitTransaction<'_, Tx> {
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
        self.inner.raw_remove_entry(key).await
    }

    async fn raw_find_by_prefix(&mut self, key_prefix: &[u8]) -> DatabaseResult<PrefixStream<'_>> {
        self.inner.raw_find_by_prefix(key_prefix).await
    }

    async fn raw_find_by_prefix_sorted_descending(
        &mut self,
        key_prefix: &[u8],
    ) -> DatabaseResult<PrefixStream<'_>> {
        self.inner
            .raw_find_by_prefix_sorted_descending(key_prefix)
            .await
    }

    async fn raw_find_by_range(&mut self, range: Range<&[u8]>) -> DatabaseResult<PrefixStream<'_>> {
        self.inner.raw_find_by_range(range).await
    }

    async fn raw_remove_by_prefix(&mut self, key_prefix: &[u8]) -> DatabaseResult<()> {
        self.inner.raw_remove_by_prefix(key_prefix).await
    }
}

impl<Tx: IRawDatabaseTransaction> IDatabaseTransactionOps for FailingCommitTransaction<'_, Tx> {}

#[apply(async_trait_maybe_send!)]
impl<Tx: IRawDatabaseTransaction> IRawDatabaseTransaction for FailingCommitTransaction<'_, Tx> {
    async fn commit_tx(self) -> DatabaseResult<()> {
        if let Some(error) = self.plan.on_commit() {
            // The wrapped transaction is dropped without being committed, so
            // its writes are discarded.
            return Err(error);
        }
        self.inner.commit_tx().await
    }
}

#[cfg(test)]
mod tests;
