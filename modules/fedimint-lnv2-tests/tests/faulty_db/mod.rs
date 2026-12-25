//! An in-memory client database that can be slow or fail at chosen points.

use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fedimint_client::db::DbKeyPrefix;
use fedimint_core::db::mem_impl::{MemDatabase, MemTransaction};
use fedimint_core::db::{
    DatabaseError, DatabaseResult, IDatabaseTransactionOps, IDatabaseTransactionOpsCore,
    IRawDatabase, IRawDatabaseTransaction, PrefixStream,
};
use fedimint_core::{apply, async_trait_maybe_send};

#[derive(Debug, Default)]
pub struct Faults {
    delay_client_setup: AtomicBool,
    fail_operation_start: AtomicBool,
}

impl Faults {
    /// Makes the client setup pause between creating the modules and starting
    /// them, where it looks up the chain id.
    pub fn delay_client_setup(&self) {
        self.delay_client_setup.store(true, Ordering::Relaxed);
    }

    /// Makes the next commit fail that adds an operation.
    pub fn fail_next_operation_start(&self) {
        self.fail_operation_start.store(true, Ordering::Relaxed);
    }

    /// Whether the failure asked for has happened.
    pub fn operation_start_failed(&self) -> bool {
        !self.fail_operation_start.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
pub struct FaultyDatabase {
    db: MemDatabase,
    faults: Arc<Faults>,
}

impl FaultyDatabase {
    pub fn faults(&self) -> Arc<Faults> {
        self.faults.clone()
    }
}

#[derive(Debug)]
pub struct FaultyTransaction<'a> {
    dbtx: MemTransaction<'a>,
    faults: &'a Faults,
    adds_operation: bool,
}

#[apply(async_trait_maybe_send!)]
impl IRawDatabase for FaultyDatabase {
    type Transaction<'a> = FaultyTransaction<'a>;

    async fn begin_transaction<'a>(&'a self) -> FaultyTransaction<'a> {
        FaultyTransaction {
            dbtx: self.db.begin_transaction().await,
            faults: &self.faults,
            adds_operation: false,
        }
    }

    fn checkpoint(&self, backup_path: &Path) -> DatabaseResult<()> {
        self.db.checkpoint(backup_path)
    }
}

#[apply(async_trait_maybe_send!)]
impl IDatabaseTransactionOpsCore for FaultyTransaction<'_> {
    async fn raw_insert_bytes(
        &mut self,
        key: &[u8],
        value: &[u8],
    ) -> DatabaseResult<Option<Vec<u8>>> {
        self.adds_operation |= key.first() == Some(&(DbKeyPrefix::OperationLog as u8));
        self.dbtx.raw_insert_bytes(key, value).await
    }

    async fn raw_get_bytes(&mut self, key: &[u8]) -> DatabaseResult<Option<Vec<u8>>> {
        if key.first() == Some(&(DbKeyPrefix::ChainId as u8))
            && self
                .faults
                .delay_client_setup
                .swap(false, Ordering::Relaxed)
        {
            fedimint_core::runtime::sleep(Duration::from_secs(3)).await;
        }
        self.dbtx.raw_get_bytes(key).await
    }

    async fn raw_remove_entry(&mut self, key: &[u8]) -> DatabaseResult<Option<Vec<u8>>> {
        self.dbtx.raw_remove_entry(key).await
    }

    async fn raw_find_by_prefix(&mut self, key_prefix: &[u8]) -> DatabaseResult<PrefixStream<'_>> {
        self.dbtx.raw_find_by_prefix(key_prefix).await
    }

    async fn raw_find_by_prefix_sorted_descending(
        &mut self,
        key_prefix: &[u8],
    ) -> DatabaseResult<PrefixStream<'_>> {
        self.dbtx
            .raw_find_by_prefix_sorted_descending(key_prefix)
            .await
    }

    async fn raw_find_by_range(&mut self, range: Range<&[u8]>) -> DatabaseResult<PrefixStream<'_>> {
        self.dbtx.raw_find_by_range(range).await
    }

    async fn raw_remove_by_prefix(&mut self, key_prefix: &[u8]) -> DatabaseResult<()> {
        self.dbtx.raw_remove_by_prefix(key_prefix).await
    }
}

impl IDatabaseTransactionOps for FaultyTransaction<'_> {}

#[apply(async_trait_maybe_send!)]
impl IRawDatabaseTransaction for FaultyTransaction<'_> {
    async fn commit_tx(self) -> DatabaseResult<()> {
        if self.adds_operation
            && self
                .faults
                .fail_operation_start
                .swap(false, Ordering::Relaxed)
        {
            return Err(DatabaseError::WriteConflict);
        }
        self.dbtx.commit_tx().await
    }
}
