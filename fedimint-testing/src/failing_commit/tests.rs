use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};

use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{
    AutocommitError, Database, DatabaseError, IDatabaseTransactionOpsCore as _,
    IRawDatabaseExt as _,
};

use super::FailingCommitDatabase;

fn snapshot_too_old() -> DatabaseError {
    DatabaseError::SnapshotTooOld("snapshot is older than the write history".into())
}

async fn commit_one_write(db: &Database, key: &[u8]) -> Result<(), DatabaseError> {
    let mut dbtx = db.begin_transaction().await;
    dbtx.raw_insert_bytes(key, b"value")
        .await
        .expect("insert is forwarded");
    dbtx.commit_tx_result().await
}

async fn is_stored(db: &Database, key: &[u8]) -> bool {
    db.begin_transaction_nc()
        .await
        .raw_get_bytes(key)
        .await
        .expect("read is forwarded")
        .is_some()
}

/// The wrapper must not change what a database does when nothing is
/// configured to fail, or a test using it would be testing the wrapper.
#[tokio::test]
async fn forwards_reads_and_writes_to_the_wrapped_database() {
    let db = FailingCommitDatabase::new(MemDatabase::new()).into_database();

    commit_one_write(&db, b"key")
        .await
        .expect("no commit is set to fail");

    assert!(
        is_stored(&db, b"key").await,
        "a committed write is visible to the next transaction"
    );
}

/// A test picks the commit to fail so that the commits before and after it
/// can show what the code under test does around the failure.
#[tokio::test]
async fn fails_only_the_chosen_commit_with_the_chosen_error() {
    let db = FailingCommitDatabase::new(MemDatabase::new())
        .fail_commit(2, snapshot_too_old)
        .into_database();

    commit_one_write(&db, b"first")
        .await
        .expect("the first commit is not the chosen one");

    let error = commit_one_write(&db, b"second")
        .await
        .expect_err("the second commit is the chosen one");
    assert!(
        matches!(error, DatabaseError::SnapshotTooOld(_)),
        "the commit fails with the error that was asked for, got {error:?}"
    );

    commit_one_write(&db, b"third")
        .await
        .expect("commits after the chosen one succeed again");
}

/// Code that handles a failed commit relies on the transaction having left
/// no trace, as a real failed commit does.
#[tokio::test]
async fn a_failed_commit_writes_nothing() {
    let db = FailingCommitDatabase::new(MemDatabase::new())
        .fail_commit(1, snapshot_too_old)
        .into_database();

    commit_one_write(&db, b"key")
        .await
        .expect_err("the first commit is the chosen one");

    assert!(
        !is_stored(&db, b"key").await,
        "the write of the failed commit must not be visible"
    );
}

/// Commits are counted from 1, so a zero would never match and the test would
/// quietly never fail. Failing loudly is better.
#[test]
#[should_panic(expected = "commits are counted from 1")]
fn rejects_a_zeroth_commit() {
    let _ = FailingCommitDatabase::new(MemDatabase::new()).fail_commit(0, snapshot_too_old);
}

/// `autocommit` is how code is meant to survive a failed commit, so it is the
/// first thing the wrapper has to work with: the whole operation reruns on a
/// fresh transaction and the write lands.
#[tokio::test]
async fn autocommit_reruns_the_operation_after_a_failed_commit() {
    let db = FailingCommitDatabase::new(MemDatabase::new())
        .fail_commit(1, snapshot_too_old)
        .into_database();
    let attempts = AtomicUsize::new(0);

    db.autocommit(
        |dbtx, _| {
            attempts.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                dbtx.raw_insert_bytes(b"key", b"value")
                    .await
                    .expect("insert is forwarded");
                Ok::<_, Infallible>(())
            })
        },
        None,
    )
    .await
    .expect("the retry commits");

    assert_eq!(
        attempts.load(Ordering::SeqCst),
        2,
        "the operation runs again after the failed commit"
    );
    assert!(is_stored(&db, b"key").await, "the write lands on the retry");
}

/// With an attempt limit, `autocommit` hands the failure back instead of
/// retrying, which is what a caller that must not loop forever relies on.
#[tokio::test]
async fn autocommit_returns_the_failure_once_it_is_out_of_attempts() {
    let db = FailingCommitDatabase::new(MemDatabase::new())
        .fail_commit(1, snapshot_too_old)
        .into_database();

    let error = db
        .autocommit(
            |dbtx, _| {
                Box::pin(async move {
                    dbtx.raw_insert_bytes(b"key", b"value")
                        .await
                        .expect("insert is forwarded");
                    Ok::<_, Infallible>(())
                })
            },
            Some(1),
        )
        .await
        .expect_err("the only attempt is the failing commit");

    assert!(
        matches!(
            error,
            AutocommitError::CommitFailed {
                attempts: 1,
                last_error: DatabaseError::SnapshotTooOld(_),
            }
        ),
        "the failed commit is reported as it happened, got {error:?}"
    );
    assert!(
        !is_stored(&db, b"key").await,
        "nothing was written by the failed attempt"
    );
}
