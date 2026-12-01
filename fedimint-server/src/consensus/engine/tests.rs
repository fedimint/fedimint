use fedimint_core::PeerId;
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{Database, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::session_outcome::{AcceptedItem, ConsensusItem};

use super::{ScheduledShutdown, ShutdownRequest, check_replayed_item, due_shutdown};
use crate::consensus::db::AcceptedItemKey;

#[test]
fn shutdown_takes_effect_at_the_first_boundary_at_or_after_its_session() {
    let at = |session| {
        Some(ScheduledShutdown {
            session,
            request: ShutdownRequest::AtSession,
        })
    };
    assert_eq!(due_shutdown(None, 0), None);
    assert_eq!(due_shutdown(at(5), 4), None);
    assert_eq!(due_shutdown(at(5), 5), Some(ShutdownRequest::AtSession));
    // Scheduled while session 5 was completing: the next boundary.
    assert_eq!(due_shutdown(at(5), 6), Some(ShutdownRequest::AtSession));
}

/// Variants this high are not known `ConsensusItem` variants, so they decode
/// back as `Default` without needing module decoders.
fn item(variant: u64) -> ConsensusItem {
    ConsensusItem::Default {
        variant: 99 + variant,
        bytes: vec![],
    }
}

#[tokio::test]
async fn replay_check_tells_new_replayed_and_conflicting_items_apart() {
    let db: Database = MemDatabase::new().into();

    let mut dbtx = db.begin_transaction().await;
    dbtx.insert_entry(
        &AcceptedItemKey(3),
        &AcceptedItem {
            item: item(1),
            peer: PeerId::from(0),
        },
    )
    .await;
    dbtx.commit_tx().await;

    let mut dbtx = db.begin_transaction_nc().await;

    // Nothing was accepted at this index yet, so the item must be processed.
    assert!(
        check_replayed_item(&mut dbtx, 4, &item(1), PeerId::from(0))
            .await
            .is_none()
    );

    // The very same item from the same peer is a replay and is skipped.
    assert!(
        check_replayed_item(&mut dbtx, 3, &item(1), PeerId::from(0))
            .await
            .expect("an accepted item exists at this index")
            .is_ok()
    );

    // A different item, or the same item from another peer, is a conflict.
    assert!(
        check_replayed_item(&mut dbtx, 3, &item(2), PeerId::from(0))
            .await
            .expect("an accepted item exists at this index")
            .is_err()
    );
    assert!(
        check_replayed_item(&mut dbtx, 3, &item(1), PeerId::from(1))
            .await
            .expect("an accepted item exists at this index")
            .is_err()
    );
}
