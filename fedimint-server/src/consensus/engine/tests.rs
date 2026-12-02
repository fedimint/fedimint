use fedimint_core::PeerId;
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{Database, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::session_outcome::{AcceptedItem, ConsensusItem};

use std::cell::Cell;

use super::{ScheduledShutdown, ShutdownRequest, admit_item, due_shutdown};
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
async fn contribution_is_recorded_only_for_items_not_already_accepted() {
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

    // Runs `admit_item` the way the engine does and reports the decision along
    // with whether a contribution was recorded.
    let mut admit = async |index, item: &ConsensusItem, peer| {
        let recorded = Cell::new(false);
        let decision = admit_item(&mut dbtx, index, item, PeerId::from(peer), || {
            recorded.set(true);
        })
        .await;
        (decision, recorded.get())
    };

    // Nothing was accepted at this index yet: the item is processed and counts.
    let (decision, recorded) = admit(4, &item(1), 0).await;
    assert!(decision.is_none());
    assert!(recorded);

    // The very same item from the same peer is a replay: skipped, not counted.
    let (decision, recorded) = admit(3, &item(1), 0).await;
    assert!(decision.expect("accepted item exists").is_ok());
    assert!(!recorded);

    // A different item, or the same item from another peer, is a conflict:
    // discarded, not counted.
    let (decision, recorded) = admit(3, &item(2), 0).await;
    assert!(decision.expect("accepted item exists").is_err());
    assert!(!recorded);
    let (decision, recorded) = admit(3, &item(1), 1).await;
    assert!(decision.expect("accepted item exists").is_err());
    assert!(!recorded);
}
