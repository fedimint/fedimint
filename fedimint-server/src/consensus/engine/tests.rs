use fedimint_core::secp256k1::schnorr;
use fedimint_core::{NumPeers, PeerId};

use super::{ScheduledShutdown, ShutdownRequest, due_shutdown, peer_session_signature_channel};

#[test]
fn direct_session_signatures_are_dropped_when_the_queue_is_full() {
    let peers = NumPeers::from(4);
    let (sender, receiver) = peer_session_signature_channel(peers);
    let signature = schnorr::Signature::from_slice(&[1; 64]).unwrap();

    for peer in peers.peer_ids() {
        sender.try_send((peer, signature)).unwrap();
    }

    let extra = (PeerId::from(0), signature);
    assert!(matches!(
        sender.try_send(extra),
        Err(async_channel::TrySendError::Full(_))
    ));

    assert_eq!(receiver.try_recv().unwrap(), extra);
    sender.try_send(extra).unwrap();
}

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
