use fedimint_core::secp256k1::schnorr;
use fedimint_core::{NumPeers, PeerId};

use super::peer_session_signature_channel;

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
