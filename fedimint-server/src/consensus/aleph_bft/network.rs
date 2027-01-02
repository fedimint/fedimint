use std::sync::{Arc, Mutex};

use async_channel::{Receiver, Sender, TrySendError};
use bitcoin::hashes::{Hash, sha256};
use fedimint_core::PeerId;
use fedimint_core::config::P2PMessage;
use fedimint_core::db::{Database, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::encoding::Encodable;
use fedimint_core::module::SerdeModuleEncoding;
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::net::{DynP2PConnections, Recipient};
use fedimint_core::secp256k1::schnorr;
use fedimint_core::session_outcome::SignedSessionOutcome;
use fedimint_core::util::FmtCompact as _;
use fedimint_logging::LOG_CONSENSUS;
use parity_scale_codec::{Decode, Encode, IoReader};
use tracing::{error, trace, warn};

use super::super::db::SignedSessionOutcomeKey;
use super::super::peer_availability::PeerActivity;
use super::data_provider::UnitData;
use super::keychain::Keychain;

#[cfg(test)]
mod tests;

// Only one session is being completed at a time. Allow a small burst of
// replies without retaining a large backlog of whole session outcomes.
const PENDING_SESSION_OUTCOMES: usize = 4;

type PeerOutcome = (PeerId, SignedSessionOutcome);

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Hasher;

impl aleph_bft::Hasher for Hasher {
    type Hash = [u8; 32];

    fn hash(input: &[u8]) -> Self::Hash {
        input.consensus_hash::<sha256::Hash>().to_byte_array()
    }
}

pub type NetworkData = aleph_bft::NetworkData<
    Hasher,
    UnitData,
    <Keychain as aleph_bft::Keychain>::Signature,
    <Keychain as aleph_bft::MultiKeychain>::PartialMultisignature,
>;

pub struct Network {
    connections: DynP2PConnections<P2PMessage>,
    peer_activity: Arc<Mutex<PeerActivity>>,
    signed_outcomes_sender: Sender<(PeerId, SignedSessionOutcome)>,
    warned_outcome_overflow: bool,
    signatures_sender: Sender<(PeerId, schnorr::Signature)>,
    /// Decoders for module items and transactions in signed session outcomes.
    decoders: ModuleDecoderRegistry,
    db: Database,
}

impl Network {
    pub(in crate::consensus) fn signed_outcome_channel()
    -> (Sender<PeerOutcome>, Receiver<PeerOutcome>) {
        async_channel::bounded(PENDING_SESSION_OUTCOMES)
    }

    /// Connect the Aleph session to guardian P2P and the engine's catch-up
    /// channels.
    pub fn new(
        connections: DynP2PConnections<P2PMessage>,
        peer_activity: Arc<Mutex<PeerActivity>>,
        signed_outcomes_sender: Sender<(PeerId, SignedSessionOutcome)>,
        signatures_sender: Sender<(PeerId, schnorr::Signature)>,
        decoders: ModuleDecoderRegistry,
        db: Database,
    ) -> Self {
        Self {
            connections,
            peer_activity,
            signed_outcomes_sender,
            warned_outcome_overflow: false,
            signatures_sender,
            decoders,
            db,
        }
    }
}

#[async_trait::async_trait]
impl aleph_bft::Network<NetworkData> for Network {
    fn send(&self, network_data: NetworkData, recipient: aleph_bft::Recipient) {
        // convert from aleph_bft::Recipient to session::Recipient
        let recipient = match recipient {
            aleph_bft::Recipient::Node(node_index) => {
                // Aleph echoes back node indices taken from messages we received, so this
                // index may have been chosen by a peer and may not name a peer at all.
                let Some(peer_id) = super::to_peer_id(node_index) else {
                    trace!(
                        target: LOG_CONSENSUS,
                        ?node_index,
                        "Dropping Aleph BFT message addressed to an invalid node index"
                    );

                    return;
                };

                Recipient::Peer(peer_id)
            }
            aleph_bft::Recipient::Everyone => Recipient::Everyone,
        };

        self.connections
            .send(recipient, P2PMessage::Aleph(network_data.encode()));
    }

    async fn next_event(&mut self) -> Option<NetworkData> {
        loop {
            let (peer_id, message) = self.connections.receive().await?;

            match message {
                P2PMessage::Aleph(bytes) => {
                    self.peer_activity.lock().expect("poisoned").heard(
                        peer_id,
                        fedimint_core::time::duration_since_epoch().as_secs(),
                    );

                    match NetworkData::decode(&mut IoReader(bytes.as_slice())) {
                        Ok(network_data) => {
                            // in order to bound the RAM consumption of a session we have to bound
                            // the size of an individual unit in memory
                            if network_data.included_data().iter().all(UnitData::is_valid) {
                                return Some(network_data);
                            }

                            error!(
                                target: LOG_CONSENSUS,
                                %peer_id,
                                "Received invalid unit data"
                            );
                        }
                        Err(err) => {
                            error!(
                                target: LOG_CONSENSUS,
                                %peer_id,
                                err = %err.fmt_compact(),
                                "Failed to decode Aleph BFT network data"
                            );
                        }
                    }
                }
                P2PMessage::SessionSignature(signature) => {
                    // The unbounded session channel may close before Aleph stops.
                    let _ = self.signatures_sender.try_send((peer_id, signature));
                }
                P2PMessage::SessionIndex(their_session) => {
                    if let Some(outcome) = self
                        .db
                        .begin_transaction_nc()
                        .await
                        .get_value(&SignedSessionOutcomeKey(their_session))
                        .await
                    {
                        self.connections.send(
                            Recipient::Peer(peer_id),
                            P2PMessage::SignedSessionOutcome(SerdeModuleEncoding::from(&outcome)),
                        );
                    }
                }
                P2PMessage::SignedSessionOutcome(encoded_outcome) => {
                    match encoded_outcome.try_into_inner(&self.decoders) {
                        Ok(outcome) => {
                            // Drop the reply if the queue is full or closed. Waiting for space
                            // here would block Aleph traffic; API catch-up can recover the session.
                            if let Err(TrySendError::Full(_)) =
                                self.signed_outcomes_sender.try_send((peer_id, outcome))
                                && !self.warned_outcome_overflow
                            {
                                self.warned_outcome_overflow = true;
                                warn!(
                                    target: LOG_CONSENSUS,
                                    %peer_id,
                                    "Dropping signed session outcome because the pending outcome queue is full"
                                );
                            }
                        }
                        Err(err) => {
                            error!(
                                target: LOG_CONSENSUS,
                                %peer_id,
                                err = %err.fmt_compact(),
                                "Failed to decode SignedSessionOutcome"
                            );
                        }
                    }
                }
                message => {
                    error!(
                        target: LOG_CONSENSUS,
                        %peer_id,
                        ?message,
                        "Received unexpected p2p message variant"
                    );
                }
            }
        }
    }
}
