//! Implements a connection manager for communication with other federation
//! members
//!
//! The main interface is [`fedimint_core::net::IP2PConnections`] and
//! its main implementation is [`ReconnectP2PConnections`], see these for
//! details.

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::anyhow;
use async_channel::{Receiver, Sender, bounded};
use async_trait::async_trait;
use fedimint_core::PeerId;
use fedimint_core::net::{IP2PConnections, Recipient};
use fedimint_core::task::{TaskGroup, sleep};
use fedimint_core::util::FmtCompact;
use fedimint_core::util::backoff_util::{FibonacciBackoff, api_networking_backoff};
use fedimint_logging::{LOG_CONSENSUS, LOG_NET_PEER};
use fedimint_server_core::dashboard_ui::P2PConnectionStatus;
use futures::future::select_all;
use futures::stream::FuturesUnordered;
use futures::{FutureExt, StreamExt};
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep_until, timeout};
use tracing::{Instrument, debug, info, info_span, warn};

use crate::metrics::{PEER_CONNECT_COUNT, PEER_DISCONNECT_COUNT, PEER_MESSAGES_COUNT};
use crate::net::p2p_connection::{DynConnectionStatusUpdates, DynP2PConnection};
use crate::net::p2p_connector::DynP2PConnector;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P2PConnectionState {
    /// Current connection metadata, or `None` if disconnected.
    pub connected: Option<P2PConnectionStatus>,
    /// Last disconnect/connect error observed while disconnected.
    pub last_error: Option<String>,
}

pub type P2PStatusSenders = BTreeMap<PeerId, watch::Sender<P2PConnectionState>>;
pub type P2PStatusReceivers = BTreeMap<PeerId, watch::Receiver<P2PConnectionState>>;

pub fn p2p_status_channels(peers: Vec<PeerId>) -> (P2PStatusSenders, P2PStatusReceivers) {
    let mut senders = BTreeMap::new();
    let mut receivers = BTreeMap::new();

    for peer in peers {
        let (sender, receiver) = watch::channel(P2PConnectionState {
            connected: None,
            last_error: None,
        });

        senders.insert(peer, sender);
        receivers.insert(peer, receiver);
    }

    (senders, receivers)
}

/// Whether messages from a peer must reach the application in the order the
/// peer sent them.
///
/// Iroh sends every message on its own QUIC stream, so a lost packet only
/// delays the stream it belongs to. Reading one stream at a time stalls every
/// later message from that peer behind it for at least a round trip, which is
/// the price of keeping the peer's send order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2PMessageOrder {
    /// Read one frame at a time. Setup and DKG need this: they exchange
    /// messages in lockstep and reject a message from a later step.
    Sent,
    /// Read up to [`MAX_FRAMES_IN_FLIGHT`] frames concurrently and deliver each
    /// message as soon as its frame is complete. Consensus needs no order: it
    /// already tolerates lost messages and recovers them itself.
    Arrival,
}

/// How many frames from one peer the receive half reads at once when message
/// order does not matter.
///
/// It stays below the 100 concurrent unidirectional streams QUIC allows a
/// peer by default, so the peer is never limited by this rather than by the
/// transport, and bounds the work a single peer can keep in flight.
const MAX_FRAMES_IN_FLIGHT: usize = 64;

impl P2PMessageOrder {
    fn max_frames_in_flight(self) -> usize {
        match self {
            P2PMessageOrder::Sent => 1,
            P2PMessageOrder::Arrival => MAX_FRAMES_IN_FLIGHT,
        }
    }
}

#[derive(Clone)]
pub struct ReconnectP2PConnections<M> {
    connections: BTreeMap<PeerId, P2PConnection<M>>,
}

impl<M: Send + 'static> ReconnectP2PConnections<M> {
    pub fn new(
        identity: PeerId,
        connector: DynP2PConnector<M>,
        task_group: &TaskGroup,
        status_senders: P2PStatusSenders,
        max_connection_age: Option<Duration>,
        message_order: P2PMessageOrder,
    ) -> Self {
        let mut connection_senders = BTreeMap::new();
        let mut connections = BTreeMap::new();

        for peer_id in connector.peers() {
            assert_ne!(peer_id, identity);

            let (connection_sender, connection_receiver) = bounded(4);

            let connection = P2PConnection::new(
                identity,
                peer_id,
                connector.clone(),
                connection_receiver,
                status_senders
                    .get(&peer_id)
                    .expect("No p2p status sender for peer")
                    .clone(),
                max_connection_age,
                message_order,
                task_group,
            );

            connection_senders.insert(peer_id, connection_sender);
            connections.insert(peer_id, connection);
        }

        task_group.spawn_cancellable("handle-incoming-p2p-connections", async move {
            info!(target: LOG_NET_PEER, "Starting listening task for p2p connections");

            loop {
                match connector.accept().await {
                    Ok((peer, connection)) => {
                        if connection_senders
                            .get_mut(&peer)
                            .expect("Authenticating connectors dont return unknown peers")
                            .send(connection)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    },
                    Err(err) => {
                        warn!(target: LOG_NET_PEER, our_id = %identity, err = %err.fmt_compact(), "Error while opening incoming connection");
                    }
                }
            }

            info!(target: LOG_NET_PEER, "Shutting down listening task for p2p connections");
        });

        ReconnectP2PConnections { connections }
    }
}

#[async_trait]
impl<M: Clone + Send + 'static> IP2PConnections<M> for ReconnectP2PConnections<M> {
    fn send(&self, recipient: Recipient, message: M) {
        match recipient {
            Recipient::Everyone => {
                for connection in self.connections.values() {
                    connection.try_send(message.clone());
                }
            }
            Recipient::Peer(peer) => match self.connections.get(&peer) {
                Some(connection) => {
                    connection.try_send(message);
                }
                _ => {
                    warn!(target: LOG_NET_PEER, "No connection for peer {peer}");
                }
            },
        }
    }

    async fn receive(&self) -> Option<(PeerId, M)> {
        select_all(self.connections.iter().map(|(&peer, connection)| {
            Box::pin(connection.receive().map(move |m| m.map(|m| (peer, m))))
        }))
        .await
        .0
    }

    async fn receive_from_peer(&self, peer: PeerId) -> Option<M> {
        self.connections
            .get(&peer)
            .expect("No connection found for peer")
            .receive()
            .await
    }
}

#[derive(Clone)]
struct P2PConnection<M> {
    outgoing_sender: Sender<M>,
    incoming_receiver: Receiver<M>,
}

impl<M: Send + 'static> P2PConnection<M> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        our_id: PeerId,
        peer_id: PeerId,
        connector: DynP2PConnector<M>,
        incoming_connections: Receiver<DynP2PConnection<M>>,
        status_sender: watch::Sender<P2PConnectionState>,
        max_connection_age: Option<Duration>,
        message_order: P2PMessageOrder,
        task_group: &TaskGroup,
    ) -> P2PConnection<M> {
        // We use small message queues here to avoid outdated messages such as requests
        // for signed session outcomes to queue up while a peer is disconnected. The
        // consensus expects an unreliable networking layer and will resend lost
        // messages accordingly. Furthermore, during the DKG there will never be more
        // than two messages in those channels at once, due to its sequential
        // nature there.
        let (outgoing_sender, outgoing_receiver) = bounded(5);
        let (incoming_sender, incoming_receiver) = bounded(5);

        task_group.spawn_cancellable(
            format!("io-state-machine-{peer_id}"),
            async move {
                info!(target: LOG_NET_PEER, "Starting peer connection state machine");

                let mut state_machine = P2PConnectionStateMachine {
                    common: P2PConnectionSMCommon {
                        incoming_sender,
                        outgoing_receiver,
                        our_id_str: our_id.to_string(),
                        our_id,
                        peer_id_str: peer_id.to_string(),
                        peer_id,
                        connector,
                        incoming_connections,
                        status_sender,
                        max_connection_age,
                        connection_deadline: None,
                        message_order,
                    },
                    state: P2PConnectionSMState::Disconnected {
                        backoff: api_networking_backoff(),
                        last_error: None,
                    },
                };

                while let Some(sm) = state_machine.state_transition().await {
                    state_machine = sm;
                }

                info!(target: LOG_NET_PEER, "Shutting down peer connection state machine");
            }
            .instrument(info_span!("io-state-machine", ?peer_id)),
        );

        P2PConnection {
            outgoing_sender,
            incoming_receiver,
        }
    }

    fn try_send(&self, message: M) {
        if self.outgoing_sender.try_send(message).is_err() {
            debug!(target: LOG_NET_PEER, "Outgoing message channel is full");
        }
    }

    async fn receive(&self) -> Option<M> {
        self.incoming_receiver.recv().await.ok()
    }
}

struct P2PConnectionStateMachine<M> {
    state: P2PConnectionSMState<M>,
    common: P2PConnectionSMCommon<M>,
}

struct P2PConnectionSMCommon<M> {
    incoming_sender: async_channel::Sender<M>,
    outgoing_receiver: async_channel::Receiver<M>,
    our_id: PeerId,
    our_id_str: String,
    peer_id: PeerId,
    peer_id_str: String,
    connector: DynP2PConnector<M>,
    incoming_connections: Receiver<DynP2PConnection<M>>,
    status_sender: watch::Sender<P2PConnectionState>,
    /// Request connection retirement after this age so it is re-established.
    ///
    /// The send loop checks the deadline between sends; disabled if `None`.
    max_connection_age: Option<Duration>,
    /// Deadline after which the send loop requests max-age retirement; set when
    /// a new connection is established.
    connection_deadline: Option<Instant>,
    message_order: P2PMessageOrder,
}

enum P2PConnectionSMState<M> {
    Disconnected {
        backoff: FibonacciBackoff,
        last_error: Option<String>,
    },
    Connected(DynP2PConnection<M>),
}

/// How often live connection metadata (currently only the round-trip time) is
/// re-published while a connection stays up.
const METADATA_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// How long a halted send half waits for a frame that is already being read.
/// A peer that stalls part way through a frame must not hold the state machine
/// forever, so the wait is bounded. The same grace was proposed for both halves
/// in #9121.
const RECEIVE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound for sending a single message. P2P messages are small compared
/// to what a live connection moves in this time, so a send that takes longer
/// means the peer no longer reads the connection.
const SEND_TIMEOUT: Duration = Duration::from_mins(1);

/// Why the send half of the connection stopped.
enum SendHalt<M> {
    /// The state machine is shutting down.
    Shutdown,
    /// The connection failed and should be re-established.
    Failed(anyhow::Error),
    /// The peer opened a replacement connection that supersedes this one.
    Replaced(DynP2PConnection<M>),
    /// The connection exceeded the maximum age and should be re-established.
    MaxAge,
}

enum ReceiveHalt {
    /// The connection failed and should be re-established.
    Failed(anyhow::Error),
    /// The send half halted and the receive half stopped between frames.
    Stopped,
}

impl<M: Send + 'static> P2PConnectionStateMachine<M> {
    async fn state_transition(mut self) -> Option<Self> {
        match self.state {
            P2PConnectionSMState::Disconnected {
                backoff,
                last_error,
            } => {
                self.common.status_sender.send_replace(P2PConnectionState {
                    connected: None,
                    last_error,
                });

                self.common.transition_disconnected(backoff).await
            }
            P2PConnectionSMState::Connected(connection) => {
                // Subscribe before taking the snapshot so an update racing with
                // the snapshot remains queued for the connected transition.
                let status_updates = connection.connection_status_updates();

                self.common.refresh_status(&connection);

                self.common
                    .transition_connected(connection, status_updates)
                    .await
            }
        }
        .map(|state| P2PConnectionStateMachine {
            common: self.common,
            state,
        })
    }
}

impl<M: Send + 'static> P2PConnectionSMCommon<M> {
    async fn transition_connected(
        &mut self,
        connection: DynP2PConnection<M>,
        mut status_updates: Option<DynConnectionStatusUpdates>,
    ) -> Option<P2PConnectionSMState<M>> {
        // The send and receive halves are driven as two long-lived futures during
        // ordinary operation. Multiplexing a single send and a single receive in
        // one `select!` meant that a send parked on transport flow control could
        // no longer poll `receive`, so two peers that both started writing a
        // message larger than the transport window deadlocked permanently and
        // silently.
        //
        // Interleaving reads inside the parked send is *not* sufficient: it just
        // turns a write/write deadlock into a read/read one. The halves have to
        // be genuinely concurrent.
        //
        // The send half checks for replacement and max-age retirement between
        // messages, so neither event cancels an active non-cancel-safe send.
        // A pending send defers retirement until it completes, fails, or exceeds
        // SEND_TIMEOUT; a send timeout fails the connection.
        //
        // When the send half halts, allow the receive half up to
        // RECEIVE_DRAIN_TIMEOUT to finish its current frame and stop between
        // frames. Shutdown skips this grace. A timeout or connection failure can
        // still discard in-flight traffic; this is not a delivery guarantee.
        // See `SPEC-guardian-p2p-delivery`.
        let send_loop = Self::send_loop(
            &connection,
            &self.outgoing_receiver,
            &self.incoming_connections,
            self.connection_deadline,
            &self.our_id_str,
            &self.peer_id_str,
        );
        let stop_receiving = Notify::new();

        let receive_loop = Self::receive_loop(
            &connection,
            &self.incoming_sender,
            &stop_receiving,
            self.message_order.max_frames_in_flight(),
            &self.our_id_str,
            &self.peer_id_str,
        );

        tokio::pin!(send_loop, receive_loop);

        loop {
            tokio::select! {
                halt = &mut send_loop => {
                    // Frames may be part way through `read_to_end`, which is not
                    // cancel-safe, so give the receive half bounded time to stop
                    // between frames rather than dropping it immediately.
                    // Shutdown skips the grace: nothing reads the incoming queue
                    // after it.
                    if !matches!(halt, SendHalt::Shutdown) {
                        stop_receiving.notify_one();

                        let _ = timeout(RECEIVE_DRAIN_TIMEOUT, &mut receive_loop).await;
                    }

                    return match halt {
                        SendHalt::Shutdown => None,
                        SendHalt::Failed(e) => Some(self.disconnect(e)),
                        SendHalt::MaxAge => {
                            Some(self.disconnect(anyhow!("Connection exceeded the maximum age")))
                        }
                        SendHalt::Replaced(connection) => {
                            info!(target: LOG_NET_PEER, "Connected to peer");

                            self.connection_deadline =
                                self.max_connection_age.map(|age| Instant::now() + age);

                            Some(P2PConnectionSMState::Connected(connection))
                        }
                    };
                },
                halt = &mut receive_loop => {
                    return Some(self.disconnect(match halt {
                        ReceiveHalt::Failed(e) => e,
                        ReceiveHalt::Stopped => anyhow!("Receive half stopped unprompted"),
                    }));
                },
                Some(()) = async {
                    match status_updates.as_mut() {
                        Some(status_updates) => status_updates.next().await,
                        None => std::future::pending().await,
                    }
                } => {
                    self.refresh_status(&connection);
                },
                () = sleep(METADATA_REFRESH_INTERVAL) => {
                    // Connection metadata used to be refreshed as a side effect
                    // of every message, which the long-lived halves no longer
                    // provide. Only `rtt` needs this; transport changes still
                    // arrive on the status update stream above.
                    self.refresh_status(&connection);
                },
            }
        }
    }

    /// Drains the outgoing queue onto the connection.
    ///
    /// Checks for replacement and max-age retirement between sends, so neither
    /// event cancels an active non-cancel-safe `send`. Each send has a
    /// [`SEND_TIMEOUT`] limit; exceeding it fails the connection and can lose
    /// the message in flight. This loop does not acknowledge delivery or
    /// recover messages after reconnecting. See
    /// `SPEC-guardian-p2p-delivery`.
    async fn send_loop(
        connection: &DynP2PConnection<M>,
        outgoing_receiver: &Receiver<M>,
        incoming_connections: &Receiver<DynP2PConnection<M>>,
        connection_deadline: Option<Instant>,
        our_id_str: &str,
        peer_id_str: &str,
    ) -> SendHalt<M> {
        loop {
            // All branches are cancel-safe: `recv` on an async channel does not
            // take an item unless it completes and the timer holds no state.
            let message = tokio::select! {
                message = outgoing_receiver.recv() => match message {
                    Ok(message) => message,
                    Err(..) => return SendHalt::Shutdown,
                },
                connection = incoming_connections.recv() => return match connection {
                    Ok(connection) => SendHalt::Replaced(connection),
                    Err(..) => SendHalt::Shutdown,
                },
                () = async {
                    match connection_deadline {
                        Some(deadline) => sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => return SendHalt::MaxAge,
            };

            PEER_MESSAGES_COUNT
                .with_label_values(&[our_id_str, peer_id_str, "outgoing"])
                .inc();

            // A peer that stops reading this connection, for example because
            // it moved to a newer connection to us, parks the send for good
            // while keepalives hold the connection open. Bound it, so the link
            // is re-established instead of looking connected while every
            // further message is dropped.
            match timeout(SEND_TIMEOUT, connection.send(message)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return SendHalt::Failed(e),
                Err(_) => {
                    return SendHalt::Failed(anyhow!(
                        "Sending a message did not complete within {SEND_TIMEOUT:?}"
                    ));
                }
            }
        }
    }

    /// Drains the connection into the incoming queue until the connection fails
    /// or the send half requests a stop between frames.
    ///
    /// Up to `max_frames_in_flight` frames are read at once, and each message
    /// is delivered when its frame is complete, so a single frame in flight
    /// keeps the peer's send order.
    async fn receive_loop(
        connection: &DynP2PConnection<M>,
        incoming_sender: &Sender<M>,
        stop: &Notify,
        max_frames_in_flight: usize,
        our_id_str: &str,
        peer_id_str: &str,
    ) -> ReceiveHalt {
        let mut frames_in_flight = FuturesUnordered::new();
        let mut stopping = false;

        loop {
            if stopping && frames_in_flight.is_empty() {
                return ReceiveHalt::Stopped;
            }

            // `receive` is cancel-safe, `read_to_end` is not, so a stop request
            // only ends the loop once the frames already accepted are read. The
            // caller can still cancel this loop on drain timeout or shutdown.
            tokio::select! {
                biased;
                () = stop.notified(), if !stopping => stopping = true,
                Some(message) = frames_in_flight.next() => match message {
                    Ok(message) => {
                        PEER_MESSAGES_COUNT
                            .with_label_values(&[our_id_str, peer_id_str, "incoming"])
                            .inc();

                        if incoming_sender.try_send(message).is_err() {
                            debug!(target: LOG_NET_PEER, "Incoming message channel is full");
                        }
                    }
                    Err(e) => return ReceiveHalt::Failed(e),
                },
                frame = connection.receive(),
                    if !stopping && frames_in_flight.len() < max_frames_in_flight =>
                {
                    match frame {
                        Ok(mut frame) => {
                            frames_in_flight.push(async move { frame.read_to_end().await });
                        }
                        Err(e) => return ReceiveHalt::Failed(e),
                    }
                },
            }
        }
    }

    /// Publishes a fresh metadata snapshot for the live connection.
    ///
    /// Refreshing in place rather than re-entering the connected state means a
    /// send already in flight is never cancelled by a status event.
    fn refresh_status(&self, connection: &DynP2PConnection<M>) {
        let status = P2PConnectionStatus {
            conn_type: connection
                .connection_type()
                .or_else(|| self.connector.connection_type(self.peer_id)),
            rtt: connection.rtt(),
        };

        self.status_sender.send_replace(P2PConnectionState {
            connected: Some(status),
            last_error: None,
        });
    }

    fn disconnect(&self, error: anyhow::Error) -> P2PConnectionSMState<M> {
        let last_error = error.fmt_compact().to_string();

        info!(
            target: LOG_NET_PEER,
            error = %last_error,
            "Disconnected from peer"
        );

        PEER_DISCONNECT_COUNT
            .with_label_values(&[&self.our_id_str, &self.peer_id_str])
            .inc();

        P2PConnectionSMState::Disconnected {
            backoff: api_networking_backoff(),
            last_error: Some(last_error),
        }
    }

    async fn transition_disconnected(
        &mut self,
        mut backoff: FibonacciBackoff,
    ) -> Option<P2PConnectionSMState<M>> {
        tokio::select! {
            connection = self.incoming_connections.recv() => {
                PEER_CONNECT_COUNT
                    .with_label_values(&[self.our_id_str.as_str(), self.peer_id_str.as_str(), "incoming"])
                    .inc();

                info!(target: LOG_NET_PEER, "Connected to peer");

                self.connection_deadline = self.max_connection_age.map(|age| Instant::now() + age);

                Some(P2PConnectionSMState::Connected(connection.ok()?))
            },
            // to prevent "reconnection ping-pongs", only the side with lower PeerId reconnects
            () = sleep(backoff.next().expect("Unlimited retries")), if self.our_id < self.peer_id => {
                info!(target: LOG_NET_PEER, "Attempting to reconnect to peer");

                match self.connector.connect(self.peer_id).await {
                    Ok(connection) => {
                        PEER_CONNECT_COUNT
                            .with_label_values(&[self.our_id_str.as_str(), self.peer_id_str.as_str(), "outgoing"])
                            .inc();

                        info!(target: LOG_NET_PEER, "Connected to peer");

                        self.connection_deadline = self.max_connection_age.map(|age| Instant::now() + age);

                        Some(P2PConnectionSMState::Connected(connection))
                    }
                    Err(e) => {
                        let last_error = e.fmt_compact().to_string();

                        warn!(
                            target: LOG_CONSENSUS,
                            error = %last_error,
                            "Failed to connect to peer"
                        );

                        Some(P2PConnectionSMState::Disconnected {
                            backoff,
                            last_error: Some(last_error),
                        })
                    }
                }
            },
        }
    }
}
