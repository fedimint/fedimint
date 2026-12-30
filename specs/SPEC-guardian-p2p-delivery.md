# SPEC-guardian-p2p-delivery: Guardian P2P delivery and reconnection

## Record justification

The P2P connection manager, consensus protocols, DKG setup, and daemon
connection-age configuration share the delivery and reconnection contract, so no
single implementation artifact can own it coherently.

## Delivery and reconnection contract

Guardian P2P is not a reliable message-delivery API. Its bounded queues can drop
messages, and connection failure or retirement can discard in-flight traffic. A
successful send is not an application-level acknowledgement, and the connection
manager neither acknowledges nor replays messages. Reconnecting establishes a
new transport; it does not recover messages from the connection it replaces.

Consensus handles individual message loss through protocol recovery and
retransmission, but it still requires sufficient eventual communication among a
quorum to make progress. Setup/DKG sends messages once and has no recovery for
traffic lost across a reconnect. A disconnect need not lose setup traffic, but
lost traffic can leave setup waiting for a message and require a restart.

DKG disables max-age connection rotation. The send loop checks for replacement
and optional max-age retirement between sends so neither event cancels an active
non-cancel-safe send. A pending send defers retirement until it completes, fails,
or reaches the separate one-minute send timeout. On timeout, the manager fails the
connection and can adopt a queued replacement or reconnect. The timeout can
discard the in-flight message even during DKG. Disabling max-age rotation does
not disable this timeout or make delivery reliable.

When the send half stops for replacement, max-age retirement, or send failure
(including a send timeout), the manager gives the receive half up to five seconds
to finish the frames it already accepted and stop between frames. Shutdown skips this
grace. A drain timeout or receive failure can still discard in-flight work, and a
full incoming queue can still drop a completed frame. This bounded drain
reduces one source of loss; it neither acknowledges delivery nor makes DKG
reconnect-safe.

Setup/DKG exchanges messages in lockstep, so its connections deliver each
peer's messages in the order the peer sent them by reading one frame at a time.
Consensus does not depend on message order, so its connections read up to 64
frames from a peer at once and deliver each message when its frame completes. On
Iroh, where every message has its own stream, this keeps a frame stalled by
packet loss from delaying the messages behind it. After a fresh DKG the guardian
runs consensus over its setup connections, and keeps their order, until it
restarts.

The P2P connection manager must drive send and receive concurrently. Serializing
them can deadlock an otherwise live connection when both peers are blocked by
transport flow control.

This specification refines the guardian networking boundary in
[ARCH-fedimint](ARCH-fedimint.md).
