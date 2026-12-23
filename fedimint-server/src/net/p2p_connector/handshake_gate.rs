use std::future::IntoFuture;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fedimint_core::PeerId;
use tokio::sync::Notify;

use super::IP2PConnector;
use crate::net::p2p_connection::DynP2PConnection;

/// Test-only control over when the actual transport handshake may be polled.
#[derive(Debug, Clone, Default)]
pub(super) struct HandshakeGate(Option<Arc<GateState>>);

#[derive(Debug, Default)]
struct GateState {
    entered: AtomicBool,
    release: Notify,
}

impl HandshakeGate {
    pub(super) fn closed() -> Self {
        Self(Some(Arc::default()))
    }

    pub(super) async fn run<F: IntoFuture>(&self, handshake: F) -> F::Output {
        if let Some(gate) = &self.0 {
            gate.entered.store(true, Ordering::Relaxed);
            gate.release.notified().await;
        }
        handshake.await
    }

    /// Accept a normal connection before allowing its handshake to proceed.
    pub(super) async fn check_accept<M>(
        &self,
        connector: &impl IP2PConnector<M>,
    ) -> anyhow::Result<(PeerId, DynP2PConnection<M>)> {
        let mut handshake = tokio::time::timeout(Duration::from_secs(10), connector.accept())
            .await
            .expect("accept must return while authentication is gated")?;
        let gate = self.0.as_ref().expect("gate must be closed");
        assert!(!gate.entered.load(Ordering::Relaxed));
        assert!(futures::poll!(&mut handshake).is_pending());
        assert!(gate.entered.load(Ordering::Relaxed));
        gate.release.notify_one();
        handshake.await
    }
}
