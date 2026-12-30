//! Provides an abstract network connector interface and multiple
//! implementations

#[cfg(test)]
mod handshake_gate;
mod iroh;
mod tls;

use std::sync::Arc;

use async_trait::async_trait;
use fedimint_core::PeerId;
use fedimint_server_core::dashboard_ui::ConnectionType;

pub use self::iroh::*;
pub use self::tls::*;
use crate::net::p2p_connection::DynP2PConnection;

/// Authentication of one accepted transport. Dropping this future releases it.
pub type IncomingHandshake<'a, M> =
    futures::future::BoxFuture<'a, anyhow::Result<(PeerId, DynP2PConnection<M>)>>;

pub type DynP2PConnector<M> = Arc<dyn IP2PConnector<M>>;

/// Allows to connect to peers and to listen for incoming connections.
/// Connections are message based and should be authenticated and encrypted for
/// production deployments.
#[async_trait]
pub trait IP2PConnector<M>: Send + Sync + 'static {
    fn peers(&self) -> Vec<PeerId>;

    async fn connect(&self, peer: PeerId) -> anyhow::Result<DynP2PConnection<M>>;

    /// Wait only for a transport, leaving authentication to the returned
    /// future.
    async fn accept(&self) -> anyhow::Result<IncomingHandshake<'_, M>>;

    /// Get the connection type for a specific peer
    fn connection_type(&self, peer: PeerId) -> Option<ConnectionType>;

    fn into_dyn(self) -> DynP2PConnector<M>
    where
        Self: Sized,
    {
        Arc::new(self)
    }
}
