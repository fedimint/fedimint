use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::Context as _;
use fedimint_connectors::iroh::default_iroh_v1_relay_mode;
use fedimint_connectors::{ConnectorRegistry, ConnectorRegistryBuilder};
use fedimint_core::envs::{
    FM_IROH_DHT_ENABLE_ENV, FM_IROH_N0_DISCOVERY_ENABLE_ENV, FM_IROH_P2P_ENABLE_ENV,
    FM_IROH_PKARR_PUBLISHER_ENABLE_ENV, FM_IROH_PKARR_RESOLVER_ENABLE_ENV,
    FM_IROH_RELAYS_ENABLE_ENV, is_env_var_set, is_env_var_set_opt,
};
use fedimint_core::net::iroh::{IROH_IDLE_TIMEOUT, IROH_KEEP_ALIVE_INTERVAL};
use fedimint_core::secp256k1::SecretKey;
use fedimint_core::util::SafeUrl;
use fedimint_derive_secret::{ChildId, DerivableSecret};
use fedimint_logging::LOG_NET_IROH;
use iroh_next::address_lookup::{AddrFilter, DnsAddressLookup, PkarrPublisher, PkarrResolver};
use iroh_next::endpoint::presets::Minimal;
use iroh_next::endpoint::{BindOpts, Builder, QuicTransportConfig};
use iroh_next::{Endpoint, RelayMode, RelayUrl, TransportAddr};
use tracing::{debug, info, warn};

/// Child key of the separate Iroh 1.0 API identity earlier releases
/// advertised, which stays reachable for clients that stored it.
const IROH_V1_API_CHILD_ID: ChildId = ChildId(0);

fn direct_ip_transports_enabled() -> bool {
    is_env_var_set_opt(FM_IROH_P2P_ENABLE_ENV).unwrap_or(true)
}

/// Apply the same local policy to guardian-origin API connections.
pub(crate) fn guardian_connector_registry_builder() -> ConnectorRegistryBuilder {
    ConnectorRegistry::build_from_server_defaults().iroh_p2p(direct_ip_transports_enabled())
}

/// Apply the local guardian IP transport policy to both Iroh 1.x listeners.
pub(crate) fn configure_iroh_ip_transports(
    builder: Builder,
    bind_addr: SocketAddr,
) -> anyhow::Result<Builder> {
    // Remove the default wildcard sockets, including IPv6. Adding a bind
    // address installs an IP transport again, so do that only when enabled.
    let builder = builder.clear_ip_transports();
    if direct_ip_transports_enabled() {
        builder
            .bind_addr(bind_addr)
            .context("Invalid Iroh bind address")
    } else {
        info!(target: LOG_NET_IROH, "Guardian Iroh 1.x direct IP transports are disabled");
        Ok(builder)
    }
}

/// Also listen on the other IP family, like the Iroh 0.35 API endpoint did,
/// so clients that reached the guardian over it keep doing so. As in 0.35 the
/// socket uses the next port and a failure to bind it is ignored.
fn bind_other_ip_family(builder: Builder, bind_addr: SocketAddr) -> anyhow::Result<Builder> {
    if !direct_ip_transports_enabled() {
        return Ok(builder);
    }

    let port = match bind_addr.port() {
        0 => 0,
        port => port.checked_add(1).unwrap_or(port - 1),
    };

    let other = match bind_addr {
        SocketAddr::V4(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
    };

    builder
        .bind_addr_with_opts(other, BindOpts::default().set_is_required(false))
        .context("Invalid Iroh bind address")
}

/// Derive the transitional Iroh API secret key from the guardian broadcast
/// key.
pub(crate) fn derive_iroh_v1_api_secret_key(broadcast_sk: &SecretKey) -> iroh_next::SecretKey {
    let root = DerivableSecret::new_root(&broadcast_sk.secret_bytes(), b"fedimint-iroh-next");
    let seed: [u8; 32] = root.child_key(IROH_V1_API_CHILD_ID).to_random_bytes();
    iroh_next::SecretKey::from_bytes(&seed)
}

/// Build an Iroh 1.0 server endpoint. With `dual_stack` it also listens on the
/// IP family `bind_addr` does not belong to, see [`bind_other_ip_family`].
pub(crate) async fn build_iroh_v1_endpoint(
    secret_key: iroh_next::SecretKey,
    bind_addr: SocketAddr,
    dual_stack: bool,
    iroh_dns: Option<SafeUrl>,
    iroh_relays: Vec<SafeUrl>,
    alpn: &[u8],
) -> anyhow::Result<Endpoint> {
    let relay_mode = if !is_env_var_set_opt(FM_IROH_RELAYS_ENABLE_ENV).unwrap_or(true) {
        warn!(target: LOG_NET_IROH, "Iroh 1.0 relays are disabled");
        RelayMode::Disabled
    } else if iroh_relays.is_empty() {
        default_iroh_v1_relay_mode()
    } else {
        RelayMode::Custom(
            iroh_relays
                .into_iter()
                .map(|url| RelayUrl::from(url.to_unsafe()))
                .collect(),
        )
    };

    let mut builder = Endpoint::builder(Minimal);

    if let Some(iroh_dns) = iroh_dns.map(SafeUrl::to_unsafe) {
        if is_env_var_set_opt(FM_IROH_PKARR_PUBLISHER_ENABLE_ENV).unwrap_or(true) {
            builder = builder.address_lookup(
                PkarrPublisher::builder(iroh_dns.clone()).addr_filter(guardian_pkarr_addr_filter()),
            );
        } else {
            warn!(target: LOG_NET_IROH, "Iroh 1.0 pkarr publisher is disabled");
        }

        if is_env_var_set_opt(FM_IROH_PKARR_RESOLVER_ENABLE_ENV).unwrap_or(true) {
            builder = builder.address_lookup(PkarrResolver::builder(iroh_dns));
        } else {
            warn!(target: LOG_NET_IROH, "Iroh 1.0 pkarr resolver is disabled");
        }
    }

    if is_env_var_set(FM_IROH_DHT_ENABLE_ENV) {
        debug!(target: LOG_NET_IROH, "Iroh 1.0 DHT is enabled");
        builder = builder.address_lookup(iroh_mainline_address_lookup::DhtAddressLookup::builder());
    } else {
        info!(target: LOG_NET_IROH, "Iroh 1.0 DHT is disabled");
    }

    if is_env_var_set_opt(FM_IROH_N0_DISCOVERY_ENABLE_ENV).unwrap_or(true) {
        if is_env_var_set_opt(FM_IROH_PKARR_PUBLISHER_ENABLE_ENV).unwrap_or(true) {
            builder = builder
                .address_lookup(PkarrPublisher::n0_dns().addr_filter(guardian_pkarr_addr_filter()));
        }
        builder = builder.address_lookup(DnsAddressLookup::n0_dns());

        if is_env_var_set_opt(FM_IROH_PKARR_RESOLVER_ENABLE_ENV).unwrap_or(true) {
            builder = builder.address_lookup(PkarrResolver::n0_dns());
        }
    } else {
        warn!(target: LOG_NET_IROH, "Iroh 1.0 n0 discovery is disabled");
    }

    let transport_config = QuicTransportConfig::builder()
        .max_idle_timeout(Some(
            IROH_IDLE_TIMEOUT
                .try_into()
                .expect("idle timeout fits in IdleTimeout"),
        ))
        .keep_alive_interval(IROH_KEEP_ALIVE_INTERVAL)
        .build();

    let mut builder = configure_iroh_ip_transports(
        builder
            .relay_mode(relay_mode)
            .secret_key(secret_key)
            .alpns(vec![alpn.to_vec()])
            .transport_config(transport_config),
        bind_addr,
    )?;

    if dual_stack {
        builder = bind_other_ip_family(builder, bind_addr)?;
    }

    let endpoint = Box::pin(builder.bind())
        .await
        .context("Failed to bind Iroh 1.0 endpoint")?;

    info!(
        target: LOG_NET_IROH,
        %bind_addr,
        endpoint_id = %endpoint.id(),
        endpoint_id_pkarr = %z32::encode(endpoint.id().as_bytes()),
        "Iroh 1.0 API server endpoint"
    );

    Ok(endpoint)
}

/// Preserve Iroh 0.35's Pkarr publication policy for guardian P2P and API
/// connectivity.
///
/// Prefer relays when available to avoid publishing direct IP addresses. When
/// no relay is available, direct addresses must be published so relay-disabled
/// guardians remain discoverable by endpoint ID.
pub(crate) fn guardian_pkarr_addr_filter() -> AddrFilter {
    AddrFilter::new(|addrs| {
        let publish_relay = addrs.iter().any(TransportAddr::is_relay);
        Cow::Owned(
            addrs
                .iter()
                .filter(|addr| {
                    if publish_relay {
                        addr.is_relay()
                    } else {
                        matches!(addr, TransportAddr::Ip(_))
                    }
                })
                .cloned()
                .collect(),
        )
    })
}

#[cfg(test)]
mod tests;
