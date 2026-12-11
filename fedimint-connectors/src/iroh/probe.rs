//! Step-by-step reachability probe for a single iroh API endpoint.
//!
//! A regular client only reports that a request failed or was slow. This probe
//! runs the phases of reaching a guardian one at a time on a fresh endpoint
//! (address lookup, relay HTTPS reachability, QUIC handshake, API requests,
//! idle hold) and times each of them, so a degraded relay can be told apart
//! from missing address records or a slow guardian.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use fedimint_core::module::{ApiMethod, ApiRequestErased};
use fedimint_core::runtime;
use fedimint_core::time::now;
use fedimint_core::util::{FmtCompact as _, SafeUrl};
use futures::StreamExt as _;
use iroh::NodeId;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::watch;

use super::IrohConnector;
use crate::IGuardianConnection as _;

/// Which of the two iroh wire versions to probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IrohStack {
    /// Iroh 0.35
    Stable,
    /// Iroh 1.x
    Next,
}

/// Parameters of a single [`iroh_probe`] run.
#[derive(Debug, Clone)]
pub struct IrohProbeOpts {
    /// `iroh://<node-id>` url of the endpoint to probe
    pub url: SafeUrl,
    pub stack: IrohStack,
    /// Custom pkarr relay to resolve addresses with, in addition to the
    /// defaults
    pub iroh_dns: Option<SafeUrl>,
    pub iroh_enable_dht: bool,
    /// Whether the 1.x endpoint may use IP transports at all
    pub iroh_p2p: bool,
    /// How long to collect address records for
    pub lookup_timeout: Duration,
    pub connect_timeout: Duration,
    /// Number of API requests to send over the established connection
    pub requests: usize,
    pub request_interval: Duration,
    pub request_timeout: Duration,
    pub method: ApiMethod,
    pub params: Value,
    /// How long to keep the connection open without sending requests
    pub hold: Duration,
}

/// One address record returned by an address lookup service.
#[derive(Debug, Clone, Serialize)]
pub struct IrohProbeLookup {
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub relay_urls: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub direct_addrs: Vec<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A plain HTTPS request to a relay's `/ping` route.
///
/// This only shows that the relay's HTTP frontend answers, not that it
/// forwards packets.
#[derive(Debug, Clone, Serialize)]
pub struct IrohProbeRelayPing {
    pub relay_url: String,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IrohProbeConnect {
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IrohProbeRequest {
    /// Milliseconds since the connection was established
    pub at_ms: u64,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<usize>,
    /// The response itself, if it is small enough to be worth showing
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A network path of the probed connection.
#[derive(Debug, Clone, Serialize)]
pub struct IrohProbePath {
    /// `direct` or `relay`
    pub kind: &'static str,
    pub remote: String,
    /// Whether application data is currently sent over this path
    pub selected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
}

/// QUIC-level counters of the probed connection.
#[derive(Debug, Clone, Default, Serialize)]
pub struct IrohProbeStats {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    pub sent_packets: u64,
    pub lost_packets: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub congestion_events: Option<u64>,
    pub udp_tx_bytes: u64,
    pub udp_rx_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct IrohProbeHold {
    pub held_ms: u64,
    /// Set if the connection closed while being held
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed: Option<String>,
}

/// Everything a single [`iroh_probe`] run observed.
#[derive(Debug, Clone, Serialize)]
pub struct IrohProbeReport {
    pub stack: IrohStack,
    pub node_id: String,
    pub lookup: Vec<IrohProbeLookup>,
    pub relay_pings: Vec<IrohProbeRelayPing>,
    pub connect: IrohProbeConnect,
    pub requests: Vec<IrohProbeRequest>,
    /// Paths right after the last request, or whatever the endpoint learned
    /// about the remote if the connection failed
    pub paths: Vec<IrohProbePath>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats: Option<IrohProbeStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold: Option<IrohProbeHold>,
}

impl IrohProbeReport {
    /// The connection was established and every request got a response.
    pub fn is_healthy(&self) -> bool {
        self.connect.error.is_none()
            && self.requests.iter().all(|request| request.error.is_none())
            && self.hold.as_ref().is_none_or(|hold| hold.closed.is_none())
    }
}

/// Responses longer than this are reported by size only.
const MAX_SHOWN_RESPONSE_BYTES: usize = 256;

/// The parts of a connection the probe needs, for either iroh version.
enum ProbeConnection {
    Stable(iroh::endpoint::Connection),
    Next(iroh_next::endpoint::Connection),
}

fn elapsed_ms(since: SystemTime) -> u64 {
    // A clock stepping backwards reads as no time having passed.
    let elapsed = now().duration_since(since).unwrap_or_default();
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Probe a single iroh API endpoint over one iroh version.
///
/// Every call binds fresh iroh endpoints, so the result reflects what a newly
/// started client experiences rather than state cached by earlier attempts.
/// Failures of individual phases are reported in the returned
/// [`IrohProbeReport`]; an error is returned only if the probe could not be
/// set up at all.
pub async fn iroh_probe(opts: IrohProbeOpts) -> anyhow::Result<IrohProbeReport> {
    let node_id = IrohConnector::node_id_from_url(&opts.url)?;
    let (path_change, _) = watch::channel(0);
    let connector = IrohConnector::new(
        opts.iroh_dns.clone(),
        opts.iroh_enable_dht,
        opts.iroh_p2p,
        Arc::new(path_change),
    )
    .await?;

    let lookup = match opts.stack {
        IrohStack::Stable => lookup_stable(&connector, node_id, opts.lookup_timeout).await,
        IrohStack::Next => lookup_next(&connector, node_id, opts.lookup_timeout).await,
    };

    let relay_urls = lookup
        .iter()
        .flat_map(|record| record.relay_urls.iter().cloned())
        .collect::<BTreeSet<_>>();
    let relay_pings = futures::future::join_all(relay_urls.into_iter().map(ping_relay)).await;

    let connection_override = connector.connection_overrides.get(&node_id).cloned();
    let connect_started = now();
    let connection = runtime::timeout(opts.connect_timeout, async {
        match opts.stack {
            IrohStack::Stable => connector
                .make_new_connection_stable(node_id, connection_override)
                .await
                .map(ProbeConnection::Stable),
            IrohStack::Next => connector
                .make_new_connection_next(&connector.next, node_id, connection_override)
                .await
                .map(ProbeConnection::Next),
        }
    })
    .await;
    let connect_elapsed_ms = elapsed_ms(connect_started);

    let mut report = IrohProbeReport {
        stack: opts.stack,
        node_id: node_id.to_string(),
        lookup,
        relay_pings,
        connect: IrohProbeConnect {
            elapsed_ms: connect_elapsed_ms,
            error: None,
        },
        requests: Vec::new(),
        paths: Vec::new(),
        stats: None,
        hold: None,
    };

    let connect_error = match connection {
        Ok(Ok(connection)) => Ok(connection),
        Ok(Err(err)) => Err(err.fmt_compact().to_string()),
        Err(_) => Err(format!("timed out after {:?}", opts.connect_timeout)),
    };
    let connection = match connect_error {
        Ok(connection) => connection,
        Err(error) => {
            report.connect.error = Some(error);
            if opts.stack == IrohStack::Stable {
                report.paths = stable_paths(&connector, node_id);
            }
            return Ok(report);
        }
    };

    let connected_at = now();
    for i in 0..opts.requests {
        if i != 0 {
            runtime::sleep(opts.request_interval).await;
        }
        report
            .requests
            .push(probe_request(&connection, &opts, connected_at).await);
    }

    report.paths = connection.paths(&connector, node_id);
    report.stats = Some(connection.stats());

    if opts.hold > Duration::ZERO {
        let hold_started = now();
        let closed = runtime::timeout(opts.hold, connection.closed()).await.ok();
        report.hold = Some(IrohProbeHold {
            held_ms: elapsed_ms(hold_started),
            closed,
        });
        report.stats = Some(connection.stats());
    }

    connection.close();

    Ok(report)
}

async fn lookup_stable(
    connector: &IrohConnector,
    node_id: NodeId,
    timeout: Duration,
) -> Vec<IrohProbeLookup> {
    let started = now();
    let Some(mut stream) = connector
        .stable
        .discovery()
        .and_then(|discovery| discovery.resolve(connector.stable.clone(), node_id))
    else {
        return Vec::new();
    };

    let mut records = Vec::new();
    // Not every service terminates its stream, so the timeout ending the
    // collection is the expected outcome and not an error.
    let _ = runtime::timeout(timeout, async {
        while let Some(item) = stream.next().await {
            records.push(match item {
                Ok(item) => IrohProbeLookup {
                    elapsed_ms: elapsed_ms(started),
                    provenance: Some(item.provenance().to_owned()),
                    relay_urls: item
                        .node_info()
                        .data
                        .relay_url()
                        .map(ToString::to_string)
                        .into_iter()
                        .collect(),
                    direct_addrs: item
                        .node_info()
                        .data
                        .direct_addresses()
                        .iter()
                        .copied()
                        .collect(),
                    error: None,
                },
                Err(err) => IrohProbeLookup {
                    elapsed_ms: elapsed_ms(started),
                    provenance: None,
                    relay_urls: Vec::new(),
                    direct_addrs: Vec::new(),
                    error: Some(format!("{err:#}")),
                },
            });
        }
    })
    .await;

    records
}

async fn lookup_next(
    connector: &IrohConnector,
    node_id: NodeId,
    timeout: Duration,
) -> Vec<IrohProbeLookup> {
    let started = now();
    let endpoint_id = iroh_next::EndpointId::from_bytes(node_id.as_bytes()).expect("Can't fail");
    let mut stream = match connector.next.address_lookup() {
        Ok(address_lookup) => Box::pin(address_lookup.resolve(endpoint_id)),
        Err(err) => {
            return vec![IrohProbeLookup {
                elapsed_ms: elapsed_ms(started),
                provenance: None,
                relay_urls: Vec::new(),
                direct_addrs: Vec::new(),
                error: Some(err.to_string()),
            }];
        }
    };

    let mut records = Vec::new();
    // Not every service terminates its stream, so the timeout ending the
    // collection is the expected outcome and not an error.
    let _ = runtime::timeout(timeout, async {
        while let Some(item) = stream.next().await {
            let error = |error: String| IrohProbeLookup {
                elapsed_ms: elapsed_ms(started),
                provenance: None,
                relay_urls: Vec::new(),
                direct_addrs: Vec::new(),
                error: Some(error),
            };
            records.push(match item {
                Ok(Ok(item)) => {
                    let addr = item.to_endpoint_addr();
                    IrohProbeLookup {
                        elapsed_ms: elapsed_ms(started),
                        provenance: Some(item.provenance().to_owned()),
                        relay_urls: addr.relay_urls().map(ToString::to_string).collect(),
                        direct_addrs: addr.ip_addrs().copied().collect(),
                        error: None,
                    }
                }
                Ok(Err(err)) => error(format!("{err:#}")),
                Err(err) => error(format!("{err:#}")),
            });
        }
    })
    .await;

    records
}

async fn ping_relay(relay_url: String) -> IrohProbeRelayPing {
    const RELAY_PING_TIMEOUT: Duration = Duration::from_secs(10);

    let started = now();
    let result = async {
        let url = reqwest::Url::parse(&relay_url)?.join("/ping")?;
        let response = reqwest::Client::builder()
            .timeout(RELAY_PING_TIMEOUT)
            .build()?
            .get(url)
            .send()
            .await?;
        anyhow::Ok(response.status().as_u16())
    }
    .await;

    IrohProbeRelayPing {
        relay_url,
        elapsed_ms: elapsed_ms(started),
        status: result.as_ref().ok().copied(),
        error: result.err().map(|err| format!("{err:#}")),
    }
}

async fn probe_request(
    connection: &ProbeConnection,
    opts: &IrohProbeOpts,
    connected_at: SystemTime,
) -> IrohProbeRequest {
    let at_ms = elapsed_ms(connected_at);
    let started = now();
    let request = ApiRequestErased::new(opts.params.clone());
    let result = runtime::timeout(opts.request_timeout, async {
        match connection {
            ProbeConnection::Stable(connection) => {
                connection.request(opts.method.clone(), request).await
            }
            ProbeConnection::Next(connection) => {
                connection.request(opts.method.clone(), request).await
            }
        }
    })
    .await;

    let (response, error) = match result {
        Ok(Ok(response)) => (Some(response), None),
        Ok(Err(err)) => (None, Some(err.fmt_compact().to_string())),
        Err(_) => (
            None,
            Some(format!("timed out after {:?}", opts.request_timeout)),
        ),
    };
    let response_bytes = response.as_ref().map(|response| response.to_string().len());

    IrohProbeRequest {
        at_ms,
        elapsed_ms: elapsed_ms(started),
        response_bytes,
        response: response
            .filter(|_| response_bytes.is_some_and(|len| len <= MAX_SHOWN_RESPONSE_BYTES)),
        error,
    }
}

/// Paths the 0.35 endpoint knows for `node_id`.
///
/// 0.35 tracks paths per remote node on the endpoint rather than per
/// connection, so this also works when no connection could be established.
/// Direct addresses and relay latency are only learned from the remote's own
/// replies, so seeing either after a failed handshake means the remote is
/// alive and attached to its relay.
fn stable_paths(connector: &IrohConnector, node_id: NodeId) -> Vec<IrohProbePath> {
    let Some(info) = connector.stable.remote_info(node_id) else {
        return Vec::new();
    };
    let (selected_direct, selected_relay) = match &info.conn_type {
        iroh::endpoint::ConnectionType::Direct(addr) => (Some(*addr), false),
        iroh::endpoint::ConnectionType::Relay(_) => (None, true),
        iroh::endpoint::ConnectionType::Mixed(addr, _) => (Some(*addr), true),
        iroh::endpoint::ConnectionType::None => (None, false),
    };
    let relay = info.relay_url.iter().map(|relay| IrohProbePath {
        kind: "relay",
        remote: relay.relay_url.to_string(),
        selected: selected_relay,
        rtt_ms: relay.latency.map(duration_ms),
    });
    let direct = info.addrs.iter().map(|addr| IrohProbePath {
        kind: "direct",
        remote: addr.addr.to_string(),
        selected: selected_direct == Some(addr.addr),
        rtt_ms: addr.latency.map(duration_ms),
    });
    relay.chain(direct).collect()
}

impl ProbeConnection {
    fn paths(&self, connector: &IrohConnector, node_id: NodeId) -> Vec<IrohProbePath> {
        match self {
            Self::Stable(_) => stable_paths(connector, node_id),
            Self::Next(connection) => connection
                .paths()
                .iter()
                .map(|path| IrohProbePath {
                    kind: if path.is_relay() { "relay" } else { "direct" },
                    remote: format!("{:?}", path.remote_addr()),
                    selected: path.is_selected(),
                    rtt_ms: Some(duration_ms(path.rtt())),
                })
                .collect(),
        }
    }

    fn stats(&self) -> IrohProbeStats {
        match self {
            Self::Stable(connection) => {
                let stats = connection.stats();
                IrohProbeStats {
                    rtt_ms: Some(duration_ms(stats.path.rtt)),
                    sent_packets: stats.path.sent_packets,
                    lost_packets: stats.path.lost_packets,
                    congestion_events: Some(stats.path.congestion_events),
                    udp_tx_bytes: stats.udp_tx.bytes,
                    udp_rx_bytes: stats.udp_rx.bytes,
                }
            }
            Self::Next(connection) => {
                let stats = connection.stats();
                let paths = connection.paths();
                let selected = paths.iter().find(|path| path.is_selected());
                IrohProbeStats {
                    rtt_ms: selected.as_ref().map(|path| duration_ms(path.rtt())),
                    sent_packets: stats.sent_packets,
                    lost_packets: stats.lost_packets,
                    congestion_events: selected.map(|path| path.stats().congestion_events),
                    udp_tx_bytes: stats.udp_tx.bytes,
                    udp_rx_bytes: stats.udp_rx.bytes,
                }
            }
        }
    }

    /// Resolves to the close reason once the connection is closed.
    async fn closed(&self) -> String {
        match self {
            Self::Stable(connection) => connection.closed().await.to_string(),
            Self::Next(connection) => connection.closed().await.to_string(),
        }
    }

    fn close(&self) {
        match self {
            Self::Stable(connection) => connection.close(0u32.into(), b"probe done"),
            Self::Next(connection) => connection.close(0u32.into(), b"probe done"),
        }
    }
}
