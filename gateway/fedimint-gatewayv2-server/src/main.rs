#![warn(missing_docs)]
//! This crate provides `gatewaydv2`, a Fedimint gateway binary scoped to LDK
//! and LNv2.
//!
//! It started as a copy of the `gatewayd` binary and its
//! `fedimint-gateway-server` crate. LND and LNv1 support are being stripped out
//! so that `gatewaydv2` only supports the LDK lightning backend and the LNv2
//! module.
//!
//! Like `gatewayd`, it runs a webserver with a REST API that Fedimint clients
//! use to request routing of payments through the Lightning Network, plus an
//! admin CLI over a local Unix socket. The daemon lifecycle is modeled on the
//! sibling picomint gateway: `main` wires every component and fires each
//! long-running task off onto the runtime, then blocks on `SIGTERM`; the
//! runtime drop on exit aborts the tasks.

mod connect;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr as _;
use std::sync::Arc;

use anyhow::anyhow;
use bitcoin::Network;
use clap::{ArgGroup, Parser};
use fedimint_bip39::Mnemonic;
use fedimint_core::rustls::install_crypto_provider;
use fedimint_core::util::{FmtCompact as _, SafeUrl, handle_version_hash_command};
use fedimint_core::{Amount, fedimint_build_code_version_env};
use fedimint_gatewayv2_server::analytics::Analytics;
use fedimint_gatewayv2_server::client::GatewayClientFactory;
use fedimint_gatewayv2_server::public::run_public;
use fedimint_gatewayv2_server::rate_limit::TokenBucketRateLimiter;
use fedimint_gatewayv2_server::{
    AppState, INVOICE_RATE_LIMIT_BURST, INVOICE_RATE_LIMIT_PER_SECOND, LDK_NODE_DB_FOLDER, cli,
};
use fedimint_lnv2_common::gateway_api::PaymentFee;
use fedimint_logging::{LOG_GATEWAY, TracingSetup};
use ldk_node::lightning::ln::msgs::SocketAddress;
#[cfg(not(any(target_env = "msvc", target_os = "ios", target_os = "android")))]
use tikv_jemallocator::Jemalloc;
use tokio::sync::{Mutex, Notify, RwLock};
use tracing::{info, warn};

#[cfg(not(any(target_env = "msvc", target_os = "ios", target_os = "android")))]
#[global_allocator]
// rocksdb suffers from memory fragmentation when using standard allocator
static GLOBAL: Jemalloc = Jemalloc;

/// Command line parameters for starting the gateway. `gatewaydv2` is LDK + LNv2
/// only, so there is no lightning-backend subcommand.
#[derive(Parser)]
#[command(version)]
#[command(group(
    ArgGroup::new("bitcoin_rpc")
        .required(true)
        .multiple(true)
        .args(["bitcoind_url", "esplora_url"])
))]
pub struct GatewayOpts {
    /// Path to folder containing gateway config and data files
    #[arg(long = "data-dir", env = "FM_DATA_DIR")]
    pub data_dir: PathBuf,

    /// Address the gateway's API webserver (the LNv2 routes) listens on.
    #[arg(long = "api-addr", env = "FM_API_ADDR", default_value = "0.0.0.0:8080")]
    pub api_addr: SocketAddr,

    /// Address and port for the LDK node's lightning P2P (BOLT) interface.
    #[arg(long = "ldk-addr", env = "FM_LDK_ADDR", default_value = "0.0.0.0:9735")]
    pub ldk_addr: SocketAddr,

    /// The LDK node's advertised alias.
    #[arg(
        long = "ldk-alias",
        env = "FM_LDK_ALIAS",
        default_value = "fedimint-gatewayv2-daemon"
    )]
    pub ldk_alias: String,

    /// Bitcoin network this gateway will be running on; every federation it
    /// joins has to run on it
    #[arg(long = "network", env = "FM_NETWORK")]
    pub network: Network,

    /// Bitcoind RPC URL with credentials embedded in the URL, e.g.
    /// `http://user:pass@127.0.0.1:8332`.
    #[arg(long, env = "FM_BITCOIND_URL")]
    pub bitcoind_url: Option<SafeUrl>,

    /// Esplora HTTP base URL, e.g. <https://mempool.space/api>
    #[arg(long, env = "FM_ESPLORA_URL")]
    pub esplora_url: Option<SafeUrl>,

    /// Base send fee in millisatoshis: the gateway's tx cut on outgoing
    /// payments.
    #[arg(long, env = "SEND_FEE_BASE_MSAT", default_value_t = 2000)]
    pub send_fee_base_msat: u64,

    /// Send fee rate in parts per million: the gateway's tx cut on outgoing
    /// payments.
    #[arg(long, env = "SEND_FEE_PPM", default_value_t = 0)]
    pub send_fee_ppm: u64,

    /// Base receive fee in millisatoshis: the gateway's tx cut on incoming
    /// payments.
    #[arg(long, env = "RECEIVE_FEE_BASE_MSAT", default_value_t = 2000)]
    pub receive_fee_base_msat: u64,

    /// Receive fee rate in parts per million: the gateway's tx cut on incoming
    /// payments.
    #[arg(long, env = "RECEIVE_FEE_PPM", default_value_t = 0)]
    pub receive_fee_ppm: u64,

    /// Base Lightning routing fee in millisatoshis. Enforced exactly as
    /// LDK's `max_total_routing_fee_msat` cap on external outgoing payments.
    #[arg(long, env = "ROUTING_FEE_BASE_MSAT", default_value_t = 10_000)]
    pub routing_fee_base_msat: u64,

    /// Lightning routing fee rate in parts per million.
    #[arg(long, env = "ROUTING_FEE_PPM", default_value_t = 3000)]
    pub routing_fee_ppm: u64,
}

fn main() -> anyhow::Result<()> {
    handle_version_hash_command(fedimint_build_code_version_env!());
    TracingSetup::default().init()?;

    // 1. Parse CLI args and create the runtime.
    let opts = GatewayOpts::parse();
    let runtime = Arc::new(tokio::runtime::Runtime::new()?);

    info!(target: LOG_GATEWAY, version = %fedimint_build_code_version_env!(), "Starting gatewaydv2");

    runtime.block_on(install_crypto_provider());

    // 2. Open the database, ensure the mnemonic, and build the client factory.
    let (gateway_db, client_factory, mnemonic) =
        runtime.block_on(GatewayClientFactory::prepare(&opts.data_dir))?;

    // 3. Build and start the LDK node. Passing the runtime here is what lets the
    //    node be `Arc<Node>` on `AppState` rather than lazily created later.
    let node = build_ldk_node(&opts, mnemonic, runtime.clone())?;

    // 4. Assemble the shared gateway state. The analytics SQLite mirror is derived
    //    state and starts fresh on every boot.
    let analytics = Analytics::wipe_and_init(&opts.data_dir)?;

    let state = AppState {
        clients: Arc::new(RwLock::new(BTreeMap::new())),
        disabled: Arc::new(RwLock::new(BTreeSet::new())),
        node,
        client_factory,
        gateway_db,
        data_dir: opts.data_dir,
        api_addr: opts.api_addr,
        network: opts.network,
        send_fee: PaymentFee {
            base: Amount::from_msats(opts.send_fee_base_msat),
            parts_per_million: opts.send_fee_ppm,
        },
        receive_fee: PaymentFee {
            base: Amount::from_msats(opts.receive_fee_base_msat),
            parts_per_million: opts.receive_fee_ppm,
        },
        routing_fee: PaymentFee {
            base: Amount::from_msats(opts.routing_fee_base_msat),
            parts_per_million: opts.routing_fee_ppm,
        },
        analytics,
        contract_lock: Arc::new(Mutex::new(())),
        invoice_rate_limiter: Arc::new(TokenBucketRateLimiter::new(
            INVOICE_RATE_LIMIT_BURST,
            INVOICE_RATE_LIMIT_PER_SECOND,
        )),
        trailer_failed: Arc::new(Notify::new()),
    };

    // 5. Bring every joined federation's client up, each spawning its own trailers,
    //    so payments in flight at the last shutdown resume before anything is
    //    served.
    runtime.block_on(state.load_clients())?;

    // 6. Spawn every long-running task. All work is persisted incrementally and
    //    idempotent on retry, so the runtime drop on process exit aborts cleanly.
    //    Both listeners are bound here, on the main path, so a bind failure ends
    //    the daemon instead of leaving it running without that surface.
    let admin = cli::run(state.clone())?;
    let public = run_public(state.clone())?;
    let node = state.node.clone();
    let trailer_failed = state.trailer_failed.clone();

    let ldk_events = runtime.spawn(state.process_ldk_events());
    let admin = runtime.spawn(admin);
    let public = runtime.spawn(public);

    // 7. Block main until SIGTERM or until one of the tasks ends, which none of
    //    them does on its own: a gateway that lost its LDK event loop or a
    //    federation's receive trailer no longer settles payments, so it exits for
    //    its supervisor to restart it instead of serving on. Either way, stop the
    //    node while its background tasks still run: dropping it later, during
    //    runtime teardown, would find them gone and trip ldk-node's shutdown
    //    assertion. The runtime drop then aborts the remaining tasks.
    let outcome = runtime.block_on(async {
        tokio::select! {
            () = shutdown_signal() => Ok(()),
            _ = ldk_events => Err(anyhow!("The LDK event loop ended")),
            () = trailer_failed.notified() => Err(anyhow!("A receive trailer ended")),
            _ = admin => Err(anyhow!("The admin socket server ended")),
            _ = public => Err(anyhow!("The public API server ended")),
        }
    });

    info!(target: LOG_GATEWAY, "Gatewaydv2 exiting...");

    if let Err(err) = node.stop() {
        warn!(target: LOG_GATEWAY, err = %err.fmt_compact(), "Failed to stop the LDK node");
    }

    outcome
}

async fn shutdown_signal() {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("Failed to install SIGTERM handler")
        .recv()
        .await;
}

/// Builds and starts the LDK node from the gateway's configuration and returns
/// it. Called from `main` before the [`AppState`] is assembled; the gateway's
/// lightning bookkeeping (the pay lock-pool and pending-channels map) lives on
/// [`AppState`] itself.
fn build_ldk_node(
    opts: &GatewayOpts,
    mnemonic: Mnemonic,
    runtime: Arc<tokio::runtime::Runtime>,
) -> anyhow::Result<Arc<ldk_node::Node>> {
    let mut node_builder = ldk_node::Builder::new();

    // Route LDK's logs through the `log` facade, which the tracing subscriber
    // captures — so LDK errors (e.g. route-finding failures) show up in the
    // gateway logs instead of a sidecar `ldk_node.log` file.
    node_builder.set_log_facade_logger();

    node_builder.set_network(opts.network);
    node_builder.set_node_alias(opts.ldk_alias.clone())?;
    node_builder.set_listening_addresses(vec![opts.ldk_addr.into()])?;
    node_builder.set_entropy_bip39_mnemonic(mnemonic, None);

    // Gossip comes from our peers over the p2p network, the ldk-node default.
    // Rapid Gossip Sync was dropped: its server only reminds a client of a
    // channel that has been quiet for six days, every fifth day, while the
    // client prunes anything it has not heard about for seven, so static
    // channels kept falling out of the graph and the cheapest routes with them.
    // LDK uses bitcoind purely as a chain-data source via node-level RPCs, with
    // credentials embedded in the URL (`http://user:pass@host:port`), so —
    // unlike v1 gatewayd — no watch-only wallet is created.
    match (opts.bitcoind_url.as_ref(), opts.esplora_url.as_ref()) {
        // Use bitcoind by default if both are set
        (Some(url), _) => {
            node_builder.set_chain_source_bitcoind_rpc(
                url.host_str()
                    .expect("Could not retrieve host from bitcoind RPC url")
                    .to_string(),
                url.port()
                    .expect("Could not retrieve port from bitcoind RPC url"),
                url.username().to_string(),
                url.password().unwrap_or_default().to_string(),
            );
        }
        (None, Some(url)) => {
            node_builder.set_chain_source_esplora(get_esplora_url(url)?, None);
        }
        _ => unreachable!("ArgGroup already enforced XOR relation"),
    }

    let data_dir = opts.data_dir.join(LDK_NODE_DB_FOLDER);
    let Some(data_dir_str) = data_dir.to_str() else {
        return Err(anyhow!("Invalid data dir path"));
    };
    node_builder.set_storage_dir_path(data_dir_str.to_string());
    node_builder.set_runtime(runtime.handle().clone());

    info!(data_dir = %data_dir_str, alias = %opts.ldk_alias, "Starting LDK Node...");
    let node = Arc::new(node_builder.build()?);
    node.start()
        .map_err(|err| anyhow!("Failed to start LDK Node: {}", err.fmt_compact()))?;

    info!("Successfully started LDK Node");

    // On a fresh node with no persisted peers yet, seed connections to a few
    // large, well-run public nodes so the node participates in the network
    // right away.
    if opts.network == Network::Bitcoin && node.list_peers().is_empty() {
        for &(name, node_id, address) in connect::PUBLIC_NODES {
            let node_id = node_id.parse().expect("node id is valid");
            let address = SocketAddress::from_str(address).expect("address is valid");

            if let Err(err) = node.connect(node_id, address, true) {
                warn!(target: LOG_GATEWAY, err = %err.fmt_compact(), name, "Failed to connect to public node");
            }
        }
    }

    Ok(node)
}

/// When a port is specified in the Esplora URL, the esplora client inside LDK
/// node cannot connect to the lightning node when there is a trailing slash.
/// The `SafeUrl::Display` function will always serialize the `SafeUrl` with a
/// trailing slash, which causes the connection to fail.
///
/// To handle this, we explicitly construct the esplora URL when a port is
/// specified.
fn get_esplora_url(server_url: &SafeUrl) -> anyhow::Result<String> {
    // Esplora client cannot handle trailing slashes
    let host = server_url
        .host_str()
        .ok_or(anyhow!("Missing esplora host"))?;
    let server_url = if let Some(port) = server_url.port() {
        format!("{}://{}:{}", server_url.scheme(), host, port)
    } else {
        server_url.to_string()
    };
    Ok(server_url)
}

#[cfg(test)]
mod tests;
