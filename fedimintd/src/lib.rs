#![deny(clippy::pedantic)]
#![allow(clippy::cast_possible_wrap)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::must_use_candidate)]
#![allow(clippy::return_self_not_must_use)]
#![allow(clippy::large_futures)]

mod metrics;
#[cfg(test)]
mod secret_input_tests;

use std::convert::Infallible;
use std::env;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context as _;
use bitcoin::Network;
use clap::builder::{BoolishValueParser, RangedU64ValueParser};
use clap::{ArgGroup, CommandFactory, FromArgMatches, Parser};
use fedimint_core::db::Database;
use fedimint_core::envs::{
    FM_IROH_DNS_ENV, FM_IROH_RELAY_ENV, FM_USE_UNKNOWN_MODULE_ENV, is_env_var_set,
    is_running_in_test_env,
};
use fedimint_core::module::registry::ModuleRegistry;
use fedimint_core::module::{ApiAuth, CORE_CONSENSUS_VERSION};
use fedimint_core::rustls::install_crypto_provider;
use fedimint_core::task::TaskGroup;
use fedimint_core::timing;
use fedimint_core::util::{FmtCompact as _, SafeUrl, handle_version_hash_command};
use fedimint_ln_server::LightningInit;
use fedimint_logging::{LOG_CORE, LOG_SERVER, TracingSetup};
use fedimint_meta_server::MetaInit;
use fedimint_mint_server::MintInit;
use fedimint_rocksdb::RocksDb;
use fedimint_server::config::ConfigGenSettings;
use fedimint_server::config::io::{DB_FILE, PLAINTEXT_PASSWORD};
use fedimint_server::core::ServerModuleInitRegistry;
use fedimint_server::net::api::ApiSecrets;
use fedimint_server::{ConsensusStop, IrohNextApiSettings, ShutdownRequest};
use fedimint_server_bitcoin_rpc::BitcoindClientWithFallback;
use fedimint_server_bitcoin_rpc::bitcoind::BitcoindClient;
use fedimint_server_bitcoin_rpc::esplora::EsploraClient;
use fedimint_server_bitcoin_rpc::tracked::ServerBitcoinRpcTracked;
use fedimint_server_core::ServerModuleInitRegistryExt;
use fedimint_server_core::bitcoin_rpc::IServerBitcoinRpc;
use fedimint_unknown_server::UnknownInit;
use fedimint_wallet_server::WalletInit;
use fedimintd_envs::{
    FM_API_URL_ENV, FM_BIND_API_ENV, FM_BIND_API_NEXT_ENV, FM_BIND_METRICS_ENV, FM_BIND_P2P_ENV,
    FM_BIND_TOKIO_CONSOLE_ENV, FM_BIND_UI_ENV, FM_BITCOIN_NETWORK_ENV, FM_BITCOIND_PASSWORD_ENV,
    FM_BITCOIND_URL_ENV, FM_BITCOIND_URL_PASSWORD_FILE_ENV, FM_BITCOIND_USERNAME_ENV,
    FM_DATA_DIR_ENV, FM_DB_CHECKPOINT_RETENTION_ENV, FM_DISABLE_META_MODULE_ENV,
    FM_ENABLE_IROH_ENV, FM_ESPLORA_URL_ENV, FM_FORCE_API_SECRETS_ENV,
    FM_IROH_API_MAX_CONNECTIONS_ENV, FM_IROH_API_MAX_REQUESTS_PER_CONNECTION_ENV,
    FM_IROH_NEXT_ENABLE_ENV, FM_IROH_P2P_RELAY_ENV, FM_P2P_MAX_CONNECTION_AGE_SECS_ENV,
    FM_P2P_URL_ENV, FM_PASSWORD_API_ENV, FM_PASSWORD_UI_ENV, FM_SESSION_TIMEOUT_SECS_ENV,
};
use futures::FutureExt as _;
use tracing::{debug, error, info, warn};

use crate::metrics::APP_START_TS;

/// Time we will wait before forcefully shutting down tasks
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Exit code of a fedimintd whose consensus stopped because a shutdown
/// requested through `shutdown_after_current_session` took effect at a
/// session boundary: its last session completed and it started no later
/// session, so it signed no units of an unfinished session.
///
/// The code depends only on why consensus stopped. Tasks that are still
/// running when the task group's join times out end with the process; none
/// of them can start a session. Every other stop, including a shutdown
/// scheduled for a given session through `shutdown`, a session timeout, a
/// failed main task, a panic of the main task, or a signal, exits with a
/// different code or by signal.
pub const SESSION_BOUNDARY_EXIT_CODE: i32 = 3;

#[derive(Parser)]
#[command(version)]
#[command(
    group(
        ArgGroup::new("bitcoind_password_auth")
           .args(["bitcoind_password", "bitcoind_url_password_file"])
           .multiple(true)
    ),
    group(
        ArgGroup::new("bitcoind_auth")
            .args(["bitcoind_url"])
            .requires("bitcoind_password_auth")
            .requires_all(["bitcoind_username", "bitcoind_url"])
    ),
    group(
        ArgGroup::new("bitcoin_rpc")
            .required(true)
            .multiple(true)
            .args(["bitcoind_url", "esplora_url"])
    )
)]
struct ServerOpts {
    /// Path to folder containing federation config files
    #[arg(long = "data-dir", env = FM_DATA_DIR_ENV)]
    data_dir: PathBuf,

    /// Password gating the guardian admin UI on bind-ui. Optional: falls
    /// back to reading password.private from data-dir, and if neither is
    /// present the UI is served without a login form. Only safe when
    /// bind-ui stays on a trusted interface (the default 127.0.0.1).
    /// Prefer --password-ui-file to keep the password out of process arguments.
    #[arg(long, env = FM_PASSWORD_UI_ENV, hide_env_values = true)]
    password_ui: Option<String>,

    /// Read the UI password from a UTF-8 file (not stdin).
    #[arg(long)]
    password_ui_file: Option<PathBuf>,

    /// Password gating admin RPCs on the public API (WebSocket on bind-api
    /// and iroh). Optional and never falls back to disk: when unset, admin
    /// RPCs return 401 unconditionally, since the public API is always
    /// network-reachable and must be enabled explicitly.
    /// Prefer --password-api-file to keep the password out of process
    /// arguments.
    #[arg(long, env = FM_PASSWORD_API_ENV, hide_env_values = true)]
    password_api: Option<String>,

    /// Read the API password from a UTF-8 file (not stdin).
    #[arg(long)]
    password_api_file: Option<PathBuf>,

    /// The bitcoin network of the federation
    #[arg(long, env = FM_BITCOIN_NETWORK_ENV, default_value = "regtest")]
    bitcoin_network: Network,

    /// The username to use when connecting to bitcoind
    #[arg(long, env = FM_BITCOIND_USERNAME_ENV)]
    bitcoind_username: Option<String>,

    /// The bitcoind password. Prefer --bitcoind-password-file.
    #[arg(long, env = FM_BITCOIND_PASSWORD_ENV, hide_env_values = true)]
    bitcoind_password: Option<String>,

    /// Bitcoind RPC URL, e.g. <http://127.0.0.1:8332>
    /// This should not include authentication parameters, they should be
    /// included in `FM_BITCOIND_USERNAME` and `FM_BITCOIND_PASSWORD`
    ///
    /// With Esplora configured, reads remain bitcoind-first except block count
    /// uses Esplora while bitcoind reports initial block download. Broadcast
    /// remains bitcoind-first.
    #[arg(long, env = FM_BITCOIND_URL_ENV)]
    bitcoind_url: Option<SafeUrl>,

    /// If set, the password part of `--bitcoind-url` will be set/replaced with
    /// the content of this file.
    ///
    /// This is useful for setups that provide secret material via ramdisk
    /// e.g. SOPS, age, etc.
    ///
    /// Note this is not meant to handle bitcoind's cookie file.
    #[arg(long, visible_alias = "bitcoind-password-file", env = FM_BITCOIND_URL_PASSWORD_FILE_ENV)]
    bitcoind_url_password_file: Option<PathBuf>,

    /// Trusted Esplora HTTP base URL, e.g. <https://mempool.space/api>
    ///
    /// With bitcoind configured, retries individual failed reads and supplies
    /// block count while bitcoind reports initial block download. Hybrid
    /// construction does not probe either backend or compare their chain
    /// identities. Esplora can bootstrap while bitcoind is offline and must
    /// be trusted to serve the intended chain; its chain selection is not
    /// independently verified.
    /// Transactions go to Esplora only after a bitcoind broadcast error.
    /// See SECURITY.md for the trust model.
    #[arg(long, env = FM_ESPLORA_URL_ENV)]
    esplora_url: Option<SafeUrl>,

    /// Address we bind to for p2p consensus communication
    ///
    /// Should be `0.0.0.0:8173` most of the time, as p2p connectivity is public
    /// and direct, and the port should be open it in the firewall.
    #[arg(long, env = FM_BIND_P2P_ENV, default_value = "0.0.0.0:8173")]
    bind_p2p: SocketAddr,

    /// Address we bind to for the API
    ///
    /// Should be `0.0.0.0:8174` most of the time, as api connectivity is public
    /// and direct, and the port should be open it in the firewall.
    #[arg(long, env = FM_BIND_API_ENV, default_value = "0.0.0.0:8174")]
    bind_api: SocketAddr,

    /// Address we bind to for exposing the Web UI
    ///
    /// Built-in web UI is exposed as an HTTP port, and typically should
    /// have TLS terminated by Nginx/Traefik/etc. and forwarded to the locally
    /// bind port.
    #[arg(long, env = FM_BIND_UI_ENV, default_value = "127.0.0.1:8175")]
    bind_ui: SocketAddr,

    /// Our external address for communicating with our peers
    ///
    /// `fedimint://<fqdn>:8173` for TCP/TLS p2p connectivity (legacy/standard).
    ///
    /// Ignored when Iroh stack is used. (newer/experimental)
    #[arg(long, env = FM_P2P_URL_ENV)]
    p2p_url: Option<SafeUrl>,

    /// Our API address for clients to connect to us
    ///
    /// Typically `wss://<fqdn>/ws/` for TCP/TLS connectivity (legacy/standard)
    ///
    /// Ignored when Iroh stack is used. (newer/experimental)
    #[arg(long, env = FM_API_URL_ENV)]
    api_url: Option<SafeUrl>,

    /// Whether to use the Iroh networking stack instead of the legacy
    /// TCP/TLS/websocket stack. Defaults to Iroh in production and to the
    /// legacy stack in test environments (`cargo test` / `devimint`). Only
    /// consulted at DKG / config generation time; existing federations keep the
    /// stack baked into their config. Pass `--enable-iroh true/false` (or
    /// `FM_ENABLE_IROH=true/false`) to override.
    #[arg(long, env = FM_ENABLE_IROH_ENV, value_parser = BoolishValueParser::new())]
    enable_iroh: Option<bool>,

    /// Optional URL of the Iroh DNS server
    #[arg(long, env = FM_IROH_DNS_ENV, requires = "enable_iroh")]
    iroh_dns: Option<SafeUrl>,

    /// Optional URLs of the Iroh relays the configured client API identity
    /// registers on. They must serve the Iroh 1.x relay protocol; the default
    /// relays are used when none are set. The transitional API listener always
    /// uses the default relays.
    ///
    /// These API relay URLs are public. Do not include credentials, tokens, or
    /// other secrets in any part of a URL.
    #[arg(long, env = FM_IROH_RELAY_ENV, requires = "enable_iroh", value_delimiter = ',')]
    iroh_relays: Vec<SafeUrl>,

    /// Optional Iroh 1.0 relay URLs to use for guardian P2P
    #[arg(long, env = FM_IROH_P2P_RELAY_ENV, value_delimiter = ',')]
    iroh_p2p_relays: Vec<SafeUrl>,

    /// Number of checkpoints from the current session to retain on disk
    #[arg(long, env = FM_DB_CHECKPOINT_RETENTION_ENV, default_value = "1")]
    db_checkpoint_retention: u64,

    /// Exit the process if a consensus session is not completed within this
    /// many seconds, relying on the process supervisor to restart fedimintd.
    /// Restarting guardians has been observed to resolve stuck sessions.
    /// An idle federation completes a session in about half an hour, so do
    /// not set this below an hour.
    #[arg(long, env = FM_SESSION_TIMEOUT_SECS_ENV, default_value = "3600")]
    session_timeout_secs: u64,

    /// Request P2P connection retirement after this many seconds. The manager
    /// checks the limit between sends, so it is not a timeout for stalled I/O.
    /// Individual sends have a separate timeout. Unset by default, which
    /// disables age-based retirement. See `SPEC-guardian-p2p-delivery`.
    #[arg(long, env = FM_P2P_MAX_CONNECTION_AGE_SECS_ENV)]
    p2p_max_connection_age_secs: Option<u64>,

    /// Enable tokio console logging
    #[arg(long, env = FM_BIND_TOKIO_CONSOLE_ENV)]
    bind_tokio_console: Option<SocketAddr>,

    /// Enable jaeger for tokio console logging
    #[arg(long, default_value = "false")]
    with_jaeger: bool,

    /// Enable prometheus metrics
    #[arg(long, env = FM_BIND_METRICS_ENV, default_value = "127.0.0.1:8176")]
    bind_metrics: Option<SocketAddr>,

    /// Comma separated list of API secrets.
    ///
    /// Setting it will enforce API authentication and make the Federation
    /// "private".
    ///
    /// The first secret in the list is the "active" one that the peer will use
    /// itself to connect to other peers. Any further one is accepted by
    /// this peer, e.g. for the purposes of smooth rotation of secret
    /// between users.
    ///
    /// Note that the value provided here will override any other settings
    /// that the user might want to set via UI at runtime, etc.
    /// In the future, managing secrets might be possible via Admin UI
    /// and defaults will be provided via `FM_DEFAULT_API_SECRETS`.
    /// Prefer --force-api-secrets-file to keep credentials out of arguments.
    #[arg(long, env = FM_FORCE_API_SECRETS_ENV, hide_env_values = true)]
    force_api_secrets: Option<String>,

    /// Read comma-separated API secrets from a UTF-8 file (not stdin).
    #[arg(long)]
    force_api_secrets_file: Option<PathBuf>,

    /// Maximum number of concurrent Iroh API connections
    #[arg(long = "iroh-api-max-connections", env = FM_IROH_API_MAX_CONNECTIONS_ENV, default_value = "1000", value_parser = RangedU64ValueParser::<usize>::new().range(1..))]
    iroh_api_max_connections: usize,

    /// Maximum number of parallel requests per Iroh API connection
    #[arg(long = "iroh-api-max-requests-per-connection", env = FM_IROH_API_MAX_REQUESTS_PER_CONNECTION_ENV, default_value = "50", value_parser = RangedU64ValueParser::<usize>::new().range(1..))]
    iroh_api_max_requests_per_connection: usize,

    /// Bind address for the transitional Iroh API endpoint, which keeps
    /// serving the separate Iroh API identity that earlier releases advertised
    /// to clients until a later release removes it. Defaults to the API bind
    /// port plus 10.
    #[arg(long, env = FM_BIND_API_NEXT_ENV)]
    bind_api_next: Option<SocketAddr>,

    /// Deprecated and ignored: the transitional Iroh API listener always runs.
    /// Still accepted so that existing configurations keep starting.
    #[arg(
        long,
        env = FM_IROH_NEXT_ENABLE_ENV,
        hide = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
    )]
    enable_iroh_next: Option<bool>,
}

impl ServerOpts {
    /// Resolve every explicit secret before opening databases or listeners.
    fn resolve_secrets(&mut self) -> anyhow::Result<ApiSecrets> {
        for (direct, file) in [
            (&self.password_ui, &self.password_ui_file),
            (&self.password_api, &self.password_api_file),
            (&self.bitcoind_password, &self.bitcoind_url_password_file),
            (&self.force_api_secrets, &self.force_api_secrets_file),
        ] {
            anyhow::ensure!(
                direct.is_none() || file.is_none(),
                "secret argument/environment value conflicts with secret file"
            );
            anyhow::ensure!(
                file.as_deref() != Some(std::path::Path::new("-")),
                "daemon secret files cannot use stdin"
            );
        }
        for (direct, file, non_empty_flag) in [
            (
                &mut self.password_ui,
                &self.password_ui_file,
                Some("--password-ui-file"),
            ),
            (
                &mut self.password_api,
                &self.password_api_file,
                Some("--password-api-file"),
            ),
            (
                &mut self.bitcoind_password,
                &self.bitcoind_url_password_file,
                None,
            ),
            (
                &mut self.force_api_secrets,
                &self.force_api_secrets_file,
                Some("--force-api-secrets-file"),
            ),
        ] {
            if let Some(path) = file {
                let value = fedimint_core::util::read_secret_file(path, 1024 * 1024)?;
                if let Some(flag) = non_empty_flag {
                    anyhow::ensure!(!value.is_empty(), "{flag} must not be empty");
                }
                *direct = Some(value);
            }
        }
        // Preserve the existing bitcoind password-file whitespace handling.
        if self.bitcoind_url_password_file.is_some() {
            self.bitcoind_password = self
                .bitcoind_password
                .take()
                .map(|value| value.trim().to_owned());
        }
        self.force_api_secrets
            .as_deref()
            .unwrap_or_default()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid API secrets"))
    }

    /// Resolve the legacy fallback after explicit secret inputs have been
    /// resolved.
    fn resolve_ui_auth(&mut self) -> anyhow::Result<Option<ApiAuth>> {
        if let Some(password) = self.password_ui.take() {
            return Ok(Some(ApiAuth::new(password)));
        }

        let Ok(password) = std::fs::read_to_string(self.data_dir.join(PLAINTEXT_PASSWORD)) else {
            return Ok(None);
        };
        let password = password.trim();
        anyhow::ensure!(
            !password.is_empty(),
            "Guardian UI password file {PLAINTEXT_PASSWORD} must not be empty or whitespace-only"
        );
        Ok(Some(ApiAuth::new(password.to_owned())))
    }

    pub fn get_bitcoind_url_and_password(&self) -> anyhow::Result<(SafeUrl, String)> {
        let url = self
            .bitcoind_url
            .clone()
            .ok_or_else(|| anyhow::anyhow!("No bitcoind url set"))?;
        let password = self
            .bitcoind_password
            .clone()
            .expect("FM_BITCOIND_URL is set but FM_BITCOIND_PASSWORD is not");
        Ok((url, password))
    }
}

/// Block the thread and run a Fedimintd server
///
/// # Arguments
///
/// * `module_init_registry` - The registry of available modules.
///
/// * `code_version_hash` - The git hash of the code that the `fedimintd` binary
///   is being built from. This is used mostly for information purposes
///   (`fedimintd version-hash`). See `fedimint-build` crate for easy way to
///   obtain it.
///
/// * `code_version_vendor_suffix` - An optional vendor string appended to the
///   internal Fedimint release version, to distinguish binaries built by
///   different vendors, usually with a different set of modules. It is encoded
///   as `SemVer` build metadata and therefore must contain dot-separated,
///   non-empty identifiers with only ASCII alphanumeric characters and hyphens.
///   Setup/DKG compatibility and consensus config generation require the same
///   exact optional vendor string as well as the same `major.minor` series.
#[allow(clippy::too_many_lines)]
pub async fn run(
    module_init_registry: ServerModuleInitRegistry,
    code_version_hash: &str,
    code_version_vendor_suffix: Option<&str>,
) -> anyhow::Result<Infallible> {
    assert_eq!(
        env!("FEDIMINT_BUILD_CODE_VERSION").len(),
        code_version_hash.len(),
        "version_hash must have an expected length"
    );

    handle_version_hash_command(code_version_hash);

    let fedimint_version = env!("CARGO_PKG_VERSION");

    APP_START_TS
        .with_label_values(&[fedimint_version, code_version_hash])
        .set(fedimint_core::time::duration_since_epoch().as_secs() as i64);

    let mut server_opts = {
        // Collect env vars from all registered modules and append them to the
        // long-help text so operators can discover them via `fedimintd --help`.
        let mut module_env_help = String::from("\nModule environment variables:\n");
        for (_kind, module_init) in module_init_registry.iter() {
            for doc in module_init.get_documented_env_vars() {
                let _ = writeln!(module_env_help, "  {:40}  {}", doc.name, doc.description);
            }
        }
        let matches = ServerOpts::command()
            .after_long_help(module_env_help)
            .get_matches();
        ServerOpts::from_arg_matches(&matches)
            .expect("clap arg matches must be valid after parsing")
    };
    let force_api_secrets = server_opts.resolve_secrets()?;

    // Without an explicit UI password, use the legacy on-disk password if
    // available. With neither, the UI is passwordless.
    let auth_ui = server_opts.resolve_ui_auth()?;

    let mut tracing_builder = TracingSetup::default();

    tracing_builder
        .tokio_console_bind(server_opts.bind_tokio_console)
        .with_jaeger(server_opts.with_jaeger);

    tracing_builder.init().map_err(anyhow::Error::from).unwrap();

    // Must run before anything that may open a TLS connection (e.g. the
    // hybrid bitcoind/Esplora backend checks chain IDs over HTTPS during
    // construction). Without a process-level provider rustls panics, since
    // both `ring` and `aws-lc-rs` are present in the dependency graph.
    install_crypto_provider().await;

    info!("Starting fedimintd (version: {fedimint_version} version_hash: {code_version_hash})");

    #[cfg(all(
        not(feature = "jemalloc"),
        not(any(target_env = "msvc", target_os = "ios", target_os = "android"))
    ))]
    warn!(
        target: LOG_SERVER,
        "fedimintd was built without the `jemalloc` feature. rocksdb is prone to memory \
         fragmentation with the default allocator; consider rebuilding with `--features jemalloc`."
    );

    debug!(
        target: LOG_SERVER,
        core_consensus = %CORE_CONSENSUS_VERSION,
        "Supported core consensus version",
    );

    let code_version_str = code_version_vendor_suffix.map_or_else(
        || fedimint_version.to_string(),
        |suffix| format!("{fedimint_version}+{suffix}"),
    );
    fedimint_core::version::DkgVersion::parse(&code_version_str)
        .context("Invalid Fedimint version vendor string")?;

    let timing_total_runtime = timing::TimeReporter::new("total-runtime").info();

    let root_task_group = TaskGroup::new();

    if let Some(bind_metrics) = server_opts.bind_metrics.as_ref() {
        info!(
            target: LOG_SERVER,
            url = %format!("http://{}/metrics", bind_metrics),
            "Initializing metrics server",
        );
        fedimint_metrics::spawn_api_server(*bind_metrics, root_task_group.clone()).await?;
    }

    let enable_iroh = server_opts
        .enable_iroh
        .unwrap_or(!is_running_in_test_env!());
    // Clients that stored the identity, including ones that stayed offline
    // through the migration, can only reach us and learn that it is no longer
    // advertised through this listener, so it always runs for a federation
    // configured with the Iroh API.
    let iroh_next_api_settings = IrohNextApiSettings::new(server_opts.bind_api_next);

    if let Some(enable_iroh_next) = server_opts.enable_iroh_next {
        warn!(
            target: LOG_SERVER,
            enable_iroh_next,
            "Ignoring the deprecated --enable-iroh-next / FM_IROH_NEXT_ENABLE setting: the \
             transitional Iroh API listener always runs. Remove the setting."
        );
    }

    let settings = ConfigGenSettings {
        p2p_bind: server_opts.bind_p2p,
        api_bind: server_opts.bind_api,
        ui_bind: server_opts.bind_ui,
        p2p_url: server_opts.p2p_url.clone(),
        api_url: server_opts.api_url.clone(),
        enable_iroh,
        iroh_dns: server_opts.iroh_dns.clone(),
        iroh_relays: server_opts.iroh_relays.clone(),
        network: server_opts.bitcoin_network,
        available_modules: module_init_registry.kinds(),
        default_modules: module_init_registry.default_modules(),
    };

    let db = Database::new(
        RocksDb::build(server_opts.data_dir.join(DB_FILE))
            .open()
            .await
            .map_err(anyhow::Error::from)
            .unwrap(),
        ModuleRegistry::default(),
    );

    let dyn_server_bitcoin_rpc = match (
        server_opts.bitcoind_url.as_ref(),
        server_opts.esplora_url.as_ref(),
    ) {
        (Some(_), None) => {
            let bitcoind_username = server_opts
                .bitcoind_username
                .clone()
                .expect("FM_BITCOIND_URL is set but FM_BITCOIND_USERNAME is not");
            let (bitcoind_url, bitcoind_password) = server_opts
                .get_bitcoind_url_and_password()
                .expect("Failed to get bitcoind url");
            BitcoindClient::new(bitcoind_username, bitcoind_password, &bitcoind_url)
                .unwrap()
                .into_dyn()
        }
        (None, Some(url)) => EsploraClient::new(url).unwrap().into_dyn(),
        (Some(_), Some(esplora_url)) => {
            let bitcoind_username = server_opts
                .bitcoind_username
                .clone()
                .expect("FM_BITCOIND_URL is set but FM_BITCOIND_USERNAME is not");
            let (bitcoind_url, bitcoind_password) = server_opts
                .get_bitcoind_url_and_password()
                .expect("Failed to get bitcoind url");
            BitcoindClientWithFallback::new(
                bitcoind_username,
                bitcoind_password,
                &bitcoind_url,
                esplora_url,
            )
            .await
            .unwrap()
            .into_dyn()
        }
        _ => unreachable!("ArgGroup already enforced at least one Bitcoin backend"),
    };
    let dyn_server_bitcoin_rpc =
        ServerBitcoinRpcTracked::new(dyn_server_bitcoin_rpc, "server").into_dyn();

    root_task_group.install_kill_handler();

    // Public admin RPCs require an explicit password and never fall back to
    // disk. Without one they return 401.
    let auth_api = server_opts.password_api.map(ApiAuth::new);

    let task_group = root_task_group.clone();
    let code_version_hash = code_version_hash.to_string();
    let stopped_at_session_boundary = Arc::new(AtomicBool::new(false));
    let main_stopped_at_session_boundary = stopped_at_session_boundary.clone();
    root_task_group.spawn_cancellable("main", async move {
        let stop = fedimint_server::run_with_iroh_p2p_relays_and_next_api(
            server_opts.data_dir,
            auth_ui,
            auth_api,
            force_api_secrets,
            settings,
            db,
            code_version_str,
            code_version_hash,
            module_init_registry,
            task_group,
            dyn_server_bitcoin_rpc,
            Box::new(fedimint_server_ui::setup::router),
            Box::new(fedimint_server_ui::dashboard::router),
            server_opts.db_checkpoint_retention,
            Duration::from_secs(server_opts.session_timeout_secs),
            server_opts
                .p2p_max_connection_age_secs
                .map(Duration::from_secs),
            fedimint_server::ConnectionLimits::new(
                server_opts.iroh_api_max_connections,
                server_opts.iroh_api_max_requests_per_connection,
            ),
            server_opts.iroh_p2p_relays,
            iroh_next_api_settings,
        )
        .await
        .unwrap_or_else(|err| panic!("Main task returned error: {}", err.fmt_compact()));
        if stop == ConsensusStop::ScheduledShutdown(ShutdownRequest::AfterCurrentSession) {
            main_stopped_at_session_boundary.store(true, Ordering::SeqCst);
        }
    });

    let shutdown_future = root_task_group
        .make_handle()
        .make_shutdown_rx()
        .then(|()| async {
            info!(target: LOG_CORE, "Shutdown called");
        });

    shutdown_future.await;

    debug!(target: LOG_CORE, "Terminating main task");

    if let Err(err) = root_task_group.join_all(Some(SHUTDOWN_TIMEOUT)).await {
        error!(target: LOG_CORE, err = %err.fmt_compact(), "Error while shutting down task group");
    }

    debug!(target: LOG_CORE, "Shutdown complete");

    fedimint_logging::shutdown();

    drop(timing_total_runtime);

    if stopped_at_session_boundary.load(Ordering::SeqCst) {
        std::process::exit(SESSION_BOUNDARY_EXIT_CODE);
    }
    std::process::exit(-1);
}

pub fn default_modules() -> ServerModuleInitRegistry {
    let mut server_gens = ServerModuleInitRegistry::new();

    server_gens.attach(MintInit);
    server_gens.attach(fedimint_mintv2_server::MintInit);

    server_gens.attach(WalletInit);
    server_gens.attach(fedimint_walletv2_server::WalletInit);

    server_gens.attach(LightningInit);
    server_gens.attach(fedimint_lnv2_server::LightningInit);

    if !is_env_var_set(FM_DISABLE_META_MODULE_ENV) {
        server_gens.attach(MetaInit);
    }

    if is_env_var_set(FM_USE_UNKNOWN_MODULE_ENV) {
        server_gens.attach(UnknownInit);
    }

    server_gens
}

#[cfg(test)]
mod tests;
