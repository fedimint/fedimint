use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;

use anyhow::ensure;
use bitcoin::Network;
use clap::builder::BoolishValueParser;
use clap::{ArgGroup, Parser};
use fedimint_core::envs::{FM_IROH_DNS_ENV, FM_IROH_RELAY_ENV};
use fedimint_core::util::SafeUrl;
use fedimint_gateway_common::{LightningMode, V1_API_ENDPOINT};
use fedimint_lnv2_common::gateway_api::PaymentFee;

use super::envs;
use crate::envs::{
    FM_BITCOIND_PASSWORD_ENV, FM_BITCOIND_URL_ENV, FM_BITCOIND_USERNAME_ENV, FM_ESPLORA_URL_ENV,
    FM_GATEWAY_METRICS_LISTEN_ADDR_ENV, FM_GATEWAY_SKIP_SETUP_ENV,
};

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum DatabaseBackend {
    /// Use RocksDB database backend
    #[value(name = "rocksdb")]
    RocksDb,
    /// Use CursedRedb database backend (hybrid memory/redb)
    #[value(name = "cursed-redb")]
    CursedRedb,
}

/// Command line parameters for starting the gateway. `mode`, `data_dir`,
/// `listen`, and `api_addr` are all required.
#[derive(Parser)]
#[command(version)]
#[command(
    group(
        ArgGroup::new("bitcoind_password_auth")
           .args(["bitcoind_password", "bitcoind_password_file"])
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
pub struct GatewayOpts {
    #[clap(subcommand)]
    pub mode: LightningMode,

    /// Path to folder containing gateway config and data files
    #[arg(long = "data-dir", env = envs::FM_GATEWAY_DATA_DIR_ENV)]
    pub data_dir: PathBuf,

    /// Gateway webserver listen address
    #[arg(long = "listen", env = envs::FM_GATEWAY_LISTEN_ADDR_ENV)]
    listen: SocketAddr,

    /// Public URL from which the webserver API is reachable
    #[arg(long = "api-addr", env = envs::FM_GATEWAY_API_ADDR_ENV)]
    api_addr: Option<SafeUrl>,

    /// Gateway authentication hash (discouraged in argv/environment).
    /// Prefer --bcrypt-password-hash-file.
    #[arg(long = "bcrypt-password-hash", env = envs::FM_GATEWAY_BCRYPT_PASSWORD_HASH_ENV, hide_env_values = true, required_unless_present = "bcrypt_password_hash_file")]
    bcrypt_password_hash: Option<String>,

    /// Read the gateway authentication hash from a file (stdin is not
    /// supported)
    #[arg(long)]
    bcrypt_password_hash_file: Option<PathBuf>,

    /// Gateway liquidity manager for channel and liquidity management
    /// operations (discouraged in argv/environment). Prefer the file option.
    #[arg(long = "bcrypt_liquidity_manager_password_hash", env = envs::FM_GATEWAY_LIQUIDITY_MANAGER_BCRYPT_PASSWORD_HASH_ENV, hide_env_values = true)]
    bcrypt_liquidity_manager_password_hash: Option<String>,

    /// Read the liquidity manager authentication hash from a file (not stdin)
    #[arg(long)]
    bcrypt_liquidity_manager_password_hash_file: Option<PathBuf>,

    /// Bitcoin network this gateway will be running on
    #[arg(long = "network", env = envs::FM_GATEWAY_NETWORK_ENV)]
    network: Network,

    /// Number of route hints to return in invoices
    #[arg(
        long = "num-route-hints",
        env = envs::FM_NUMBER_OF_ROUTE_HINTS_ENV,
        default_value_t = super::DEFAULT_NUM_ROUTE_HINTS
    )]
    num_route_hints: u32,

    /// Database backend to use.
    #[arg(long, env = envs::FM_DB_BACKEND_ENV, value_enum, default_value = "rocksdb")]
    pub db_backend: DatabaseBackend,

    /// The username to use when connecting to bitcoind
    #[arg(long, env = FM_BITCOIND_USERNAME_ENV)]
    pub bitcoind_username: Option<String>,

    /// Bitcoin RPC password (discouraged in argv/environment).
    /// Prefer --bitcoind-password-file.
    #[arg(long, env = FM_BITCOIND_PASSWORD_ENV, hide_env_values = true)]
    pub bitcoind_password: Option<String>,

    /// Read the Bitcoin RPC password from a file (stdin is not supported)
    #[arg(long)]
    pub bitcoind_password_file: Option<PathBuf>,

    /// Bitcoind RPC URL, e.g. <http://127.0.0.1:8332>
    /// This should not include authentication parameters, they should be
    /// included in `FM_BITCOIND_USERNAME` and `FM_BITCOIND_PASSWORD`
    #[arg(long, env = FM_BITCOIND_URL_ENV)]
    pub bitcoind_url: Option<SafeUrl>,

    /// Esplora HTTP base URL, e.g. <https://mempool.space/api>
    #[arg(long, env = FM_ESPLORA_URL_ENV)]
    pub esplora_url: Option<SafeUrl>,

    /// The default routing fees that are applied to new federations
    #[arg(long = "default-routing-fees", env = envs::FM_DEFAULT_ROUTING_FEES_ENV, default_value_t = PaymentFee::TRANSACTION_FEE_DEFAULT)]
    default_routing_fees: PaymentFee,

    /// The default transaction fees that are applied to new federations
    #[arg(long = "default-transaction-fees", env = envs::FM_DEFAULT_TRANSACTION_FEES_ENV, default_value_t = PaymentFee::TRANSACTION_FEE_DEFAULT)]
    default_transaction_fees: PaymentFee,

    /// Gateway iroh listen address
    #[arg(long = "iroh-listen", env = envs::FM_GATEWAY_IROH_LISTEN_ADDR_ENV)]
    iroh_listen: Option<SocketAddr>,

    /// Gateway metrics listen address. If not set, defaults to localhost on the
    /// UI port + 1.
    #[arg(long = "metrics-listen", env = FM_GATEWAY_METRICS_LISTEN_ADDR_ENV)]
    metrics_listen: Option<SocketAddr>,

    /// Optional URL of the Iroh DNS server
    #[arg(long, env = FM_IROH_DNS_ENV)]
    iroh_dns: Option<SafeUrl>,

    /// Optional URLs of the Iroh relays to use for registering
    #[arg(long, env = FM_IROH_RELAY_ENV, value_delimiter = ',')]
    iroh_relays: Vec<SafeUrl>,

    #[arg(
        long,
        env = FM_GATEWAY_SKIP_SETUP_ENV,
        default_value_t = false,
        value_parser = BoolishValueParser::new()
    )]
    skip_setup: bool,

    /// Maximum burst of requests to the public invoice creation endpoint
    /// accepted before rate limiting kicks in
    #[arg(
        long = "invoice-rate-limit-burst",
        env = envs::FM_GATEWAY_INVOICE_RATE_LIMIT_BURST_ENV,
        default_value_t = super::DEFAULT_INVOICE_RATE_LIMIT_BURST,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    invoice_rate_limit_burst: u32,

    /// Sustained number of requests per second to the public invoice creation
    /// endpoint accepted before rate limiting kicks in
    #[arg(
        long = "invoice-rate-limit-per-second",
        env = envs::FM_GATEWAY_INVOICE_RATE_LIMIT_PER_SECOND_ENV,
        default_value_t = super::DEFAULT_INVOICE_RATE_LIMIT_PER_SECOND,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    invoice_rate_limit_per_second: u32,

    /// Maximum burst of login attempts from a single IP accepted before rate
    /// limiting kicks in
    #[arg(
        long = "login-rate-limit-burst",
        env = envs::FM_GATEWAY_LOGIN_RATE_LIMIT_BURST_ENV,
        default_value_t = super::DEFAULT_LOGIN_RATE_LIMIT_BURST,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    login_rate_limit_burst: u32,

    /// Sustained number of login attempts per minute from a single IP
    /// accepted before rate limiting kicks in
    #[arg(
        long = "login-rate-limit-per-minute",
        env = envs::FM_GATEWAY_LOGIN_RATE_LIMIT_PER_MINUTE_ENV,
        default_value_t = super::DEFAULT_LOGIN_RATE_LIMIT_PER_MINUTE,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    login_rate_limit_per_minute: u32,
}

impl GatewayOpts {
    /// Resolve secrets once at startup, before constructing runtime parameters.
    /// Reject conflicting sources without echoing their values.
    pub fn resolve_secret_inputs(&mut self) -> anyhow::Result<()> {
        let sources = [
            (
                &mut self.bcrypt_password_hash,
                &mut self.bcrypt_password_hash_file,
            ),
            (
                &mut self.bcrypt_liquidity_manager_password_hash,
                &mut self.bcrypt_liquidity_manager_password_hash_file,
            ),
            (
                &mut self.bitcoind_password,
                &mut self.bitcoind_password_file,
            ),
        ];
        for (value, file) in &sources {
            ensure!(
                value.is_none() || file.is_none(),
                "Specify only one value or file source for each secret"
            );
            ensure!(
                file.as_deref() != Some(std::path::Path::new("-")),
                "Daemon secrets require a file; stdin is not supported"
            );
        }
        for (value, file) in sources {
            if let Some(path) = file.take() {
                *value = Some(fedimint_core::util::read_secret_file(&path, 1024 * 1024)?);
            }
        }
        Ok(())
    }

    /// Converts the command line parameters into a helper struct the Gateway
    /// uses to store runtime parameters.
    pub fn to_gateway_parameters(&self) -> anyhow::Result<GatewayParameters> {
        let versioned_api = self.api_addr.clone().map(|api_addr| {
            api_addr
                .join(V1_API_ENDPOINT)
                .expect("Could not join v1 api_addr")
        });
        let bcrypt_password_hash = bcrypt::HashParts::from_str(
            self.bcrypt_password_hash
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("Missing gateway password hash"))?,
        )
        .map_err(|_| anyhow::anyhow!("Invalid gateway password hash"))?;
        let bcrypt_liquidity_manager_password_hash =
            if let Some(h) = &self.bcrypt_liquidity_manager_password_hash {
                Some(
                    bcrypt::HashParts::from_str(h)
                        .map_err(|_| anyhow::anyhow!("Invalid liquidity manager password hash"))?,
                )
            } else {
                None
            };

        // The defaults are copied into the config of every federation the gateway
        // connects to, so they have to satisfy the same limits `set_fees` enforces.
        // Rejecting them here means a fee that cannot be announced to LNv1 clients
        // never reaches the database.
        let send_fees = self
            .default_routing_fees
            .checked_add(self.default_transaction_fees)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Total of default routing and transaction fees overflowed, they may not exceed {}",
                    PaymentFee::SEND_FEE_LIMIT
                )
            })?;
        ensure!(
            send_fees.is_within(&PaymentFee::SEND_FEE_LIMIT),
            "Total of default routing and transaction fees exceeded {}",
            PaymentFee::SEND_FEE_LIMIT
        );
        ensure!(
            self.default_transaction_fees
                .is_within(&PaymentFee::RECEIVE_FEE_LIMIT),
            "Default transaction fees exceeded RECEIVE LIMIT {}",
            PaymentFee::RECEIVE_FEE_LIMIT
        );

        // Default metrics listen to localhost on UI port + 1
        let metrics_listen = self.metrics_listen.unwrap_or_else(|| {
            SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                self.listen.port() + 1,
            )
        });

        Ok(GatewayParameters {
            listen: self.listen,
            versioned_api,
            bcrypt_password_hash,
            bcrypt_liquidity_manager_password_hash,
            network: self.network,
            num_route_hints: self.num_route_hints,
            default_routing_fees: self.default_routing_fees,
            default_transaction_fees: self.default_transaction_fees,
            iroh_listen: self.iroh_listen,
            iroh_dns: self.iroh_dns.clone(),
            iroh_relays: self.iroh_relays.clone(),
            skip_setup: self.skip_setup,
            metrics_listen,
            invoice_rate_limit_burst: self.invoice_rate_limit_burst,
            invoice_rate_limit_per_second: self.invoice_rate_limit_per_second,
            login_rate_limit_burst: self.login_rate_limit_burst,
            login_rate_limit_per_minute: self.login_rate_limit_per_minute,
        })
    }
}

#[cfg(test)]
mod tests;

/// `GatewayParameters` is a helper struct that can be derived from
/// `GatewayOpts` that holds the CLI or environment variables that are specified
/// by the user.
///
/// If `GatewayConfiguration is set in the database, that takes precedence and
/// the optional parameters will have no affect.
#[derive(Debug)]
pub struct GatewayParameters {
    pub listen: SocketAddr,
    pub versioned_api: Option<SafeUrl>,
    pub bcrypt_password_hash: bcrypt::HashParts,
    pub bcrypt_liquidity_manager_password_hash: Option<bcrypt::HashParts>,
    pub network: Network,
    pub num_route_hints: u32,
    pub default_routing_fees: PaymentFee,
    pub default_transaction_fees: PaymentFee,
    pub iroh_listen: Option<SocketAddr>,
    pub iroh_dns: Option<SafeUrl>,
    pub iroh_relays: Vec<SafeUrl>,
    pub skip_setup: bool,
    pub metrics_listen: SocketAddr,
    pub invoice_rate_limit_burst: u32,
    pub invoice_rate_limit_per_second: u32,
    pub login_rate_limit_burst: u32,
    pub login_rate_limit_per_minute: u32,
}
