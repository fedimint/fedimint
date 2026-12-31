#![deny(clippy::pedantic)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_possible_wrap)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::default_trait_access)]
#![allow(clippy::doc_markdown)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::must_use_candidate)]
#![allow(clippy::return_self_not_must_use)]
#![allow(clippy::similar_names)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::large_futures)]
#![allow(clippy::struct_field_names)]

pub mod analytics;
pub mod cli;
pub mod client;
pub mod db;
pub mod public;
pub mod rate_limit;
pub mod trailer;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow, bail, ensure};
use axum::response::{IntoResponse, Response};
use bitcoin::Network;
use bitcoin::hashes::{Hash, sha256};
use fedimint_client::ClientHandleArc;
use fedimint_core::config::{ClientConfig, FederationId};
use fedimint_core::core::{ModuleKind, OperationId};
use fedimint_core::db::{
    AutocommitError, Committable, Database, DatabaseTransaction, IDatabaseTransactionOpsCore as _,
    IDatabaseTransactionOpsCoreTyped as _,
};
use fedimint_core::encoding::Encodable as _;
use fedimint_core::invite_code::InviteCode;
use fedimint_core::secp256k1::schnorr::Signature;
use fedimint_core::task::timeout;
use fedimint_core::time::{duration_since_epoch, now};
use fedimint_core::util::FmtCompact;
use fedimint_core::{Amount, crit, runtime};
use fedimint_gatewayv2_cli_core::{FederationJoinError, FederationRemoveError, NotJoinedError};
use fedimint_gwv2_client::api::GatewayFederationApi as _;
use fedimint_gwv2_client::events::{
    IncomingPaymentFailed, IncomingPaymentSucceeded, OutgoingPaymentFailed, OutgoingPaymentStarted,
    OutgoingPaymentSucceeded,
};
use fedimint_gwv2_client::{Cancelled, EXPIRATION_DELTA_MINIMUM_V2, GatewayClientModuleV2};
use fedimint_lnurl::VerifyResponse;
use fedimint_lnv2_common::contracts::PaymentImage;
use fedimint_lnv2_common::gateway_api::{
    CreateBolt11InvoicePayload, PaymentFee, RoutingInfo, SendPaymentPayload,
};
use fedimint_lnv2_common::{Bolt11InvoiceDescription, LightningInvoice};
use fedimint_logging::LOG_GATEWAY;
use futures::{FutureExt as _, StreamExt as _};
use lightning::routing::router::RouteParametersConfig;
use lightning::types::payment::{PaymentHash, PaymentPreimage};
use lightning_invoice::{
    Bolt11Invoice, Bolt11InvoiceDescription as LdkBolt11InvoiceDescription, Description,
};
use reqwest::StatusCode;
use tokio::sync::{Mutex, Notify, RwLock};
use tracing::{info, warn};

use crate::client::GatewayClientFactory;
use crate::db::{
    ClientConfigKey, ClientConfigKeyPrefix, IncomingContractKey, IncomingContractKeyPrefix,
    IncomingContractRow, OutgoingContractKey, OutgoingContractKeyPrefix, OutgoingContractRow,
    PaymentHashKey, ProcessedLdkEventKey, TrailerCursorKey, client_db_prefix, outgoing_contract,
};
use crate::rate_limit::TokenBucketRateLimiter;

/// Name of the gateway's database that is used for metadata and configuration
/// storage. Distinct from the v1 gateway's, so that one is never opened.
pub const DB_FILE: &str = "gatewaydv2.db";

/// Name of the folder that the gateway uses to store its node database.
/// Distinct from the v1 gateway's LDK folder.
pub const LDK_NODE_DB_FOLDER: &str = "gatewaydv2.ldk_node";

/// The names the v1 gateway stores its database and its LDK node under. A
/// data directory that holds either belongs to a v1 gateway.
pub const LEGACY_STORAGE_NAMES: [&str; 2] = ["gatewayd.db", "ldk_node"];

/// The fewest blocks an inbound HTLC may leave until LDK fails it back for
/// the gateway to fund the incoming contract and the federation to decrypt
/// its preimage.
const CLAIM_DEADLINE_MINIMUM_BLOCKS: u32 = 42;

/// Maximum burst of requests to the public invoice creation endpoint, as in
/// the v1 gateway.
pub const INVOICE_RATE_LIMIT_BURST: u32 = 50;

/// Sustained number of requests per second to the public invoice creation
/// endpoint, as in the v1 gateway.
pub const INVOICE_RATE_LIMIT_PER_SECOND: u32 = 5;

/// How long a verify request with `wait` blocks on an unpaid invoice before
/// it reports the payment as pending, as in the v1 gateway.
const VERIFY_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Error type for the gateway's public HTTP handlers; the admin socket's
/// handlers fail with [`cli::CliError`] instead. Wraps `anyhow::Error` and
/// responds with `500` plus the error message. The public
/// routes are the LNv2 protocol, whose clients only branch on success vs
/// failure, so there is no per-category status code or message redaction.
#[derive(Debug)]
pub struct GatewayError(anyhow::Error);

impl<E> From<E> for GatewayError
where
    E: Into<anyhow::Error>,
{
    fn from(err: E) -> Self {
        Self(err.into())
    }
}

// `Display` (not `Error`) so the handlers' tracing spans can render it as
// their `err` field, without making
// `GatewayError: Into<anyhow::Error>`, which would clash with the blanket
// `From` impl above.
impl std::fmt::Display for GatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        crit!(target: LOG_GATEWAY, err = %self.0.fmt_compact(), "Gateway request failed");
        (StatusCode::INTERNAL_SERVER_ERROR, self.0.to_string()).into_response()
    }
}

/// Decodes an event-log entry into a specific gateway event, gating on the
/// entry's `kind`/`module` first. `PersistedLogEntry::to_event` only attempts a
/// JSON deserialization, so without this gate a sibling event with a
/// compatible shape could decode by accident.
pub(crate) fn as_gw_event<E: fedimint_eventlog::Event>(
    entry: &fedimint_eventlog::PersistedLogEntry,
) -> Option<E> {
    (entry.kind == E::KIND && entry.module_kind() == E::MODULE.as_ref())
        .then(|| entry.to_event::<E>())
        .flatten()
}

/// The shared, cheaply-cloneable gateway state. Constructed as a struct
/// literal in `main` and handed to every long-running task (webserver, admin
/// CLI, LDK event loop, per-federation trailers); modeled on picomint's
/// `AppState`.
#[derive(Clone)]
pub struct AppState {
    /// Federation clients by id. Every joined federation's client is built at
    /// startup (see [`AppState::load_clients`]) or when it is joined, and taken
    /// out when it is removed, so a federation is joined exactly when its
    /// client is here.
    pub clients: Arc<RwLock<BTreeMap<FederationId, ClientHandleArc>>>,

    /// The joined federations that take no new payment: their payments in
    /// flight settle as usual, but no contract of theirs is registered or
    /// funded anymore, so their pending payments only ever become fewer. Set
    /// by [`AppState::disable_federation`], required by
    /// [`AppState::remove_federation`], and held in memory only, so a restart
    /// enables every federation again.
    pub disabled: Arc<RwLock<BTreeSet<FederationId>>>,

    /// The gateway's LDK lightning node, built in `main` before any task is
    /// spawned.
    pub node: Arc<ldk_node::Node>,

    /// Factory that builds a Fedimint client for a federation, which handles
    /// the communication with that federation.
    pub client_factory: GatewayClientFactory,

    /// Database for gateway metadata.
    pub gateway_db: Database,

    /// Path to the folder containing the gateway's config and data files. The
    /// admin CLI socket lives here.
    pub data_dir: PathBuf,

    /// The socket the gateway's public API webserver listens on.
    pub api_addr: SocketAddr,

    /// The Bitcoin network that the Lightning network is configured to.
    pub network: Network,

    /// The gateway's fee cut on outgoing payments.
    pub send_fee: PaymentFee,

    /// The gateway's fee cut on incoming payments.
    pub receive_fee: PaymentFee,

    /// The Lightning routing fee budget, enforced exactly as LDK's
    /// `max_total_routing_fee_msat` cap on external outgoing payments.
    pub routing_fee: PaymentFee,

    /// SQLite mirror of the gwv2 payment events, wiped and rebuilt from the
    /// client event logs on every startup (see [`analytics`]).
    pub analytics: analytics::Analytics,

    /// Held by [`AppState::send`] and [`AppState::receive`] from opening their
    /// database transaction until the payment is dispatched, and by the LDK
    /// event loop around each event, so the contract rows for a payment hash
    /// are only ever registered, funded or settled by one of them at a time.
    pub contract_lock: Arc<Mutex<()>>,

    /// Limits unauthenticated invoice creation, which burns CPU on contract
    /// verification and creates state on the Lightning node.
    pub invoice_rate_limiter: Arc<TokenBucketRateLimiter>,

    /// Notified when a federation's receive trailer panics, which `main`
    /// waits on to end the daemon: without its trailer a federation's
    /// receives are funded but never settled on the Lightning node.
    pub trailer_failed: Arc<Notify>,
}

impl AppState {
    /// Builds the client of every joined federation, picomint-style, before
    /// the gateway serves anything: each client's state machines and trailers
    /// resume right away, so a payment in flight at shutdown settles without
    /// waiting for fresh traffic to load its client.
    pub async fn load_clients(&self) -> anyhow::Result<()> {
        let configs = self
            .gateway_db
            .begin_transaction_nc()
            .await
            .find_by_prefix(&ClientConfigKeyPrefix)
            .await
            .collect::<Vec<_>>()
            .await;

        let mut clients = BTreeMap::new();

        for (key, config) in configs {
            clients.insert(key.0, self.build_client(key.0, config).await?);
        }

        self.clients.write().await.extend(clients.clone());

        // Only once every client is in the map: a trailer finalizing a direct
        // swap looks up the client of the swap's other federation.
        for (federation_id, client) in clients {
            self.spawn_trailers(federation_id, &client);
        }

        Ok(())
    }

    /// Opens a federation's client, joining it on first use of its database.
    async fn build_client(
        &self,
        federation_id: FederationId,
        config: ClientConfig,
    ) -> anyhow::Result<ClientHandleArc> {
        let mnemonic = client::load_mnemonic(&self.gateway_db)
            .await
            .expect("mnemonic should be set");

        Box::pin(self.client_factory.open(federation_id, config, &mnemonic)).await
    }

    /// Spawns a federation's trailers into its client's task group, so they
    /// shut down with the client when the federation is removed. The receive
    /// trailer tails the client's event log and settles inbound Lightning
    /// HTLCs as receives reach a terminal state; the analytics trailer mirrors
    /// the payment events into SQLite.
    fn spawn_trailers(&self, federation_id: FederationId, client: &ClientHandleArc) {
        let trailer = trailer::run(self.clone(), federation_id, client.clone());

        let trailer_failed = self.trailer_failed.clone();

        // The trailer persists its cursor only past the events it settled, so
        // the restart that follows replays the one it panicked on.
        client
            .task_group()
            .spawn_cancellable("gatewayv2 receive trailer", async move {
                if AssertUnwindSafe(trailer).catch_unwind().await.is_err() {
                    trailer_failed.notify_one();
                }
            });

        client.task_group().spawn_cancellable(
            "gatewayv2 analytics trailer",
            analytics::trailer(self.analytics.clone(), federation_id, client.clone()),
        );
    }

    /// Stops a joined federation from taking new payments, until the gateway
    /// restarts or the federation is removed.
    pub async fn disable_federation(
        &self,
        federation_id: FederationId,
    ) -> Result<(), NotJoinedError> {
        // A send or receive checks the flag while it holds this lock, so none
        // is admitted once this returns.
        let _contract_guard = self.contract_lock.lock().await;

        if !self.clients.read().await.contains_key(&federation_id) {
            return Err(NotJoinedError::NotJoined);
        }

        self.disabled.write().await.insert(federation_id);

        Ok(())
    }

    /// Whether the federation takes no new payments; see
    /// [`AppState::disable_federation`].
    async fn is_disabled(&self, federation_id: FederationId) -> bool {
        self.disabled.read().await.contains(&federation_id)
    }

    /// The client of a joined federation.
    pub async fn select_client(
        &self,
        federation_id: FederationId,
    ) -> anyhow::Result<ClientHandleArc> {
        self.clients
            .read()
            .await
            .get(&federation_id)
            .cloned()
            .ok_or_else(|| {
                anyhow!(
                    "No federation available for prefix {}",
                    federation_id.to_prefix()
                )
            })
    }

    /// Lists every joined federation by reading its `ClientConfig` from the
    /// database (picomint-style, balance-free): each entry is just the
    /// federation id and name read straight from the config.
    pub async fn federation_list(&self) -> Vec<fedimint_gatewayv2_cli_core::FederationInfo> {
        self.gateway_db
            .begin_transaction_nc()
            .await
            .find_by_prefix(&ClientConfigKeyPrefix)
            .await
            .map(
                |(key, config)| fedimint_gatewayv2_cli_core::FederationInfo {
                    federation_id: key.0,
                    federation_name: config.global.federation_name().map(str::to_string),
                },
            )
            .collect()
            .await
    }

    /// Ensures the federation exposes the three v2 modules the gateway needs.
    ///
    /// This checks module *kinds* only, which works on the raw, undecoded
    /// config returned by `preview`, so it can run at connect time without
    /// building a client. The network is intentionally not validated here; a
    /// mismatch surfaces later when the client is built and operates.
    fn ensure_v2_modules(config: &ClientConfig) -> Result<(), FederationJoinError> {
        for kind in ["lnv2", "mintv2", "walletv2"] {
            let module_kind = ModuleKind::from_static_str(kind);
            if !config.modules.values().any(|m| m.kind == module_kind) {
                return Err(FederationJoinError::MissingModule(kind.to_string()));
            }
        }

        Ok(())
    }

    /// Joins the federation behind `invite`: downloads its config, joins and
    /// starts its client, and persists the config so the client is rebuilt on
    /// every restart. The join's recovery of any ecash the seed held there
    /// runs on in the background, as in Conduit: mintv2 stays usable while it
    /// recovers and resumes the recovery whenever the client is opened.
    pub async fn connect_federation(&self, invite: InviteCode) -> Result<(), FederationJoinError> {
        let federation_id = invite.federation_id();

        if self.clients.read().await.contains_key(&federation_id) {
            return Err(FederationJoinError::AlreadyJoined);
        }

        let config = self
            .client_factory
            .download_config(&invite)
            .await
            .map_err(|e| FederationJoinError::ConfigUnavailable(e.to_string()))?;

        Self::ensure_v2_modules(&config)?;

        let client = self
            .build_client(federation_id, config.clone())
            .await
            .map_err(|e| FederationJoinError::JoinFailed(e.fmt_compact().to_string()))?;

        let mut dbtx = self.gateway_db.begin_transaction().await;

        dbtx.insert_entry(&ClientConfigKey(federation_id), &config)
            .await;

        dbtx.commit_tx().await;

        self.clients
            .write()
            .await
            .insert(federation_id, client.clone());

        self.spawn_trailers(federation_id, &client);

        Ok(())
    }

    /// Removes a federation, picomint-style: shuts its client down, then
    /// deletes its config, its client database and the gateway's contract rows
    /// for it in one transaction, so a crash mid-remove loses nothing halfway
    /// and re-joining later starts from clean state.
    ///
    /// Destructive: in-flight contracts are dropped with their rows. The
    /// federation has to be disabled first, so that no payment can start
    /// between the operator finding none in flight via the query route and
    /// the removal; failing to check might result in loss of funds.
    pub async fn remove_federation(
        &self,
        federation_id: FederationId,
    ) -> Result<(), FederationRemoveError> {
        if !self.clients.read().await.contains_key(&federation_id) {
            return Err(FederationRemoveError::NotJoined);
        }

        if !self.is_disabled(federation_id).await {
            return Err(FederationRemoveError::NotDisabled);
        }

        let client = self
            .clients
            .write()
            .await
            .remove(&federation_id)
            .ok_or(FederationRemoveError::NotJoined)?;

        // Wait for every task to observe cancellation before the wipe, so no
        // state machine or trailer is mid-write while its rows disappear. A
        // client that does not stop keeps its state: nothing is deleted, and
        // the next start loads the federation again.
        client.executor().stop_executor();

        if let Err(err) = client
            .task_group()
            .clone()
            .shutdown_join_all(Some(Duration::from_secs(30)))
            .await
        {
            warn!(
                target: LOG_GATEWAY,
                %federation_id,
                err = %err.fmt_compact(),
                "Failed to wait for the federation client to shut down"
            );

            return Err(FederationRemoveError::ShutdownTimedOut);
        }

        let mut dbtx = self.gateway_db.begin_transaction().await;

        dbtx.remove_entry(&ClientConfigKey(federation_id)).await;

        dbtx.remove_entry(&TrailerCursorKey(federation_id)).await;

        dbtx.raw_remove_by_prefix(&client_db_prefix(&federation_id))
            .await
            .expect("Failed to remove the federation's client database");

        let outgoing = dbtx
            .find_by_prefix(&OutgoingContractKeyPrefix)
            .await
            .filter(|entry| std::future::ready(entry.1.federation_id == federation_id))
            .collect::<Vec<_>>()
            .await;

        for (key, row) in outgoing {
            dbtx.remove_entry(&key).await;

            let LightningInvoice::Bolt11(invoice) = row.invoice;

            let payment_hash_key = PaymentHashKey(*invoice.payment_hash());

            // The hash index names the one contract that pays the invoice,
            // which may be another federation's; that one still needs the
            // entry to settle on the payment's outcome.
            if dbtx.get_value(&payment_hash_key).await == Some(key.0) {
                dbtx.remove_entry(&payment_hash_key).await;
            }
        }

        let incoming = dbtx
            .find_by_prefix(&IncomingContractKeyPrefix)
            .await
            .filter(|entry| std::future::ready(entry.1.federation_id == federation_id))
            .map(|entry| entry.0)
            .collect::<Vec<_>>()
            .await;

        for key in incoming {
            dbtx.remove_entry(&key).await;
        }

        dbtx.commit_tx().await;

        // Joining the federation again starts it enabled.
        self.disabled.write().await.remove(&federation_id);

        info!(target: LOG_GATEWAY, %federation_id, "Removed federation");

        Ok(())
    }
}

// Lightning Gateway implementation
impl AppState {
    /// Returns payment information that LNv2 clients can use to instruct this
    /// Gateway to pay an invoice or receive a payment. Returns `None` if the
    /// federation is not joined.
    pub async fn gateway_info(
        &self,
        federation_id: &FederationId,
    ) -> anyhow::Result<Option<RoutingInfo>> {
        let Ok(client) = self.select_client(*federation_id).await else {
            return Ok(None);
        };

        // A disabled federation takes no new payment, so it advertises none.
        if self.is_disabled(*federation_id).await {
            return Ok(None);
        }

        let module_public_key = client
            .get_first_module::<GatewayClientModuleV2>()
            .expect("Must have client module")
            .keypair
            .public_key();

        // This route is public and unauthenticated, and both fees come straight
        // from operator flags without passing a limit check, so their sum must
        // not be able to panic here.
        let send_fee_default = self
            .routing_fee
            .checked_add(self.send_fee)
            .context("The configured routing and send fees cannot be added")?;

        Ok(Some(RoutingInfo {
            lightning_public_key: self.node.node_id(),
            lightning_alias: Some(self.node.node_alias().map_or_else(
                || format!("LDK Fedimint Gateway Node {}", self.node.node_id()),
                |alias| alias.to_string(),
            )),
            module_public_key,
            send_fee_default,
            // The base fee ensures that the gateway does not loose sats sending the payment due
            // to fees paid on the transaction claiming the outgoing contract or
            // subsequent transactions spending the newly issued ecash
            send_fee_minimum: self.send_fee,
            expiration_delta_default: 1440,
            expiration_delta_minimum: EXPIRATION_DELTA_MINIMUM_V2,
            // A federation that is not joined advertises no routing info at
            // all, so whenever this is served the gateway accepts incoming
            // payments.
            receive_enabled: true,
            // The base fee ensures that the gateway does not loose sats receiving the payment
            // due to fees paid on the transaction funding the incoming contract
            receive_fee: self.receive_fee,
        }))
    }

    /// Orchestrates an outgoing LNv2 payment, modeled on picomint's
    /// `AppState::send`. Verifies the request, then in one write transaction
    /// registers the contract in the daemon-global outgoing-contract table,
    /// logs the send-started event on the source federation, and kicks off
    /// either a direct-swap receive on the target federation or a
    /// fire-and-forget LN send via LDK. Returns once a terminal
    /// [`OutgoingPaymentSucceeded`] / [`OutgoingPaymentFailed`] event is
    /// observed in the source federation's event log: the terminal is driven
    /// out-of-band by the LDK `PaymentSuccessful`/`PaymentFailed` handlers
    /// (external sends) or the receive trailer (direct swaps).
    ///
    /// No [`SendStateMachine`] is spawned — the daemon owns the payment.
    ///
    /// [`SendStateMachine`]: fedimint_gwv2_client::GatewayClientModuleV2
    pub async fn send(
        &self,
        payload: SendPaymentPayload,
    ) -> anyhow::Result<std::result::Result<[u8; 32], Signature>> {
        let f1_client = self.select_client(payload.federation_id).await?;

        let f1_module = f1_client
            .get_first_module::<GatewayClientModuleV2>()
            .expect("Must have client module");

        // --- Verify the request -------------------------------------------

        ensure!(
            payload.contract.claim_pk == f1_module.keypair.public_key(),
            "The outgoing contract is keyed to another gateway"
        );

        // This prevents DOS attacks where an attacker submits a different
        // invoice for the sender's contract.
        ensure!(
            payload.contract.verify_invoice_auth(
                payload.invoice.consensus_hash::<sha256::Hash>(),
                &payload.auth,
            ),
            "Invalid auth signature for the invoice data"
        );

        // The contract must be confirmed by the federation before we act on it
        // to prevent DOS attacks.
        let (contract_id, expiration) = f1_module
            .module_api
            .outgoing_contract_expiration(payload.outpoint)
            .await
            .map_err(|_| anyhow!("The gateway can not reach the federation"))?
            .ok_or(anyhow!("The outgoing contract has not yet been confirmed"))?;

        ensure!(
            contract_id == payload.contract.contract_id(),
            "Contract Id returned by the federation does not match contract in request"
        );

        let LightningInvoice::Bolt11(invoice) = payload.invoice.clone();

        let amount = invoice
            .amount_milli_satoshis()
            .ok_or(anyhow!("Invoice is missing amount"))?;

        ensure!(
            PaymentImage::Hash(*invoice.payment_hash()) == payload.contract.payment_image,
            "The invoices payment hash does not match the contracts payment hash"
        );

        // The invoice's expiry is deliberately not checked here. Rejecting the
        // request returns a plain error, which leaves the sender's contract
        // funded until it times out, while attempting the payment fails it via
        // the LDK `PaymentFailed` event and hence hands the sender a forfeit
        // signature to reclaim the funds immediately. Neither ldk-node nor LDK
        // enforce the expiry either, so an invoice the payee still honors is
        // simply paid.

        let min_contract_amount = self
            .gateway_info(&payload.federation_id)
            .await?
            .ok_or(anyhow!("Routing Info not available"))?
            .send_fee_minimum
            .add_to(amount);

        let max_fee = payload
            .contract
            .amount
            .checked_sub(min_contract_amount)
            .ok_or(anyhow!("The outgoing contract is underfunded"))?;

        let max_delay = expiration.saturating_sub(EXPIRATION_DELTA_MINIMUM_V2);

        ensure!(
            max_delay > 0,
            "The contract expiration is too close to forward the payment"
        );

        // Every contract a sender submits is its own row and operation, and a
        // contract is funded once: a forfeit signature releases every funding
        // of its contract, so a second funding would refund the first. The
        // payment hash index below names the contract that pays the invoice.
        let operation_id = OperationId::from_encodable(&payload.contract.contract_id());

        // --- Insert the outgoing-contract row + log the send-started ------
        // --- event on F1 (one tx); short-circuit on retry ------------------

        let row = OutgoingContractRow {
            federation_id: payload.federation_id,
            contract: payload.contract.clone(),
            outpoint: payload.outpoint,
            invoice: payload.invoice.clone(),
        };

        // The row registration and the dispatch below must be observed as one
        // step by every other request and LDK event for the same payment hash.
        let contract_guard = self.contract_lock.lock().await;

        ensure!(
            !self.is_disabled(payload.federation_id).await,
            "The federation is disabled"
        );

        let mut dbtx = self.gateway_db.begin_transaction().await;

        if let Some(existing_row) = dbtx
            .insert_entry(&OutgoingContractKey(operation_id), &row)
            .await
        {
            // A previous request already owns this contract; drop the
            // re-insert and await its terminal.
            dbtx.ignore_uncommitted();

            // A second funding of the contract gets neither a payment nor a
            // signature: its sender refunds it with the signature the first
            // funding received, or waits out its expiration while the first
            // is paid.
            ensure!(
                existing_row.outpoint == payload.outpoint,
                "The contract already has a funding"
            );

            drop(dbtx);
            drop(contract_guard);

            return Self::subscribe_send(&f1_client, operation_id).await;
        }

        let operation_start = now();

        let started = || OutgoingPaymentStarted {
            operation_start,
            outgoing_contract: payload.contract.clone(),
            min_contract_amount,
            invoice_amount: Amount::from_msats(amount),
            max_delay,
            destination_node: Some(invoice.get_payee_pub_key()),
        };

        {
            let f1_client_dbtx = dbtx.to_ref_with_prefix(client_db_prefix(&payload.federation_id));

            let mut f1_module_dbtx = f1_client_dbtx
                .with_prefix_module_id(f1_module.id)
                .0
                .into_nc();

            f1_module
                .log_send_started_dbtx(&mut f1_module_dbtx, operation_id, started())
                .await;
        }

        let dispatch = match self
            .start_payment(&mut dbtx, &payload, &invoice, amount, max_fee, max_delay)
            .await
        {
            Ok(dispatch) => {
                dbtx.commit_tx().await;

                dispatch
            }
            Err(error) => {
                // Funding a direct swap's receive can fail after the mint has
                // taken notes out of the wallet for it, and those writes sit
                // in this transaction. So it is dropped whole, and the row,
                // the send-started event and the forfeit are written to a
                // fresh one that holds nothing of the failed attempt.
                dbtx.ignore_uncommitted();

                drop(dbtx);

                let mut dbtx = self.gateway_db.begin_transaction().await;

                dbtx.insert_entry(&OutgoingContractKey(operation_id), &row)
                    .await;

                {
                    let f1_client_dbtx =
                        dbtx.to_ref_with_prefix(client_db_prefix(&payload.federation_id));

                    let mut f1_module_dbtx = f1_client_dbtx
                        .with_prefix_module_id(f1_module.id)
                        .0
                        .into_nc();

                    f1_module
                        .log_send_started_dbtx(&mut f1_module_dbtx, operation_id, started())
                        .await;

                    f1_module
                        .finalize_send_dbtx(
                            &mut f1_module_dbtx,
                            operation_id,
                            payload.contract.clone(),
                            payload.outpoint,
                            Err(error),
                        )
                        .await;
                }

                dbtx.commit_tx().await;

                None
            }
        };

        // The row and the hash index are committed before the payment leaves,
        // so a crash after the dispatch cannot leave a paid invoice without
        // the claim on its contract. A crash before it leaves an open row no
        // LDK event resolves: nothing tells such a send apart from one LDK
        // accepted but had not recorded yet, so it is never forfeited and its
        // sender reclaims the contract once it expires. External LN payment,
        // fire-and-forget: the outcome arrives via the LDK `PaymentSuccessful`
        // / `PaymentFailed` events.
        if let Some(params) = dispatch
            && let Err(error) = self.node.bolt11_payment().send(&invoice, Some(params))
        {
            // LDK reports a persistence failure after it has taken the payment
            // on, so the payment may still settle and the contract stays open
            // for its event, or for its expiration.
            if matches!(error, ldk_node::NodeError::PersistenceFailed) {
                warn!(
                    target: LOG_GATEWAY,
                    payment_hash = %invoice.payment_hash(),
                    "LDK could not persist a payment it accepted"
                );
            } else {
                // A duplicate is cancelled like any other refusal: LDK reports
                // one for any payment it holds under the hash, an invoice this
                // gateway issued included, and none of those settles this send.
                f1_module
                    .finalize_send(
                        operation_id,
                        payload.contract,
                        payload.outpoint,
                        Err(Cancelled::LightningRpcError(error.to_string())),
                    )
                    .await;
            }
        }

        drop(contract_guard);

        // --- Await the terminal event on the source federation ------------

        Self::subscribe_send(&f1_client, operation_id).await
    }

    /// Prepares the payment of an outgoing contract whose row and send-started
    /// event are written: returns the route parameters of an LN send, which
    /// the caller dispatches to LDK once the transaction commits, or funds a
    /// direct-swap receive on the target federation and returns `None`. An
    /// invoice gets one attempt: a further contract for a payment hash the
    /// gateway has taken on fails here and is refunded, which is safe
    /// because the forfeit signature releases only the funding it names. A
    /// direct swap takes the invoice on once it funds the contract, and an
    /// invoice whose contract is funded has none left to swap to. Every
    /// error cancels the send, since the contract settles only through the
    /// gateway.
    async fn start_payment(
        &self,
        dbtx: &mut DatabaseTransaction<'_, Committable>,
        payload: &SendPaymentPayload,
        invoice: &Bolt11Invoice,
        amount: u64,
        max_fee: Amount,
        max_delay: u64,
    ) -> std::result::Result<Option<RouteParametersConfig>, Cancelled> {
        let payment_hash = *invoice.payment_hash();

        let operation_id = OperationId::from_encodable(&payload.contract.contract_id());

        if dbtx
            .get_value(&PaymentHashKey(payment_hash))
            .await
            .is_some()
        {
            return Err(Cancelled::DuplicatePayment);
        }

        let incoming_operation_id = OperationId::from_encodable(&payment_hash);

        if self.node.node_id() != invoice.get_payee_pub_key() {
            // An invoice this gateway issued for the hash is only ever paid by
            // the direct swap below. LDK would refuse any other invoice for it
            // as a duplicate, but the LDK event marker is keyed by payment
            // hash and shared by inbound and outbound events, so the send is
            // cancelled before it enters the index.
            if dbtx
                .get_value(&IncomingContractKey(incoming_operation_id))
                .await
                .is_some()
            {
                return Err(Cancelled::LightningRpcError(
                    "An invoice for this payment hash was issued by this gateway".to_string(),
                ));
            }

            dbtx.insert_new_entry(&PaymentHashKey(payment_hash), &operation_id)
                .await;

            return Ok(Some(RouteParametersConfig {
                max_total_routing_fee_msat: Some(max_fee.msats),
                max_total_cltv_expiry_delta: max_delay as u32,
                ..Default::default()
            }));
        }

        // Direct swap: the invoice was issued by this gateway, so a registered
        // incoming contract is the payment's target. Fund it; the receive
        // trailer finalizes the send once the receive settles. An invoice of
        // our own node that no receive registered has no target.
        let incoming_row = dbtx
            .get_value(&IncomingContractKey(incoming_operation_id))
            .await
            .ok_or(Cancelled::FinalizationError(
                "No contract is registered for this payment hash".to_string(),
            ))?;

        if incoming_row.amount.msats != amount {
            return Err(Cancelled::FinalizationError(
                "Direct-swap amount mismatch".to_string(),
            ));
        }

        // The swap would fund a contract of the target federation.
        if self.is_disabled(incoming_row.federation_id).await {
            return Err(Cancelled::FinalizationError(
                "The invoice's federation is disabled".to_string(),
            ));
        }

        let f2_client = self
            .select_client(incoming_row.federation_id)
            .await
            .expect("Direct-swap target federation not connected");

        let f2_module = f2_client
            .get_first_module::<GatewayClientModuleV2>()
            .expect("Must have client module");

        let client_operation_id = OperationId::from_encodable(&incoming_row.contract);

        // The contract is funded once, however its invoice is paid; a contract
        // an inbound HTLC funded has nothing left to swap to.
        if f2_client.operation_exists(client_operation_id).await {
            return Err(Cancelled::FinalizationError(
                "The contract is already funded".to_string(),
            ));
        }

        {
            let f2_client_dbtx =
                dbtx.to_ref_with_prefix(client_db_prefix(&incoming_row.federation_id));

            let mut f2_module_dbtx = f2_client_dbtx
                .with_prefix_module_id(f2_module.id)
                .0
                .into_nc();

            f2_module
                .start_receive_dbtx(
                    &mut f2_module_dbtx,
                    client_operation_id,
                    incoming_row.contract,
                    amount,
                )
                .await
                .map_err(|error| {
                    Cancelled::FinalizationError(format!(
                        "Could not fund the direct swap's receive: {error}"
                    ))
                })?;
        }

        // Only a funded swap enters the hash index, so the receive outcome
        // that settles this send is the one of the funding it started.
        dbtx.insert_new_entry(&PaymentHashKey(payment_hash), &operation_id)
            .await;

        info!(
            target: LOG_GATEWAY,
            %payment_hash,
            amount_msat = amount,
            "Funding direct swap receive"
        );

        Ok(None)
    }

    /// Tails the operation's event log on the source federation until the send
    /// reaches a terminal event, returning the preimage on success or the
    /// forfeit signature on cancellation. Replays history, so a completed
    /// operation returns immediately.
    async fn subscribe_send(
        client: &ClientHandleArc,
        operation_id: OperationId,
    ) -> anyhow::Result<std::result::Result<[u8; 32], Signature>> {
        let mut stream = client.subscribe_operation_events(operation_id);

        while let Some(entry) = stream.next().await {
            if let Some(ev) = as_gw_event::<OutgoingPaymentSucceeded>(&entry) {
                return Ok(Ok(ev.preimage.expect("preimage is always recorded")));
            }

            if let Some(ev) = as_gw_event::<OutgoingPaymentFailed>(&entry) {
                let cancelled = &ev.error;
                warn!(target: LOG_GATEWAY, ?cancelled, "Outgoing lightning payment is cancelled");
                return Ok(Err(ev
                    .forfeit_signature
                    .expect("forfeit signature is always recorded")));
            }
        }

        Err(anyhow!(
            "Event stream ended before the send reached a terminal state"
        ))
    }

    /// Finalizes an outgoing contract on its source federation: claims it with
    /// `Ok((preimage, ln_fee))` or forfeits it with `Err(error)`. The realized
    /// Lightning routing fee is zero on the direct-swap path.
    pub(crate) async fn finalize_send_for(
        &self,
        federation_id: FederationId,
        contract: fedimint_lnv2_common::contracts::OutgoingContract,
        outpoint: fedimint_core::OutPoint,
        outcome: Result<([u8; 32], Amount), Cancelled>,
    ) {
        let operation_id = OperationId::from_encodable(&contract.contract_id());

        self.select_client(federation_id)
            .await
            .expect("source federation for outgoing contract is joined")
            .get_first_module::<GatewayClientModuleV2>()
            .expect("Must have client module")
            .finalize_send(operation_id, contract, outpoint, outcome)
            .await;
    }

    /// Creates a BOLT11 invoice for an incoming LNv2 payment by fetching it
    /// from the lightning node, then registers the incoming contract and the
    /// invoice under the payment hash so that inbound lightning payments can be
    /// matched as a receive attempt to a specific federation.
    pub async fn receive(
        &self,
        payload: CreateBolt11InvoicePayload,
    ) -> anyhow::Result<Bolt11Invoice> {
        // Unauthenticated invoice creation consumes resources on the Lightning
        // node and burns CPU on contract verification, so the request rate is
        // limited before any other work is done.
        ensure!(
            self.invoice_rate_limiter.try_acquire(),
            "Too many invoice requests, try again later"
        );

        // Verifying the contract is two pairings; keep them off the async workers.
        let contract = payload.contract.clone();

        if !runtime::spawn_blocking(move || contract.verify()).await {
            bail!("The contract is invalid");
        }

        let payment_info = self
            .gateway_info(&payload.federation_id)
            .await?
            .with_context(|| format!("Federation {} does not exist", payload.federation_id))?;

        if payload.contract.commitment.refund_pk != payment_info.module_public_key {
            bail!("The incoming contract is keyed to another gateway");
        }

        let contract_amount = payment_info.receive_fee.subtract_from(payload.amount.msats);

        if contract_amount == Amount::ZERO {
            bail!("Zero amount incoming contracts are not supported");
        }

        if contract_amount != payload.contract.commitment.amount {
            bail!("The contract amount does not pay the correct amount of fees");
        }

        if payload.contract.commitment.expiration_or_fee <= duration_since_epoch().as_secs() {
            bail!("The contract has already expired");
        }

        let payment_hash = match payload.contract.commitment.payment_image {
            PaymentImage::Hash(payment_hash) => payment_hash,
            PaymentImage::Point(..) => {
                bail!("PaymentImage is not a payment hash");
            }
        };

        let operation_id = OperationId::from_encodable(&payment_hash);

        let contract_guard = self.contract_lock.lock().await;

        ensure!(
            !self.is_disabled(payload.federation_id).await,
            "The federation is disabled"
        );

        let mut dbtx = self.gateway_db.begin_transaction().await;

        // The hash of an outgoing contract this gateway is paying cannot also
        // be the hash of an invoice it issues.
        ensure!(
            dbtx.get_value(&PaymentHashKey(payment_hash))
                .await
                .is_none(),
            "The payment hash already has a payment attempt"
        );

        ensure!(
            dbtx.get_value(&IncomingContractKey(operation_id))
                .await
                .is_none(),
            "PaymentHash is already registered"
        );

        let description = match &payload.description {
            Bolt11InvoiceDescription::Direct(description) => LdkBolt11InvoiceDescription::Direct(
                Description::new(description.clone())
                    .map_err(|_| anyhow!("Invalid invoice description"))?,
            ),
            Bolt11InvoiceDescription::Hash(hash) => {
                LdkBolt11InvoiceDescription::Hash(lightning_invoice::Sha256(*hash))
            }
        };

        let invoice = self
            .node
            .bolt11_payment()
            .receive_for_hash(
                payload.amount.msats,
                &description,
                payload.expiry_secs,
                PaymentHash(*payment_hash.as_byte_array()),
            )
            .map_err(|e| anyhow!("Failed to create LDK invoice: {e}"))?;

        let invoice = Bolt11Invoice::from_str(&invoice.to_string()).map_err(|e| anyhow!("{e}"))?;

        let row = IncomingContractRow {
            federation_id: payload.federation_id,
            contract: payload.contract,
            invoice: LightningInvoice::Bolt11(invoice.clone()),
            amount: payload.amount,
        };

        dbtx.insert_new_entry(&IncomingContractKey(operation_id), &row)
            .await;

        dbtx.commit_tx().await;

        drop(contract_guard);

        Ok(invoice)
    }

    /// Checks whether a receive has settled, returning the preimage once it
    /// has. With `wait`, tails the operation's event log until it reaches a
    /// terminal state.
    pub async fn verify(
        &self,
        payment_hash: sha256::Hash,
        wait: bool,
    ) -> std::result::Result<VerifyResponse, String> {
        let registered = self
            .gateway_db
            .begin_transaction_nc()
            .await
            .get_value(&IncomingContractKey(OperationId::from_encodable(
                &payment_hash,
            )))
            .await
            .ok_or("Unknown payment hash".to_string())?;

        let client = self
            .select_client(registered.federation_id)
            .await
            .map_err(|_| "Not connected to federation".to_string())?;

        // Client-side operations are keyed by the contract (see
        // `handle_payment_claimable` / `relay_direct_swap`).
        let operation_id = OperationId::from_encodable(&registered.contract);

        // Fast path: scan the operation's event log for a terminal receive.
        if !wait {
            for entry in client.read_operation_events(operation_id).await {
                if let Some(ev) = as_gw_event::<IncomingPaymentSucceeded>(&entry) {
                    return Ok(VerifyResponse {
                        status: "OK".to_string(),
                        settled: true,
                        preimage: Some(ev.preimage.expect("preimage is always recorded")),
                    });
                }
            }

            return Ok(VerifyResponse {
                status: "OK".to_string(),
                settled: false,
                preimage: None,
            });
        }

        // Slow path: tail the operation's event log until it reaches a terminal,
        // reporting the payment as pending if it is not paid in time.
        let wait_for_terminal = async {
            let mut stream = client.subscribe_operation_events(operation_id);

            while let Some(entry) = stream.next().await {
                if let Some(ev) = as_gw_event::<IncomingPaymentSucceeded>(&entry) {
                    return Ok(VerifyResponse {
                        status: "OK".to_string(),
                        settled: true,
                        preimage: Some(ev.preimage.expect("preimage is always recorded")),
                    });
                }

                if as_gw_event::<IncomingPaymentFailed>(&entry).is_some() {
                    return Err("Payment has failed".to_string());
                }
            }

            Err("Event stream ended before the receive reached a terminal state".to_string())
        };

        timeout(VERIFY_WAIT_TIMEOUT, wait_for_terminal)
            .await
            .unwrap_or_else(|_| {
                Ok(VerifyResponse {
                    status: "OK".to_string(),
                    settled: false,
                    preimage: None,
                })
            })
    }
}

/// Funding the incoming contract of a claimable HTLC failed, for the payment
/// hash it carries.
#[derive(Debug)]
struct ReceiveFundingFailed(sha256::Hash);

// LDK event loop
impl AppState {
    /// Drives the LDK node's event queue until the task is aborted (on process
    /// shutdown). Inbound payments become claimable here; outbound payment
    /// outcomes finalize their outgoing contracts. Each event is acknowledged
    /// with `event_handled` before the next is pulled. Modeled on picomint's
    /// `process_ldk_events`.
    pub async fn process_ldk_events(self) {
        info!(target: LOG_GATEWAY, "Gateway is running");
        loop {
            let event = self.node.next_event_async().await;

            // Serializes the event with `send` and `receive`, so a claimable
            // HTLC and a direct swap for the same contract see each other's
            // committed writes instead of both funding its receive.
            let contract_guard = self.contract_lock.lock().await;

            // One write transaction per event, picomint-style: the
            // once-per-event marker and the event's client-side work commit
            // atomically. Commits race the federation clients' state machine
            // executors (optimistic concurrency), so the transaction is
            // retried via autocommit. The handlers' LDK side effect
            // (`fail_for_hash`) is idempotent, so re-running the closure is
            // safe.
            let outcome = self
                .gateway_db
                .autocommit(
                    |dbtx, _| {
                        let event = event.clone();
                        let this = &self;
                        Box::pin(async move { this.process_ldk_event(dbtx, event).await })
                    },
                    Some(100),
                )
                .await;

            match outcome {
                Ok(()) => {}
                // Funding the receive can fail after the mint has taken notes
                // out of the wallet for it. The closure's error dropped that
                // transaction with those writes; the once-per-event marker
                // goes into a fresh one, and the HTLC is failed back.
                Err(AutocommitError::ClosureError {
                    error: ReceiveFundingFailed(payment_hash),
                    ..
                }) => {
                    let mut dbtx = self.gateway_db.begin_transaction().await;

                    dbtx.insert_entry(&ProcessedLdkEventKey(payment_hash.to_byte_array()), &())
                        .await;

                    dbtx.commit_tx().await;

                    self.fail_for_hash(payment_hash);
                }
                Err(AutocommitError::CommitFailed { last_error, .. }) => {
                    panic!("Failed to commit LDK event dbtx: {last_error}")
                }
            }

            drop(contract_guard);

            if let Err(err) = self.node.event_handled() {
                warn!(target: LOG_GATEWAY, err = %err.fmt_compact(), "LDK could not mark event handled");
            }
        }
    }

    /// Processes one LDK event inside the caller's write transaction, which
    /// the caller commits on `Ok` and must drop on an error.
    async fn process_ldk_event(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        event: ldk_node::Event,
    ) -> Result<(), ReceiveFundingFailed> {
        match event {
            ldk_node::Event::PaymentClaimable {
                payment_hash,
                claimable_amount_msat,
                claim_deadline,
                ..
            } => {
                let payment_hash = sha256::Hash::from_byte_array(payment_hash.0);
                self.handle_payment_claimable(
                    dbtx,
                    payment_hash,
                    claimable_amount_msat,
                    claim_deadline,
                )
                .await?;
            }
            ldk_node::Event::PaymentSuccessful {
                payment_hash,
                payment_preimage: Some(preimage),
                fee_paid_msat,
                ..
            } => {
                let payment_hash = sha256::Hash::from_byte_array(payment_hash.0);
                self.handle_payment_terminal(
                    dbtx,
                    payment_hash,
                    Ok((preimage.0, Amount::from_msats(fee_paid_msat.unwrap_or(0)))),
                )
                .await;
            }
            ldk_node::Event::PaymentFailed {
                payment_hash: Some(payment_hash),
                reason,
                ..
            } => {
                let payment_hash = sha256::Hash::from_byte_array(payment_hash.0);
                let error = Cancelled::LightningRpcError(reason.map_or_else(
                    || "unknown failure reason".to_string(),
                    |r| format!("{r:?}"),
                ));
                self.handle_payment_terminal(dbtx, payment_hash, Err(error))
                    .await;
            }
            _ => {}
        }

        Ok(())
    }

    /// Handles an inbound Lightning payment that the LDK node reports as
    /// claimable. If it matches the issued invoice's amount and leaves enough
    /// blocks until its claim deadline, submits the incoming-contract funding
    /// tx and spawns the federation-local Receive state machine (via
    /// [`start_receive_dbtx`]); on amount mismatch, a deadline too close, a
    /// hash a direct swap pays, a contract already funded or a funding
    /// failure (e.g. insufficient gateway liquidity) fails the HTLC back so
    /// the sender is refunded promptly.
    ///
    /// A funding failure returns [`ReceiveFundingFailed`] without failing the
    /// HTLC: the funding may have written to the transaction before it
    /// failed, so the caller drops the transaction and records the
    /// [`ProcessedLdkEventKey`] marker in a fresh one. Either way each payment
    /// hash gets one shot, as in picomint.
    ///
    /// The upstream HTLC is *not* claimed here — that is driven out-of-band by
    /// the per-client receive trailer once the Receive SM reaches success.
    ///
    /// [`start_receive_dbtx`]: fedimint_gwv2_client::GatewayClientModuleV2::start_receive_dbtx
    async fn handle_payment_claimable(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        payment_hash: sha256::Hash,
        amount_msat: u64,
        claim_deadline: Option<u32>,
    ) -> Result<(), ReceiveFundingFailed> {
        if dbtx
            .insert_entry(&ProcessedLdkEventKey(payment_hash.to_byte_array()), &())
            .await
            .is_some()
        {
            return Ok(());
        }

        let operation_id = OperationId::from_encodable(&payment_hash);

        // A hash an outgoing contract pays belongs to a direct swap, whose
        // receive outcome the trailer settles against that send, so an HTLC
        // for it would fund the contract for nothing.
        if dbtx
            .get_value(&PaymentHashKey(payment_hash))
            .await
            .is_some()
        {
            warn!(
                target: LOG_GATEWAY,
                %payment_hash,
                "Claimable payment hash is paid by a direct swap; failing HTLC"
            );
            self.fail_for_hash(payment_hash);
            return Ok(());
        }

        // LDK only fires PaymentClaimable for hashes we registered via
        // `receive_for_hash` in `AppState::receive`, which commits the
        // IncomingContract row before returning the invoice; the row is gone
        // only if its federation was removed since.
        let Some(registered) = dbtx.get_value(&IncomingContractKey(operation_id)).await else {
            warn!(
                target: LOG_GATEWAY,
                %payment_hash,
                "Claimable payment's federation was removed; failing HTLC"
            );
            self.fail_for_hash(payment_hash);
            return Ok(());
        };

        // The HTLC pays the invoice amount, which is the contract amount plus
        // the gateway's receive fee — not `contract.commitment.amount`.
        if registered.amount.msats != amount_msat {
            warn!(
                target: LOG_GATEWAY,
                %payment_hash,
                "Claimable payment amount does not match the issued invoice; failing HTLC"
            );
            self.fail_for_hash(payment_hash);
            return Ok(());
        }

        // An invoice issued before its federation was disabled would still
        // start a payment there.
        if self.is_disabled(registered.federation_id).await {
            warn!(
                target: LOG_GATEWAY,
                %payment_hash,
                "Claimable payment's federation is disabled; failing HTLC"
            );
            self.fail_for_hash(payment_hash);
            return Ok(());
        }

        let height = self.node.status().current_best_block.height;

        // LDK fails the HTLC back at its claim deadline, so the contract
        // funded below has to be decrypted before then; an HTLC without a
        // known deadline or with too few blocks left is not worth funding.
        if claim_deadline.is_none_or(|deadline| deadline < height + CLAIM_DEADLINE_MINIMUM_BLOCKS) {
            warn!(
                target: LOG_GATEWAY,
                %payment_hash,
                ?claim_deadline,
                height,
                "Claimable payment deadline is too close; failing HTLC"
            );
            self.fail_for_hash(payment_hash);
            return Ok(());
        }

        let client = self
            .select_client(registered.federation_id)
            .await
            .expect("source federation for incoming contract is joined");

        let module = client
            .get_first_module::<GatewayClientModuleV2>()
            .expect("Must have client module");

        // The client-side operation is keyed by the contract (matching
        // `relay_direct_swap`, which the Send state machine uses for direct
        // swaps), so both receive paths land on the same operation.
        let client_operation_id = OperationId::from_encodable(&registered.contract);

        // The contract is funded once, however its invoice is paid; a
        // contract a direct swap funded settles that swap, not this HTLC.
        if client.operation_exists(client_operation_id).await {
            warn!(
                target: LOG_GATEWAY,
                %payment_hash,
                "Claimable payment's contract is already funded; failing HTLC"
            );
            self.fail_for_hash(payment_hash);
            return Ok(());
        }

        let client_dbtx = dbtx.to_ref_with_prefix(client_db_prefix(&registered.federation_id));

        let mut module_dbtx = client_dbtx.with_prefix_module_id(module.id).0;

        if module
            .start_receive_dbtx(
                &mut module_dbtx,
                client_operation_id,
                registered.contract,
                amount_msat,
            )
            .await
            .is_err()
        {
            // Funding the incoming contract failed (e.g. the gateway is not
            // pegged in / has insufficient liquidity). The caller fails the
            // HTLC back so the sender is refunded, matching the v1
            // relay-error path.
            return Err(ReceiveFundingFailed(payment_hash));
        }

        info!(
            target: LOG_GATEWAY,
            %payment_hash,
            amount_msat,
            "Funding incoming contract for claimable HTLC"
        );

        Ok(())
    }

    /// Handles a terminal outbound LN payment: looks up the outgoing contract
    /// row and finalizes the send on the source federation — claiming the
    /// contract with the preimage and realized routing fee carried on
    /// `PaymentSuccessful`, or forfeiting it on `PaymentFailed` so the sender
    /// is refunded. Every payment the node sends pays a contract, so one
    /// without a row is that of a federation removed since, and is just
    /// marked processed.
    ///
    /// A lost terminal would forfeit the gateway's own claim on the outgoing
    /// contract, so failures here are invariant violations and panic; the
    /// aborted transaction leaves no marker and LDK replays the event after
    /// the restart.
    async fn handle_payment_terminal(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        payment_hash: sha256::Hash,
        outcome: Result<([u8; 32], Amount), Cancelled>,
    ) {
        if dbtx
            .insert_entry(&ProcessedLdkEventKey(payment_hash.to_byte_array()), &())
            .await
            .is_some()
        {
            return;
        }

        let Some((operation_id, row)) = outgoing_contract(dbtx, payment_hash).await else {
            return;
        };

        let client = self
            .select_client(row.federation_id)
            .await
            .expect("source federation for outgoing contract is joined");

        let module = client
            .get_first_module::<GatewayClientModuleV2>()
            .expect("Must have client module");

        let client_dbtx = dbtx.to_ref_with_prefix(client_db_prefix(&row.federation_id));

        let mut module_dbtx = client_dbtx.with_prefix_module_id(module.id).0;

        module
            .finalize_send_dbtx(
                &mut module_dbtx,
                operation_id,
                row.contract,
                row.outpoint,
                outcome,
            )
            .await;
    }
}

// Lightning node access shared by the LNv2 protocol, the trailer, and the
// admin CLI. (Operator-only node management lives directly in [`crate::cli`],
// picomint-style.)
impl AppState {
    /// Claims (settles) a claimable inbound HTLC on the lightning node with the
    /// given `preimage`. Called by the receive trailer once the federation-side
    /// receive succeeds.
    pub(crate) async fn claim_for_hash(&self, payment_hash: sha256::Hash, preimage: [u8; 32]) {
        let registered = self
            .gateway_db
            .begin_transaction_nc()
            .await
            .get_value(&IncomingContractKey(OperationId::from_encodable(
                &payment_hash,
            )))
            .await
            .expect("incoming contract row registered by AppState::receive");

        self.node
            .bolt11_payment()
            .claim_for_hash(
                PaymentHash(*payment_hash.as_byte_array()),
                registered.amount.msats,
                PaymentPreimage(preimage),
            )
            .expect("LDK has this payment_hash (registered via receive_for_hash)");
    }

    /// Fails a claimable inbound HTLC back to the sender (refund).
    pub(crate) fn fail_for_hash(&self, payment_hash: sha256::Hash) {
        let ph = PaymentHash(*payment_hash.as_byte_array());

        self.node
            .bolt11_payment()
            .fail_for_hash(ph)
            .expect("LDK has this payment_hash (registered via receive_for_hash)");
    }
}
