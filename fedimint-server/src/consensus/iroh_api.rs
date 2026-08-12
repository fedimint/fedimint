use std::borrow::Cow;
use std::collections::BTreeMap;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fedimint_core::core::ModuleInstanceId;
use fedimint_core::module::{ApiEndpoint, ApiError, ApiMethod, IrohApiRequest};
use fedimint_core::task::TaskGroup;
use fedimint_core::util::FmtCompact as _;
use fedimint_logging::LOG_NET_API;
use fedimint_metrics::prometheus::HistogramTimer;
use fedimint_server_core::DynServerModule;
use futures::FutureExt as _;
use iroh_next::Endpoint;
use iroh_next::endpoint::{Connection, Incoming, RecvStream, SendStream, VarInt};
use serde_json::Value;
use tokio::sync::Semaphore;
use tracing::{error, warn};

use super::api::{ConsensusApi, server_endpoints};
use crate::connection_limits::ConnectionLimits;
use crate::metrics::{
    IROH_API_CONNECTION_DURATION_SECONDS, IROH_API_CONNECTION_IDLE_TIMEOUT_TOTAL,
    IROH_API_CONNECTIONS_ACTIVE, IROH_API_REQUEST_DURATION_SECONDS, IROH_API_REQUEST_RESPONSE_CODE,
};
use crate::net::api::{HasApiContext, with_api_endpoint_timeout};

/// How long an Iroh API connection may stay idle before the server closes it.
const IROH_API_CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Application-level QUIC error code for expected idle Iroh API connection
/// reaping.
const IROH_API_CONNECTION_IDLE_TIMEOUT_ERROR_CODE: u32 = 0;

/// Application-level QUIC close reason for idle Iroh API connection reaping.
const IROH_API_CONNECTION_IDLE_TIMEOUT_ERROR_REASON: &[u8] = b"idle timeout";

/// Metric label used for every request that does not resolve to a registered
/// endpoint.
const UNKNOWN_METHOD: &str = "unknown";

/// The Iroh API listener a connection arrived on. Both listeners speak Iroh
/// 1.x and serve the same API; they differ only in identity.
#[derive(Clone, Copy)]
pub(super) enum IrohApiListener {
    /// The API identity from the federation config.
    Default,
    /// The identity earlier releases advertised in guardian metadata, kept
    /// for clients that stored it. Its metric label shows when it goes
    /// unused.
    Transitional,
}

impl IrohApiListener {
    fn label(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Transitional => "next",
        }
    }
}

pub(super) async fn run_iroh_api(
    api: Arc<IrohApiState>,
    endpoint: Endpoint,
    listener: IrohApiListener,
    task_group: TaskGroup,
) {
    loop {
        match endpoint.accept().await {
            Some(incoming) => {
                let permit = acquire_iroh_api_permit(
                    &api.parallel_connections_limit,
                    api.limits.max_connections,
                    listener.label(),
                    "connection",
                )
                .await;
                task_group.spawn_cancellable_silent(
                    "handle-iroh-connection",
                    handle_incoming(
                        api.clone(),
                        task_group.clone(),
                        incoming,
                        permit,
                        api.limits.max_requests_per_connection,
                        listener,
                    )
                    .then(|result| async {
                        if let Err(err) = result {
                            warn!(target: LOG_NET_API, err = %err.fmt_compact(), "Failed to handle iroh connection");
                        }
                    }),
                );
            }
            None => return,
        }
    }
}

type CoreApi = BTreeMap<String, ApiEndpoint<ConsensusApi>>;
type ModuleApi = BTreeMap<ModuleInstanceId, BTreeMap<String, ApiEndpoint<DynServerModule>>>;

pub(super) struct IrohApiState {
    consensus: ConsensusApi,
    core: CoreApi,
    modules: ModuleApi,
    limits: ConnectionLimits,
    parallel_connections_limit: Arc<Semaphore>,
}

impl IrohApiState {
    pub(super) fn new(consensus: ConsensusApi, limits: ConnectionLimits) -> Arc<Self> {
        let core_api = server_endpoints()
            .into_iter()
            .map(|endpoint| (endpoint.path.to_string(), endpoint))
            .collect();

        let module_api = consensus
            .modules
            .iter_modules()
            .map(|(id, _, module)| {
                let api_endpoints = module
                    .api_endpoints()
                    .into_iter()
                    .map(|endpoint| (endpoint.path.to_string(), endpoint))
                    .collect::<BTreeMap<String, ApiEndpoint<DynServerModule>>>();

                (id, api_endpoints)
            })
            .collect();

        Arc::new(Self {
            consensus,
            core: core_api,
            modules: module_api,
            parallel_connections_limit: validate_limits_and_build_connection_semaphore(limits),
            limits,
        })
    }
}

/// `ConnectionLimits` keeps public fields for downstream source compatibility,
/// so a struct literal can bypass `ConnectionLimits::new`. Assert again when
/// constructing the iroh API state.
fn validate_limits_and_build_connection_semaphore(limits: ConnectionLimits) -> Arc<Semaphore> {
    assert!(
        limits.max_connections > 0,
        "iroh API connection limit must allow at least one connection"
    );
    assert!(
        limits.max_requests_per_connection > 0,
        "iroh API request limit must allow at least one request per connection"
    );
    Arc::new(Semaphore::new(limits.max_connections))
}

async fn acquire_iroh_api_permit(
    limit: &Arc<Semaphore>,
    max: usize,
    listener: &'static str,
    resource: &'static str,
) -> tokio::sync::OwnedSemaphorePermit {
    if limit.available_permits() == 0 {
        warn!(
            target: LOG_NET_API,
            limit = max,
            listener,
            resource,
            "Iroh API limit reached, blocking"
        );
    }
    limit
        .clone()
        .acquire_owned()
        .await
        .expect("semaphore should not be closed")
}

/// A per-connection request limit: a semaphore plus the capacity it was built
/// with, so the two can never disagree. Not `Clone` outside tests - sharing one
/// across connections would leak connection slots, because an idle connection
/// would never be reaped while another still has work outstanding.
#[cfg_attr(test, derive(Clone))]
struct ConnectionRequestLimit {
    semaphore: Arc<Semaphore>,
    capacity: usize,
}

impl ConnectionRequestLimit {
    fn new(capacity: usize) -> Self {
        // A zero capacity wedges the connection permanently rather than
        // rejecting anything: `has_in_flight_requests()` stays false while
        // `acquire()` never returns, so the accept loop parks on the first
        // stream and the idle reap can never run again - holding a global
        // connection slot for the life of the process. This runs per inbound
        // connection, so it is only a last-resort internal invariant - the
        // value is already gated by `ConnectionLimits::new`, again at iroh API
        // startup, and by the `--iroh-api-max-requests-per-connection` argument
        // parser.
        assert!(
            0 < capacity,
            "iroh API request limit must allow at least one request per connection"
        );
        Self {
            semaphore: Arc::new(Semaphore::new(capacity)),
            capacity,
        }
    }

    fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    fn has_in_flight_requests(&self) -> bool {
        self.available_permits() < self.capacity
    }

    async fn acquire(&self, listener: IrohApiListener) -> tokio::sync::OwnedSemaphorePermit {
        acquire_iroh_api_permit(&self.semaphore, self.capacity, listener.label(), "request").await
    }

    #[cfg(test)]
    async fn acquire_many(
        &self,
        permits: u32,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::AcquireError> {
        self.semaphore.clone().acquire_many_owned(permits).await
    }
}

struct ActiveIrohApiConnection {
    _duration: HistogramTimer,
}

impl ActiveIrohApiConnection {
    fn new() -> Self {
        IROH_API_CONNECTIONS_ACTIVE.inc();
        Self {
            _duration: IROH_API_CONNECTION_DURATION_SECONDS.start_timer(),
        }
    }
}

impl Drop for ActiveIrohApiConnection {
    fn drop(&mut self) {
        IROH_API_CONNECTIONS_ACTIVE.dec();
    }
}

async fn handle_incoming(
    api: Arc<IrohApiState>,
    task_group: TaskGroup,
    incoming: Incoming,
    connection_permit: tokio::sync::OwnedSemaphorePermit,
    iroh_api_max_requests_per_connection: usize,
    listener: IrohApiListener,
) -> anyhow::Result<()> {
    let accepting = match incoming.accept() {
        Ok(accepting) => accepting,
        Err(err) => return log_benign_connection_end_or_propagate(err.into(), listener),
    };
    let connection = match accepting.await {
        Ok(connection) => connection,
        Err(err) => return log_benign_connection_end_or_propagate(err.into(), listener),
    };
    let request_limit = ConnectionRequestLimit::new(iroh_api_max_requests_per_connection);
    handle_iroh_api_connection(
        task_group,
        connection,
        connection_permit,
        request_limit,
        IROH_API_CONNECTION_IDLE_TIMEOUT,
        listener,
        move |send_stream, recv_stream, permit| {
            let api = api.clone();
            handle_iroh_api_stream(
                send_stream,
                recv_stream,
                permit,
                listener,
                move |request| async move {
                    handle_iroh_api_request(&api, &request, listener.label()).await
                },
            )
        },
    )
    .await
}

/// Whether an Iroh error is an ordinary end of a connection rather than a fault
/// an operator should be told about.
///
/// Clients close a connection whose request budget elapsed, which is routine
/// for a long-poll refresh, and abrupt client death surfaces as the idle
/// timeout or a reset. `LocallyClosed` is not a client hang-up at all - it is
/// this server closing the connection, via the idle reap or endpoint shutdown -
/// but it is no more a fault than the rest, so it belongs here too.
/// `ConnectionClosed` is deliberately excluded: it means the peer's QUIC stack
/// aborted the connection, which is a transport fault rather than a client
/// hanging up.
///
/// Errors that merely wrap a `ConnectionError` are classified by what they
/// wrap, so a transport fault keeps its `warn!` however deep it is buried:
/// the stream-level `ConnectionLost`, and the handshake `ConnectingError`.
fn is_benign_connection_end(error: &anyhow::Error) -> bool {
    use iroh_next::endpoint::{
        ConnectingError, ConnectionError, ReadError, ReadToEndError, WriteError,
    };

    fn connection(error: &ConnectionError) -> bool {
        matches!(
            error,
            ConnectionError::ApplicationClosed(_)
                | ConnectionError::LocallyClosed
                | ConnectionError::TimedOut
                | ConnectionError::Reset
        )
    }
    fn write(error: &WriteError) -> bool {
        match error {
            WriteError::Stopped(_) => true,
            WriteError::ConnectionLost(error) => connection(error),
            _ => false,
        }
    }
    fn read(error: &ReadError) -> bool {
        match error {
            ReadError::Reset(_) => true,
            ReadError::ConnectionLost(error) => connection(error),
            _ => false,
        }
    }

    error
        .downcast_ref::<ConnectionError>()
        .is_some_and(connection)
        || error.downcast_ref::<WriteError>().is_some_and(write)
        || error.downcast_ref::<ReadError>().is_some_and(read)
        || error
            .downcast_ref::<ReadToEndError>()
            .is_some_and(|error| matches!(error, ReadToEndError::Read(error) if read(error)))
        || error.downcast_ref::<ConnectingError>().is_some_and(|error| {
            matches!(error, ConnectingError::ConnectionError { source, .. } if connection(source))
        })
}

/// Demotes a benign connection end to `debug` and hands every other error back
/// to the caller, which decides how loudly to report a genuine fault.
///
/// Shared by the three places an Iroh error surfaces: connection
/// establishment, `accept_bi`, and a per-request handler.
fn log_benign_connection_end_or_propagate(
    error: anyhow::Error,
    listener: IrohApiListener,
) -> anyhow::Result<()> {
    if !is_benign_connection_end(&error) {
        return Err(error);
    }

    tracing::debug!(
        target: LOG_NET_API,
        listener = listener.label(),
        err = %error.fmt_compact(),
        "Iroh API connection ended without a fault"
    );
    Ok(())
}

/// Resolves once the client stops waiting for this request: dropping its
/// `RecvStream` makes the peer send `STOP_SENDING`, which surfaces here.
/// `noq` does this unless the stream was already read to the end.
///
/// This cannot fire spuriously before a response is written. It can also
/// resolve when the connection is lost, which cancels the request just as
/// legitimately. Local completion cannot happen before anything is written,
/// and 0-RTT rejection cannot reach a server: `check_0rtt` returns `Ok`
/// unconditionally on the server side, so `ZeroRttRejected` is only ever
/// produced for a client. (Accepted streams *are* flagged 0-RTT while the
/// handshake is in flight, so the guarantee comes from `check_0rtt`, not
/// from the server declining to create such streams.) The outcome is
/// therefore deliberately discarded: every way this resolves here means the
/// response has nowhere left to go.
async fn stopped(send_stream: &mut SendStream) {
    let _ = send_stream.stopped().await;
}

async fn cancel_on_connection_close(
    connection: &Connection,
    handler: impl Future<Output = anyhow::Result<()>>,
) -> Option<anyhow::Result<()>> {
    tokio::select! {
        biased;
        _ = connection.closed() => None,
        result = handler => Some(result),
    }
}

/// Serves requests off one Iroh API connection until it goes away.
///
/// `request_limit` must be built for this connection alone: the idle reap below
/// reads any outstanding permit as a request of this connection still in
/// flight. `idle_timeout` is `IROH_API_CONNECTION_IDLE_TIMEOUT` in production;
/// tests inject a short one to drive the reap.
async fn handle_iroh_api_connection<Handler, HandlerFuture>(
    task_group: TaskGroup,
    connection: Connection,
    _connection_permit: tokio::sync::OwnedSemaphorePermit,
    request_limit: ConnectionRequestLimit,
    idle_timeout: Duration,
    listener: IrohApiListener,
    handle_stream: Handler,
) -> anyhow::Result<()>
where
    Handler: Fn(SendStream, RecvStream, tokio::sync::OwnedSemaphorePermit) -> HandlerFuture
        + Clone
        + Send
        + 'static,
    HandlerFuture: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let _metrics = ActiveIrohApiConnection::new();

    loop {
        let accept_result =
            fedimint_core::runtime::timeout(idle_timeout, connection.accept_bi()).await;

        let (send_stream, recv_stream) = match accept_result {
            Ok(Ok(streams)) => streams,
            Ok(Err(err)) => return log_benign_connection_end_or_propagate(err.into(), listener),
            Err(_) if request_limit.has_in_flight_requests() => continue,
            Err(_) => {
                IROH_API_CONNECTION_IDLE_TIMEOUT_TOTAL.inc();
                tracing::debug!(
                    target: LOG_NET_API,
                    listener = listener.label(),
                    idle_timeout_secs = idle_timeout.as_secs(),
                    "Closing idle Iroh API connection"
                );
                connection.close(
                    VarInt::from_u32(IROH_API_CONNECTION_IDLE_TIMEOUT_ERROR_CODE),
                    IROH_API_CONNECTION_IDLE_TIMEOUT_ERROR_REASON,
                );
                return Ok(());
            }
        };

        let permit = request_limit.acquire(listener).await;
        let connection_for_request = connection.clone();
        let handle_stream = handle_stream.clone();
        task_group.spawn_cancellable_silent("handle-iroh-request", async move {
            // Cancelling an in-flight request once the client is gone is safe:
            // the response can no longer be delivered, and a dbtx that has not
            // committed is dropped atomically. A dirty uncommitted dbtx emits the
            // standard warning and captures a backtrace when cancellation drops
            // it (`submit_transaction` is exempt via `ignore_uncommitted()`).
            // Reaching that warning means landing between a handler's first
            // dbtx write and its `commit_tx*` call, so it takes a non-database
            // await inside that stretch to be reachable at all - the database
            // ones resolve within a single poll, since `fedimint-rocksdb` runs
            // them under `block_in_place`. Today's writing endpoints have no
            // such await: `consensus/api.rs`'s unauthenticated
            // `BACKUP_ENDPOINT`, the widest-open of them, runs `insert_entry`
            // straight through `commit_tx_result`, and the LN module's gateway
            // register and remove endpoints have the same shape.
            // Where a write HAS committed the client sees a failed request and
            // may retry, as already happens when a connection drops
            // mid-response. The retry is not always equivalent: a retried
            // `sign_api_announcement` bumps its nonce, a retried meta submit
            // draws a fresh salt, and a replayed backup upload is rejected as
            // "timestamp too small" although the first one was stored. A
            // successful threshold-quorum write (`upload_backup`,
            // `register_gateway`, `submit_transaction`) lands on at least
            // `threshold()` peers but may leave slower ones unchanged; those
            // APIs tolerate that.
            //
            // `submit_transaction` is the one writing endpoint whose side effect
            // is a resubmission loop rather than a single dbtx: it re-sends the
            // transaction into consensus at every session boundary (the
            // `session_completed` resubmission in `consensus/api.rs`'s
            // `submit_transaction`), and cancelling the request ends that
            // server-side safety net. This fires on the ORDINARY path, not just
            // on timeout: `request_with_strategy_retry` returns as soon as
            // `ThresholdConsensus` sees a quorum of matching answers and drops
            // the losing futures, so the slowest peers are cancelled the moment
            // a quorum answers. The client's 60s budget
            // (`request_timeout_for_method` grants the long-poll hour only to
            // `await_` / `wait_` methods) can also cancel an attempt on its
            // own.
            // Neither risks funds: a quorum of acceptances means at least
            // `threshold()` peers accepted the transaction, a quorum of
            // rejections means it is invalid, and the endpoint is reached
            // through `request_current_consensus_retry`, which keeps retrying
            // client-side while the query is pending.
            //
            // This outer race ties the whole handler lifetime to the connection,
            // including any state not currently polling a stream-local signal.
            let result = cancel_on_connection_close(
                &connection_for_request,
                handle_stream(send_stream, recv_stream, permit),
            )
            .await;

            match result {
                Some(Ok(())) => {}
                Some(Err(err)) => {
                    if let Err(err) = log_benign_connection_end_or_propagate(err, listener) {
                        warn!(
                            target: LOG_NET_API,
                            listener = listener.label(),
                            err = %err.fmt_compact(),
                            "Failed to handle Iroh API request"
                        );
                    }
                }
                None => tracing::debug!(
                    target: LOG_NET_API,
                    listener = listener.label(),
                    "Cancelling in-flight Iroh API request, connection closed"
                ),
            }
        });
    }
}

/// Reads one request off a stream and writes back what `respond` makes of it,
/// racing each half against the client abandoning this request.
///
/// The `stopped()` future the read races against is dropped with that read; the
/// write below builds a fresh one, so the two halves never share a race.
async fn handle_iroh_api_stream<Respond, RespondFuture>(
    mut send_stream: SendStream,
    mut recv_stream: RecvStream,
    _request_permit: tokio::sync::OwnedSemaphorePermit,
    listener: IrohApiListener,
    respond: Respond,
) -> anyhow::Result<()>
where
    Respond: FnOnce(Vec<u8>) -> RespondFuture,
    RespondFuture: Future<Output = anyhow::Result<Vec<u8>>>,
{
    let Some(request) = read_iroh_api_request(&mut send_stream, &mut recv_stream, listener).await?
    else {
        return Ok(());
    };
    write_iroh_api_response(send_stream, respond(request), listener).await
}

async fn read_iroh_api_request(
    send_stream: &mut SendStream,
    recv_stream: &mut RecvStream,
    listener: IrohApiListener,
) -> anyhow::Result<Option<Vec<u8>>> {
    tokio::select! {
        biased;
        () = stopped(send_stream) => {
            tracing::debug!(
                target: LOG_NET_API,
                listener = listener.label(),
                "Cancelling in-flight Iroh API request while reading, client is no longer waiting for it"
            );
            Ok(None)
        },
        request = recv_stream.read_to_end(100_000) => Ok(Some(request?)),
    }
}

async fn write_iroh_api_response(
    mut send_stream: SendStream,
    response: impl Future<Output = anyhow::Result<Vec<u8>>>,
    listener: IrohApiListener,
) -> anyhow::Result<()> {
    // A client that gives up on this one request while keeping the connection
    // for its others drops its `RecvStream`, which arrives here as `stopped()`.
    let response = tokio::select! {
        biased;
        () = stopped(&mut send_stream) => {
            tracing::debug!(
                target: LOG_NET_API,
                listener = listener.label(),
                "Cancelling in-flight Iroh API request, client is no longer waiting for it"
            );
            return Ok(());
        },
        response = response => response?,
    };

    send_stream.write_all(&response).await?;
    send_stream.finish()?;
    Ok(())
}

async fn handle_iroh_api_request(
    api: &IrohApiState,
    request: &[u8],
    listener_label: &'static str,
) -> anyhow::Result<Vec<u8>> {
    let request = serde_json::from_slice::<IrohApiRequest>(request)?;
    let request_method = request.method.clone();
    let response = record_request_metrics(
        &api.core,
        &api.modules,
        &request_method,
        listener_label,
        await_response(api, request),
    )
    .await;

    Ok(serde_json::to_vec(&response)?)
}

fn metric_method<'a, C, M>(
    core: &'a BTreeMap<String, C>,
    modules: &'a BTreeMap<ModuleInstanceId, BTreeMap<String, M>>,
    method: &ApiMethod,
) -> Cow<'a, str> {
    match method {
        ApiMethod::Core(method) => core
            .get_key_value(method)
            .map_or(Cow::Borrowed(UNKNOWN_METHOD), |(method, _)| {
                Cow::Borrowed(method)
            }),
        ApiMethod::Module(module_id, method) => modules
            .get_key_value(module_id)
            .and_then(|(module_id, endpoints)| {
                endpoints
                    .get_key_value(method)
                    .map(|(method, _)| Cow::Owned(format!("{module_id}-{method}")))
            })
            .unwrap_or(Cow::Borrowed(UNKNOWN_METHOD)),
    }
}

async fn record_request_metrics<T, C, M>(
    core: &BTreeMap<String, C>,
    modules: &BTreeMap<ModuleInstanceId, BTreeMap<String, M>>,
    request_method: &ApiMethod,
    listener_label: &'static str,
    response: impl Future<Output = Result<T, ApiError>>,
) -> Result<T, ApiError> {
    let method = metric_method(core, modules, request_method);
    // Timed by hand rather than with a `HistogramTimer`, which observes on drop:
    // a cancelled request would otherwise file the time it sat parked as if it
    // were a served request's latency, with no matching response code below.
    let started = Instant::now();
    let response = response.await;
    IROH_API_REQUEST_DURATION_SECONDS
        .with_label_values(&[method.as_ref()])
        .observe(started.elapsed().as_secs_f64());

    let response_code = response
        .as_ref()
        .map_or_else(|err| err.code.to_string(), |_| "0".to_string());
    IROH_API_REQUEST_RESPONSE_CODE
        .with_label_values(&[method.as_ref(), response_code.as_str(), listener_label])
        .inc();

    response
}

async fn await_response(api: &IrohApiState, request: IrohApiRequest) -> Result<Value, ApiError> {
    match request.method {
        ApiMethod::Core(method) => {
            let endpoint = api
                .core
                .get(&method)
                .ok_or_else(|| ApiError::not_found(method.clone()))?;

            run_handler(None, &method, async {
                let (state, context) = api.consensus.context(&request.request, None).await;
                (endpoint.handler)(state, context, request.request).await
            })
            .await
        }
        ApiMethod::Module(module_id, method) => {
            let endpoint = api
                .modules
                .get(&module_id)
                .ok_or_else(|| ApiError::not_found(module_id.to_string()))?
                .get(&method)
                .ok_or_else(|| ApiError::not_found(method.clone()))?;

            run_handler(Some(module_id), &method, async {
                let (state, context) = api
                    .consensus
                    .context(&request.request, Some(module_id))
                    .await;
                (endpoint.handler)(state, context, request.request).await
            })
            .await
        }
    }
}

/// Runs an API endpoint with the same deadline as WebSocket requests, turning a
/// timeout or panic into an error response for the caller that triggered it.
///
/// Iroh API requests run on the root task group, so an escaping panic would
/// trip the task group's panic guard and shut the whole guardian down. The
/// jsonrpsee path contains handler panics the same way.
async fn run_handler(
    module_id: Option<ModuleInstanceId>,
    method: &str,
    handler: impl Future<Output = Result<Value, ApiError>>,
) -> Result<Value, ApiError> {
    // Using `AssertUnwindSafe` here is far from ideal. In theory this means we
    // could end up with an inconsistent state. In practice most API functions are
    // only reading and the few that do write anything are atomic. Lastly, this is
    // only the last line of defense.
    AssertUnwindSafe(with_api_endpoint_timeout(handler))
        .catch_unwind()
        .await
        .unwrap_or_else(|_| {
            error!(
                target: LOG_NET_API,
                module_id = ?module_id,
                method,
                "API handler panicked, DO NOT IGNORE, FIX IT!!!"
            );

            Err(ApiError::server_error("API handler panicked".to_string()))
        })
}

#[cfg(test)]
mod tests;
