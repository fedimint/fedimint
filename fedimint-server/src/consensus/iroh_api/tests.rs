use std::collections::BTreeSet;
use std::net::SocketAddr;

use anyhow::Context as _;
use bytes::Bytes;
use fedimint_core::task::TaskGroup;
use fedimint_metrics::prometheus::core::Collector;
use fedimint_metrics::prometheus::proto::Metric;
use futures::future::pending;
use futures::{pin_mut, poll};
use iroh_next::endpoint::presets::Minimal;
use iroh_next::{EndpointAddr, RelayMode, TransportAddr};

use super::{
    ApiError, ApiMethod, Arc, BTreeMap, ConnectionRequestLimit, Duration,
    IROH_API_CONNECTION_IDLE_TIMEOUT, IROH_API_CONNECTION_IDLE_TIMEOUT_ERROR_CODE,
    IROH_API_CONNECTION_IDLE_TIMEOUT_ERROR_REASON, IROH_API_REQUEST_DURATION_SECONDS,
    IROH_API_REQUEST_RESPONSE_CODE, IrohApiListener, ModuleInstanceId, Semaphore, UNKNOWN_METHOD,
    acquire_iroh_api_permit, cancel_on_connection_close, handle_iroh_api_connection,
    handle_iroh_api_stream, is_benign_connection_end, log_benign_connection_end_or_propagate,
    metric_method, read_iroh_api_request, record_request_metrics, run_handler,
    validate_limits_and_build_connection_semaphore, write_iroh_api_response,
};
use crate::connection_limits::ConnectionLimits;
use crate::net::api::API_ENDPOINT_TIMEOUT;

const TEST_ALPN: &[u8] = b"fedimint-iroh-api-adapter-test";
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

struct ConnectedPair {
    _server_endpoint: iroh_next::Endpoint,
    _client_endpoint: iroh_next::Endpoint,
    server: iroh_next::endpoint::Connection,
    client: iroh_next::endpoint::Connection,
}

async fn connected_pair() -> anyhow::Result<ConnectedPair> {
    let server_endpoint = iroh_next::Endpoint::builder(Minimal)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![TEST_ALPN.to_vec()])
        .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))?
        .bind()
        .await?;
    let client_endpoint = iroh_next::Endpoint::builder(Minimal)
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await?;
    let server_addr = EndpointAddr::from_parts(
        server_endpoint.id(),
        server_endpoint
            .bound_sockets()
            .into_iter()
            .map(TransportAddr::Ip),
    );

    let (server, client) = tokio::time::timeout(
        TEST_TIMEOUT,
        futures::future::try_join(
            async {
                let incoming = server_endpoint
                    .accept()
                    .await
                    .context("server endpoint closed")?;

                anyhow::Ok(incoming.accept()?.await?)
            },
            async { anyhow::Ok(client_endpoint.connect(server_addr, TEST_ALPN).await?) },
        ),
    )
    .await
    .context("connecting the test endpoints timed out")??;

    Ok(ConnectedPair {
        _server_endpoint: server_endpoint,
        _client_endpoint: client_endpoint,
        server,
        client,
    })
}

#[test]
#[should_panic(expected = "iroh API request limit must allow at least one request per connection")]
fn connection_request_limit_rejects_zero_capacity() {
    ConnectionRequestLimit::new(0);
}

/// Limits built by struct literal skip `ConnectionLimits::new`, so pin the
/// startup gate that catches them.
#[test]
#[should_panic(expected = "iroh API connection limit must allow at least one connection")]
fn startup_rejects_zero_max_connections() {
    validate_limits_and_build_connection_semaphore(ConnectionLimits {
        max_connections: 0,
        max_requests_per_connection: 50,
    });
}

#[test]
#[should_panic(expected = "iroh API request limit must allow at least one request per connection")]
fn startup_rejects_zero_max_requests_per_connection() {
    validate_limits_and_build_connection_semaphore(ConnectionLimits {
        max_connections: 1000,
        max_requests_per_connection: 0,
    });
}

#[tokio::test]
async fn connection_loop_cancels_request_and_releases_permit_when_connection_closes()
-> anyhow::Result<()> {
    const MAX_REQUESTS: usize = 1;

    let pair = connected_pair().await?;
    let task_group = TaskGroup::new();
    let connection_permit = Arc::new(Semaphore::new(1))
        .acquire_owned()
        .await
        .expect("test semaphore is open");
    let request_limit = ConnectionRequestLimit::new(MAX_REQUESTS);
    let request_started = Arc::new(tokio::sync::Notify::new());
    let request_started_for_handler = request_started.clone();
    let server_connection = pair.server.clone();
    let request_limit_for_server = request_limit.clone();
    let task_group_for_server = task_group.clone();
    let server_task =
        fedimint_core::runtime::spawn("test-iroh-production-connection-cancellation", async move {
            handle_iroh_api_connection(
                task_group_for_server,
                server_connection,
                connection_permit,
                request_limit_for_server,
                IROH_API_CONNECTION_IDLE_TIMEOUT,
                IrohApiListener::Default,
                move |send_stream, mut recv_stream, permit| {
                    let request_started = request_started_for_handler.clone();
                    async move {
                        recv_stream.read_to_end(100_000).await?;
                        request_started.notify_one();
                        // Held so only the connection close can free them.
                        let _keep = (send_stream, permit);
                        std::future::pending::<()>().await;
                        Ok(())
                    }
                },
            )
            .await
        });

    let (mut client_send, _client_recv) = pair.client.open_bi().await?;
    client_send.write_all(b"request").await?;
    client_send.finish()?;
    tokio::time::timeout(TEST_TIMEOUT, request_started.notified())
        .await
        .context("request handler did not start")?;
    assert_eq!(request_limit.available_permits(), 0);

    pair.client
        .close(iroh_next::endpoint::VarInt::from_u32(0), b"done");
    let connection_result = tokio::time::timeout(TEST_TIMEOUT, server_task)
        .await
        .context("connection task did not stop after the client closed")??;
    assert!(
        connection_result.is_ok(),
        "connection task returned {connection_result:?}"
    );
    let _all_request_permits = tokio::time::timeout(
        TEST_TIMEOUT,
        request_limit.acquire_many(MAX_REQUESTS as u32),
    )
    .await
    .context("request permit remained held after the connection closed")?
    .context("request limit was closed")?;

    Ok(())
}

/// The accept timeout reaps a connection nobody is using, but a connection
/// with a request still in flight must survive it - reaping that one would
/// cancel the request under the client. Both arms run against the same
/// connection, with a short injected timeout standing in for the production
/// five minutes.
#[tokio::test]
async fn accept_timeout_reaps_an_idle_connection_but_spares_a_busy_one() -> anyhow::Result<()> {
    const TEST_IDLE_TIMEOUT: Duration = Duration::from_millis(50);

    let pair = connected_pair().await?;
    let request_limit = ConnectionRequestLimit::new(1);
    let in_flight = request_limit.acquire(IrohApiListener::Default).await;
    let connection_permit = Arc::new(Semaphore::new(1))
        .acquire_owned()
        .await
        .expect("test semaphore is open");
    let server_connection = pair.server.clone();
    let request_limit_for_server = request_limit.clone();
    let server_task = fedimint_core::runtime::spawn("test-iroh-idle-reap", async move {
        handle_iroh_api_connection(
            TaskGroup::new(),
            server_connection,
            connection_permit,
            request_limit_for_server,
            TEST_IDLE_TIMEOUT,
            IrohApiListener::Default,
            |_send_stream, _recv_stream, _permit| async { Ok(()) },
        )
        .await
    });

    assert!(
        tokio::time::timeout(TEST_IDLE_TIMEOUT * 5, pair.client.closed())
            .await
            .is_err(),
        "a connection with a request in flight was reaped"
    );

    drop(in_flight);
    let close_reason = tokio::time::timeout(TEST_TIMEOUT, pair.client.closed())
        .await
        .context("idle connection was never reaped")?;
    // Match the reap's own code and reason, not just "some application
    // close": an implicit drop-close also closes with code 0.
    let iroh_next::endpoint::ConnectionError::ApplicationClosed(close) = &close_reason else {
        panic!("connection ended with {close_reason:?} rather than the idle reap");
    };
    assert_eq!(
        close.error_code.into_inner(),
        u64::from(IROH_API_CONNECTION_IDLE_TIMEOUT_ERROR_CODE)
    );
    assert_eq!(
        close.reason.as_ref(),
        IROH_API_CONNECTION_IDLE_TIMEOUT_ERROR_REASON
    );
    tokio::time::timeout(TEST_TIMEOUT, server_task)
        .await
        .context("connection task did not stop after the idle reap")???;
    Ok(())
}

#[tokio::test]
async fn partial_request_is_dropped_when_its_response_is_abandoned() -> anyhow::Result<()> {
    const MAX_REQUESTS: usize = 1;

    let pair = connected_pair().await?;
    let (mut client_send, mut client_recv) = pair.client.open_bi().await?;
    client_send.write_all(b"partial request").await?;
    let (mut send_stream, mut recv_stream) = pair.server.accept_bi().await?;
    let request_limit = ConnectionRequestLimit::new(MAX_REQUESTS);
    let permit = request_limit.acquire(IrohApiListener::Default).await;
    let handler_task =
        fedimint_core::runtime::spawn("test-iroh-partial-request-cancellation", async move {
            let result =
                read_iroh_api_request(&mut send_stream, &mut recv_stream, IrohApiListener::Default)
                    .await;
            drop(permit);
            result
        });

    client_recv.stop(iroh_next::endpoint::VarInt::from_u32(0))?;
    let handler_result = tokio::time::timeout(TEST_TIMEOUT, handler_task)
        .await
        .context("handler remained parked on the partial request after STOP_SENDING")??;
    assert!(handler_result?.is_none());
    // No permit assertion here: `read_iroh_api_request` only borrows the
    // streams, so the permit is released by this test's own `drop`, not by
    // anything under test. Permit release is pinned where the code owns it -
    // see `iroh_api_stream_answers_a_request_and_releases_its_permit`.
    assert!(pair.server.close_reason().is_none());
    Ok(())
}

#[tokio::test]
async fn parked_handler_is_dropped_when_the_connection_closes() -> anyhow::Result<()> {
    let pair = connected_pair().await?;
    let (mut client_send, _client_recv) = pair.client.open_bi().await?;
    client_send.write_all(b"request").await?;
    client_send.finish()?;
    let (send_stream, _recv_stream) = pair.server.accept_bi().await?;

    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let handler = write_iroh_api_response(
        send_stream,
        async move {
            started_tx.send(()).expect("test is still waiting");
            std::future::pending::<anyhow::Result<Vec<u8>>>().await
        },
        IrohApiListener::Default,
    );
    let server_connection = pair.server.clone();
    let server_task =
        fedimint_core::runtime::spawn("test-iroh-connection-cancellation", async move {
            cancel_on_connection_close(&server_connection, handler).await
        });
    tokio::time::timeout(TEST_TIMEOUT, started_rx).await??;

    pair.client
        .close(iroh_next::endpoint::VarInt::from_u32(0), b"done");
    let result = tokio::time::timeout(TEST_TIMEOUT, server_task).await??;
    assert!(result.is_none(), "handler won the connection-close race");
    Ok(())
}

#[tokio::test]
async fn parked_handler_is_dropped_when_its_own_request_is_abandoned() -> anyhow::Result<()> {
    let pair = connected_pair().await?;
    let (mut client_send, mut client_recv) = pair.client.open_bi().await?;
    client_send.write_all(b"request").await?;
    client_send.finish()?;
    let (send_stream, _recv_stream) = pair.server.accept_bi().await?;

    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let handler_task = fedimint_core::runtime::spawn(
        "test-iroh-request-cancellation",
        write_iroh_api_response(
            send_stream,
            async move {
                started_tx.send(()).expect("test is still waiting");
                std::future::pending::<anyhow::Result<Vec<u8>>>().await
            },
            IrohApiListener::Default,
        ),
    );
    tokio::time::timeout(TEST_TIMEOUT, started_rx).await??;

    client_recv.stop(iroh_next::endpoint::VarInt::from_u32(0))?;
    tokio::time::timeout(TEST_TIMEOUT, handler_task)
        .await
        .expect("handler remained parked after STOP_SENDING")??;
    assert!(pair.server.close_reason().is_none());
    Ok(())
}

/// A transport fault the peer's QUIC stack raised, which must keep its
/// `warn!` however it reaches us.
///
/// `iroh-next`'s `ConnectionClose` has an unnameable `frame_type`, so build
/// it from a `TransportError` instead of a struct literal.
fn transport_fault() -> iroh_next::endpoint::ConnectionError {
    iroh_next::endpoint::ConnectionError::ConnectionClosed(
        iroh_next::endpoint::TransportError::new(
            iroh_next::endpoint::TransportErrorCode::PROTOCOL_VIOLATION,
            String::new(),
        )
        .into(),
    )
}

#[test]
fn benign_connection_errors_end_the_accept_loop_without_hiding_transport_faults() {
    use iroh_next::endpoint::{ApplicationClose, ConnectionError, VarInt};

    for error in [
        ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: VarInt::from_u32(1),
            reason: Bytes::default(),
        }),
        ConnectionError::LocallyClosed,
        ConnectionError::TimedOut,
        ConnectionError::Reset,
    ] {
        assert!(
            log_benign_connection_end_or_propagate(error.into(), IrohApiListener::Default).is_ok()
        );
    }
    assert!(
        log_benign_connection_end_or_propagate(transport_fault().into(), IrohApiListener::Default)
            .is_err()
    );
}

/// The stream and handshake errors carry a `ConnectionError` inside, so the
/// classifier has to look at what they wrap rather than at the wrapper.
#[test]
fn wrapped_client_hang_ups_are_benign_but_wrapped_transport_faults_are_not() {
    use iroh_next::endpoint::{
        ConnectingError, ConnectionError, ReadError, ReadToEndError, VarInt, WriteError,
    };

    for error in [
        anyhow::Error::from(WriteError::Stopped(VarInt::from_u32(1))),
        anyhow::Error::from(WriteError::ConnectionLost(ConnectionError::TimedOut)),
        anyhow::Error::from(ReadError::Reset(VarInt::from_u32(1))),
        anyhow::Error::from(ReadToEndError::Read(ReadError::ConnectionLost(
            ConnectionError::TimedOut,
        ))),
        // `Accepting` reports a mid-handshake client disappearance as a
        // `ConnectingError`, never as a bare `ConnectionError`.
        anyhow::Error::from(ConnectingError::from(ConnectionError::TimedOut)),
    ] {
        assert!(
            is_benign_connection_end(&error),
            "{error:?} was not demoted"
        );
    }

    for error in [
        anyhow::Error::from(WriteError::ConnectionLost(transport_fault())),
        anyhow::Error::from(ReadError::ConnectionLost(transport_fault())),
        anyhow::Error::from(ReadToEndError::Read(ReadError::ConnectionLost(
            transport_fault(),
        ))),
        anyhow::Error::from(ConnectingError::from(transport_fault())),
    ] {
        assert!(!is_benign_connection_end(&error), "{error:?} was demoted");
    }
}

#[tokio::test]
async fn normal_request_completes_and_writes_its_response() -> anyhow::Result<()> {
    let pair = connected_pair().await?;
    let (mut client_send, mut client_recv) = pair.client.open_bi().await?;
    client_send.write_all(b"request").await?;
    client_send.finish()?;
    let (send_stream, mut recv_stream) = pair.server.accept_bi().await?;
    assert_eq!(recv_stream.read_to_end(100_000).await?, b"request");

    write_iroh_api_response(
        send_stream,
        async move {
            // Give `stopped()` a deterministic chance to cancel the handler
            // if it were to resolve before the client actually abandoned it.
            tokio::task::yield_now().await;
            Ok(b"response".to_vec())
        },
        IrohApiListener::Default,
    )
    .await?;

    let response = tokio::time::timeout(TEST_TIMEOUT, client_recv.read_to_end(100_000))
        .await
        .context("client never received the response")??;
    assert_eq!(response, b"response");
    Ok(())
}

/// The tests above cover the read and the write in isolation.
/// `handle_iroh_api_stream` is where they compose - the read's `stopped()`
/// future is dropped and the write builds a fresh one - so drive that
/// sequence once against a real client, with a real permit to release.
#[tokio::test]
async fn iroh_api_stream_answers_a_request_and_releases_its_permit() -> anyhow::Result<()> {
    const MAX_REQUESTS: usize = 1;

    let pair = connected_pair().await?;
    let (mut client_send, mut client_recv) = pair.client.open_bi().await?;
    client_send.write_all(b"request").await?;
    client_send.finish()?;
    let (send_stream, recv_stream) = pair.server.accept_bi().await?;
    let request_limit = ConnectionRequestLimit::new(MAX_REQUESTS);
    let permit = request_limit.acquire(IrohApiListener::Default).await;

    handle_iroh_api_stream(
        send_stream,
        recv_stream,
        permit,
        IrohApiListener::Default,
        |request| async move {
            assert_eq!(request, b"request");
            Ok(b"response".to_vec())
        },
    )
    .await?;

    let response = tokio::time::timeout(TEST_TIMEOUT, client_recv.read_to_end(100_000))
        .await
        .context("client never received the response")??;
    assert_eq!(response, b"response");
    assert_eq!(request_limit.available_permits(), MAX_REQUESTS);
    Ok(())
}

fn has_method_label(metric: &Metric, method: &str) -> bool {
    metric
        .get_label()
        .iter()
        .any(|label| label.name() == "method" && label.value() == method)
}

fn duration_count(method: &str) -> u64 {
    IROH_API_REQUEST_DURATION_SECONDS
        .collect()
        .into_iter()
        .flat_map(|family| family.metric)
        .filter(|metric| has_method_label(metric, method))
        .map(|metric| metric.histogram.sample_count())
        .sum()
}

fn response_count(method: &str) -> u64 {
    IROH_API_REQUEST_RESPONSE_CODE
        .collect()
        .into_iter()
        .flat_map(|family| family.metric)
        .filter(|metric| has_method_label(metric, method))
        .map(|metric| metric.counter.value() as u64)
        .sum()
}

fn method_series(metrics: Vec<Metric>, method: &str) -> BTreeSet<Vec<(String, String)>> {
    metrics
        .into_iter()
        .filter(|metric| has_method_label(metric, method))
        .map(|metric| {
            metric
                .label
                .into_iter()
                .map(|label| (label.name().to_owned(), label.value().to_owned()))
                .collect()
        })
        .collect()
}

fn duration_series(method: &str) -> BTreeSet<Vec<(String, String)>> {
    method_series(
        IROH_API_REQUEST_DURATION_SECONDS
            .collect()
            .into_iter()
            .flat_map(|family| family.metric)
            .collect(),
        method,
    )
}

fn response_series(method: &str) -> BTreeSet<Vec<(String, String)>> {
    method_series(
        IROH_API_REQUEST_RESPONSE_CODE
            .collect()
            .into_iter()
            .flat_map(|family| family.metric)
            .collect(),
        method,
    )
}

#[tokio::test]
async fn bounds_method_labels_for_all_iroh_request_metrics() {
    const CORE_METHOD: &str = "metrics_test_core";
    const MODULE_ID: ModuleInstanceId = 42;
    const MODULE_METHOD: &str = "metrics_test_module";
    const MODULE_LABEL: &str = "42-metrics_test_module";

    let core = BTreeMap::from([(CORE_METHOD.to_owned(), true)]);
    let modules = BTreeMap::from([(
        MODULE_ID,
        BTreeMap::from([(MODULE_METHOD.to_owned(), true)]),
    )]);
    let hostile_methods = [
        ApiMethod::Core("metrics_test_unknown_core".to_owned()),
        ApiMethod::Core("metrics_test_unknown_core_!@#$%^&*()".to_owned()),
        ApiMethod::Module(MODULE_ID, "metrics_test_unknown_module_method".to_owned()),
        ApiMethod::Module(
            MODULE_ID,
            "metrics_test_unknown_module_method_with_a_long_suffix".to_owned(),
        ),
        ApiMethod::Module(43, "metrics_test_unknown_module".to_owned()),
        ApiMethod::Module(44, "metrics_test_unknown_module_!@#$%^&*()".to_owned()),
    ];

    assert_eq!(
        metric_method(&core, &modules, &ApiMethod::Core(CORE_METHOD.to_owned())),
        CORE_METHOD
    );
    assert_eq!(
        metric_method(
            &core,
            &modules,
            &ApiMethod::Module(MODULE_ID, MODULE_METHOD.to_owned())
        ),
        MODULE_LABEL
    );
    for method in &hostile_methods {
        assert_eq!(metric_method(&core, &modules, method), UNKNOWN_METHOD);
    }

    let duration_before = [
        duration_count(CORE_METHOD),
        duration_count(MODULE_LABEL),
        duration_count(UNKNOWN_METHOD),
    ];
    let response_before = [
        response_count(CORE_METHOD),
        response_count(MODULE_LABEL),
        response_count(UNKNOWN_METHOD),
    ];

    record_request_metrics(
        &core,
        &modules,
        &ApiMethod::Core(CORE_METHOD.to_owned()),
        "default",
        async { Ok::<_, ApiError>(()) },
    )
    .await
    .expect("registered core request succeeds");
    record_request_metrics(
        &core,
        &modules,
        &ApiMethod::Module(MODULE_ID, MODULE_METHOD.to_owned()),
        "next",
        async { Ok::<_, ApiError>(()) },
    )
    .await
    .expect("registered module request succeeds");
    for method in &hostile_methods {
        record_request_metrics(&core, &modules, method, "default", async {
            Err::<(), _>(ApiError::not_found("test rejection".to_owned()))
        })
        .await
        .expect_err("unregistered request is rejected");
    }

    let unknown_duration_before_cancel = duration_count(UNKNOWN_METHOD);
    {
        let cancelled_method = ApiMethod::Core("metrics_test_cancelled_attacker_input".to_owned());
        let cancelled = record_request_metrics(
            &core,
            &modules,
            &cancelled_method,
            "default",
            pending::<Result<(), ApiError>>(),
        );
        pin_mut!(cancelled);
        assert!(poll!(cancelled.as_mut()).is_pending());
    }
    // The cancelled request contributes nothing to the duration histogram.
    assert_eq!(
        duration_count(UNKNOWN_METHOD),
        unknown_duration_before_cancel
    );

    assert_eq!(duration_count(CORE_METHOD) - duration_before[0], 1);
    assert_eq!(duration_count(MODULE_LABEL) - duration_before[1], 1);
    // No `+ 1` for the cancelled request: it is dropped at its await point, so
    // the manual `Instant` timing never observes. A `HistogramTimer` observed on
    // drop instead, filing the time the request sat parked as served latency
    // with no matching response code.
    assert_eq!(
        duration_count(UNKNOWN_METHOD) - duration_before[2],
        hostile_methods.len() as u64
    );
    assert_eq!(response_count(CORE_METHOD) - response_before[0], 1);
    assert_eq!(response_count(MODULE_LABEL) - response_before[1], 1);
    assert_eq!(
        response_count(UNKNOWN_METHOD) - response_before[2],
        hostile_methods.len() as u64
    );
    assert_eq!(duration_series(UNKNOWN_METHOD).len(), 1);
    let unknown_response_series = response_series(UNKNOWN_METHOD);
    assert_eq!(unknown_response_series.len(), 1);
    assert!(unknown_response_series.iter().any(|labels| {
        labels
            .iter()
            .any(|(name, value)| name == "code" && value == "404")
            && labels
                .iter()
                .any(|(name, value)| name == "type" && value == "default")
    }));
    assert!(response_series(CORE_METHOD).iter().any(|labels| {
        labels
            .iter()
            .any(|(name, value)| name == "code" && value == "0")
            && labels
                .iter()
                .any(|(name, value)| name == "type" && value == "default")
    }));
    assert!(response_series(MODULE_LABEL).iter().any(|labels| {
        labels
            .iter()
            .any(|(name, value)| name == "code" && value == "0")
            && labels
                .iter()
                .any(|(name, value)| name == "type" && value == "next")
    }));

    for method in hostile_methods
        .iter()
        .map(ToString::to_string)
        .chain(["metrics_test_cancelled_attacker_input".to_owned()])
    {
        assert!(duration_series(&method).is_empty());
        assert!(response_series(&method).is_empty());
    }
}

#[tokio::test]
async fn panicking_handler_returns_an_error_instead_of_unwinding() {
    let error = run_handler(None, "test_endpoint", async { panic!("handler panic") })
        .await
        .expect_err("a panicking handler is reported as a server error");

    assert_eq!(error.code, 500);

    let error = run_handler(Some(3), "test_endpoint", async {
        panic!("module handler panic")
    })
    .await
    .expect_err("a panicking module handler is reported as a server error");

    assert_eq!(error.code, 500);
}

#[tokio::test(start_paused = true)]
async fn handler_results_before_deadline_are_preserved() {
    for module_id in [None, Some(3)] {
        let response = run_handler(module_id, "test_endpoint", async {
            fedimint_core::runtime::sleep(API_ENDPOINT_TIMEOUT / 2).await;
            Ok(serde_json::json!({"answer": 42}))
        })
        .await
        .expect("a handler that completes within the budget succeeds");
        assert_eq!(response, serde_json::json!({"answer": 42}));

        let error = run_handler(module_id, "test_endpoint", async {
            Err(ApiError::unauthorized())
        })
        .await
        .expect_err("endpoint errors are not replaced by a timeout");
        assert_eq!(error.code, 401);
        assert_eq!(error.message, "Invalid authorization");
    }
}

#[tokio::test(start_paused = true)]
async fn handler_deadline_returns_timeout_and_drops_pending_work() {
    for module_id in [None, Some(3)] {
        let limit = Arc::new(Semaphore::new(1));
        let permit = limit.clone().acquire_owned().await.unwrap();
        let (dropped_tx, mut dropped_rx) = tokio::sync::oneshot::channel::<()>();
        let handler = async move {
            // Model resources owned by a parked endpoint, independently of its
            // transport's response-writing lifetime.
            let _permit = permit;
            let _dropped = dropped_tx;
            pending().await
        };
        let mut response = Box::pin(run_handler(module_id, "test_endpoint", handler));

        assert!(poll!(response.as_mut()).is_pending());
        tokio::time::advance(
            API_ENDPOINT_TIMEOUT
                .checked_sub(Duration::from_millis(1))
                .expect("the endpoint deadline exceeds one millisecond"),
        )
        .await;
        assert!(poll!(response.as_mut()).is_pending());
        assert_eq!(limit.available_permits(), 0);
        assert!(matches!(
            dropped_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));

        tokio::time::advance(Duration::from_millis(1)).await;
        let std::task::Poll::Ready(response) = poll!(response.as_mut()) else {
            panic!("the handler must stop when its request budget expires");
        };
        let error = response.expect_err("the handler budget is exhausted");
        assert_eq!(error.code, -32000);
        assert_eq!(error.message, "Request timeout");
        assert_eq!(
            serde_json::to_value(&error).unwrap(),
            serde_json::json!({"code": -32000, "message": "Request timeout"})
        );
        assert_eq!(limit.available_permits(), 1);
        assert!(matches!(
            dropped_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn dropping_handler_wrapper_before_deadline_drops_pending_work() {
    let limit = Arc::new(Semaphore::new(1));
    let permit = limit.clone().acquire_owned().await.unwrap();
    let (dropped_tx, mut dropped_rx) = tokio::sync::oneshot::channel::<()>();
    let handler = async move {
        let _permit = permit;
        let _dropped = dropped_tx;
        pending().await
    };
    let mut response = Box::pin(run_handler(None, "test_endpoint", handler));

    assert!(poll!(response.as_mut()).is_pending());
    assert_eq!(limit.available_permits(), 0);
    drop(response);

    assert_eq!(limit.available_permits(), 1);
    assert!(matches!(
        dropped_rx.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Closed)
    ));
}

#[tokio::test]
async fn shared_connection_limit_applies_across_listeners() {
    let limit = Arc::new(Semaphore::new(1));
    let default_permit = acquire_iroh_api_permit(&limit, 1, "default", "connection").await;

    assert!(
        tokio::time::timeout(
            Duration::from_millis(20),
            acquire_iroh_api_permit(&limit, 1, "next", "connection"),
        )
        .await
        .is_err()
    );

    drop(default_permit);
    let _permit = tokio::time::timeout(
        Duration::from_secs(1),
        acquire_iroh_api_permit(&limit, 1, "next", "connection"),
    )
    .await
    .expect(
        "the transitional listener acquires the shared permit once the default one releases it",
    );
}
