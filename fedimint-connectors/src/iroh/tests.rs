use std::str::FromStr as _;

use fedimint_core::PeerId;
use fedimint_core::config::FederationId;
use fedimint_core::invite_code::InviteCode;
use fedimint_core::module::ApiMethod;
use fedimint_core::util::SafeUrl;

use super::{
    IROH_REQUEST_TIMEOUT_DEFAULT, IROH_REQUEST_TIMEOUT_LONG_POLL, IrohConnector,
    connectivity_from_next_paths, request_timeout_for_method, wait_until,
};
use crate::error::ConnectorError;
use crate::{
    Connectivity, iroh_next_endpoint_url, is_iroh_next_endpoint_url, preserve_iroh_next_marker,
};

const TEST_ENDPOINT_ID: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

#[test]
fn advertised_iroh_next_url_selects_only_the_next_stack() {
    let next_url = iroh_next_endpoint_url(TEST_ENDPOINT_ID).expect("valid endpoint ID");
    assert!(is_iroh_next_endpoint_url(&next_url).expect("valid Iroh API URL path"));

    let invite = InviteCode::new(next_url, PeerId::from(0), FederationId::dummy(), None);
    let round_tripped = InviteCode::from_str(&invite.to_string()).expect("invite code round-trips");
    assert!(is_iroh_next_endpoint_url(&round_tripped.url()).expect("valid Iroh API URL path"));

    let stable_url = SafeUrl::parse(&format!("iroh://{TEST_ENDPOINT_ID}")).expect("valid Iroh URL");
    assert!(!is_iroh_next_endpoint_url(&stable_url).expect("valid Iroh API URL path"));

    let replacement =
        SafeUrl::parse("iroh://d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .expect("valid replacement URL");
    let replacement = preserve_iroh_next_marker(&round_tripped.url(), &replacement);
    assert!(is_iroh_next_endpoint_url(&replacement).expect("valid Iroh API URL path"));
}

#[test]
fn unsupported_iroh_url_path_is_typed() {
    let url = SafeUrl::parse("iroh://someendpoint/v2").expect("valid url");
    assert!(
        matches!(
            is_iroh_next_endpoint_url(&url),
            Err(ConnectorError::UnsupportedUrlPath { .. })
        ),
        "{:?}",
        is_iroh_next_endpoint_url(&url)
    );
}

#[test]
fn garbage_endpoint_id_is_an_invalid_node_id() {
    let err =
        iroh_next_endpoint_url("not-an-endpoint-id").expect_err("garbage is not an endpoint id");
    assert!(
        matches!(err, ConnectorError::InvalidNodeId { .. }),
        "{err:?}"
    );
}

#[test]
fn a_non_iroh_url_has_an_unsupported_scheme() {
    let url = SafeUrl::parse("ws://example.com").expect("valid url");
    let err = IrohConnector::node_id_from_url(&url).expect_err("ws is not iroh");
    assert!(
        matches!(err, ConnectorError::UnsupportedScheme { .. }),
        "{err:?}"
    );
}

/// Every `await_*` endpoint currently exposed by fedimint modules
/// should be classified as long-poll. If a new endpoint is added
/// without the prefix it will silently fall through to the default
/// 60s budget — this list documents the contract and will surface
/// renames as test churn.
const AWAIT_ENDPOINTS: &[&str] = &[
    // fedimint-core
    "await_output_outcome",
    "await_outputs_outcomes",
    "await_session_outcome",
    "await_signed_session_outcome",
    "await_transaction",
    // fedimint-ln-common
    "await_account",
    "await_block_height",
    "await_offer",
    "await_outgoing_contract_cancelled",
    "await_preimage_decryption",
    // fedimint-lnv2-common
    "await_incoming_contract",
    "await_incoming_contracts",
    "await_preimage",
];

/// A representative sample of prompt endpoints — anything that is
/// expected to respond without server-side blocking.
const PROMPT_ENDPOINTS: &[&str] = &[
    "block_count",
    "session_count",
    "session_status",
    "status",
    "version",
    "client_config",
    "audit",
    "account",
    "offer",
    "list_gateways",
    "submit_transaction",
    "consensus_block_count",
];

#[test]
fn await_prefix_gets_long_poll_timeout() {
    for name in AWAIT_ENDPOINTS {
        assert_eq!(
            request_timeout_for_method(&ApiMethod::Core((*name).to_owned())),
            IROH_REQUEST_TIMEOUT_LONG_POLL,
            "core endpoint {name} should map to the long-poll timeout"
        );
        assert_eq!(
            request_timeout_for_method(&ApiMethod::Module(0, (*name).to_owned())),
            IROH_REQUEST_TIMEOUT_LONG_POLL,
            "module endpoint {name} should map to the long-poll timeout"
        );
    }
}

#[test]
fn wait_prefix_also_gets_long_poll_timeout() {
    // No fedimint endpoint currently uses this prefix, but the
    // selector accepts it so future additions following the
    // alternate naming convention don't silently get the default.
    assert_eq!(
        request_timeout_for_method(&ApiMethod::Core("wait_for_event".to_owned())),
        IROH_REQUEST_TIMEOUT_LONG_POLL,
    );
}

#[test]
fn prompt_endpoints_get_default_timeout() {
    for name in PROMPT_ENDPOINTS {
        assert_eq!(
            request_timeout_for_method(&ApiMethod::Core((*name).to_owned())),
            IROH_REQUEST_TIMEOUT_DEFAULT,
            "endpoint {name} should map to the default timeout"
        );
    }
}

#[test]
fn endpoints_that_merely_contain_await_are_not_misclassified() {
    // The selector is prefix-based, so an endpoint name with
    // "await" elsewhere in the string must not get the long
    // budget by accident.
    assert_eq!(
        request_timeout_for_method(&ApiMethod::Core("submit_await_thing".to_owned())),
        IROH_REQUEST_TIMEOUT_DEFAULT,
    );
}

#[test]
fn next_stack_paths_classify_like_the_stable_stack() {
    assert_eq!(
        connectivity_from_next_paths(true, false),
        Some(Connectivity::Direct)
    );
    assert_eq!(
        connectivity_from_next_paths(true, true),
        Some(Connectivity::Mixed)
    );
    // A relay-only connection must not count as direct.
    assert_eq!(
        connectivity_from_next_paths(false, true),
        Some(Connectivity::Relay)
    );
    assert_eq!(connectivity_from_next_paths(false, false), None);
}

/// A guardian that serves its configured identity over Iroh 1.x only is
/// reported through the 1.x connection that reaches it, with its direct path.
#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn peer_info_reports_the_direct_path_of_an_iroh_1x_guardian() {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use fedimint_core::module::FEDIMINT_API_ALPN;
    use iroh::{NodeAddr, NodeId};
    use iroh_next::endpoint::presets::Minimal;
    use iroh_next::{Endpoint, RelayMode};
    use tokio::sync::watch;

    use crate::Connector as _;

    let guardian = Endpoint::builder(Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("valid bind address")
        .alpns(vec![FEDIMINT_API_ALPN.to_vec()])
        .bind()
        .await
        .expect("guardian endpoint binds");

    let guardian_addr = guardian.bound_sockets()[0];

    let listener = guardian.clone();

    // The connector also races an Iroh 0.35 attempt, which this guardian
    // rejects, so keep accepting until the endpoint closes.
    let accept_task = fedimint_core::runtime::spawn("accept test clients", async move {
        while let Some(incoming) = listener.accept().await {
            fedimint_core::runtime::spawn("hold test client", async move {
                if let Ok(connection) = incoming.await {
                    connection.closed().await;
                }
            });
        }
    });

    let node_id = NodeId::from_bytes(guardian.id().as_bytes()).expect("valid node id");

    let connector =
        IrohConnector::new_no_overrides(None, false, true, Arc::new(watch::channel(0).0))
            .await
            .expect("connector starts")
            .with_connection_override(
                node_id,
                NodeAddr::new(node_id).with_direct_addresses([guardian_addr]),
            );

    // Select the Iroh 1.x stack only, as for an advertised 1.x identity: the
    // raced Iroh 0.35 attempt can also complete a handshake with this
    // endpoint, and the test is about the 1.x connection.
    let url = crate::iroh_next_endpoint_url(&node_id.to_string()).expect("valid Iroh URL");

    let info = connector
        .iroh_peer_info(&url, Duration::from_secs(5))
        .await
        .expect("peer info query succeeds")
        .expect("the iroh connector reports peer info");

    assert_eq!(info.connectivity, Connectivity::Direct);
    assert_eq!(info.direct_addr, Some(guardian_addr));
    assert_eq!(info.known_direct_addrs, vec![guardian_addr]);
    assert_eq!(info.relay_url, None);

    // Repeated probes observe the same connection instead of dialing a new
    // one, whose paths would start over.
    let first = connector
        .live_next_connection(node_id)
        .expect("the probe keeps its connection")
        .stable_id();

    connector
        .iroh_peer_info(&url, Duration::ZERO)
        .await
        .expect("peer info query succeeds");

    let second = connector
        .live_next_connection(node_id)
        .expect("the probe keeps its connection")
        .stable_id();

    assert_eq!(first, second);

    guardian.close().await;
    accept_task.await.expect("accept task finishes");
}

/// A guardian that still serves Iroh 0.35 only is reported through the 0.35
/// connection that reaches it, with its direct path.
#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn peer_info_reports_the_direct_path_of_an_iroh_035_guardian() {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::Arc;
    use std::time::Duration;

    use fedimint_core::module::FEDIMINT_API_ALPN;
    use iroh::{Endpoint, NodeAddr, RelayMode};
    use tokio::sync::watch;

    use crate::Connector as _;

    let guardian = Endpoint::builder()
        .relay_mode(RelayMode::Disabled)
        .bind_addr_v4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .alpns(vec![FEDIMINT_API_ALPN.to_vec()])
        .bind()
        .await
        .expect("guardian endpoint binds");

    let guardian_addr = guardian.bound_sockets().0;

    let listener = guardian.clone();

    // The connector also races an Iroh 1.x attempt, so keep accepting until
    // the endpoint closes.
    let accept_task = fedimint_core::runtime::spawn("accept test clients", async move {
        while let Some(incoming) = listener.accept().await {
            fedimint_core::runtime::spawn("hold test client", async move {
                if let Ok(connection) = incoming.await {
                    connection.closed().await;
                }
            });
        }
    });

    let node_id = guardian.node_id();

    let connector =
        IrohConnector::new_no_overrides(None, false, true, Arc::new(watch::channel(0).0))
            .await
            .expect("connector starts")
            .with_connection_override(
                node_id,
                NodeAddr::new(node_id).with_direct_addresses([guardian_addr]),
            );

    let url = SafeUrl::parse(&format!("iroh://{node_id}")).expect("valid Iroh URL");

    let info = connector
        .iroh_peer_info(&url, Duration::from_secs(5))
        .await
        .expect("peer info query succeeds")
        .expect("the iroh connector reports peer info");

    assert_eq!(info.connectivity, Connectivity::Direct);
    assert_eq!(info.direct_addr, Some(guardian_addr));
    assert!(info.known_direct_addrs.contains(&guardian_addr));

    guardian.close().await;
    accept_task.await.expect("accept task finishes");
}

/// A connection that starts relayed is reported as direct as soon as an
/// update adds a direct path, not only when the wait times out.
#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn wait_until_sees_a_path_go_direct_after_the_first_check() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let direct = Arc::new(AtomicBool::new(false));
    let (updates, paths) = futures::channel::mpsc::unbounded::<()>();

    let wait = wait_until(
        {
            let direct = direct.clone();
            move || direct.load(Ordering::SeqCst)
        },
        paths,
        Duration::from_secs(3600),
    );
    tokio::pin!(wait);

    // Only the relay path is open, so the wait is pending.
    assert!(futures::poll!(&mut wait).is_pending());

    direct.store(true, Ordering::SeqCst);
    updates.unbounded_send(()).expect("receiver is alive");

    let direct = tokio::time::timeout(Duration::from_secs(10), wait)
        .await
        .expect("the update ends the wait long before its deadline");

    assert!(direct);
}

/// A connection that is already direct is checked once.
#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn wait_until_checks_a_direct_path_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let checks = AtomicUsize::new(0);
    let (_updates, paths) = futures::channel::mpsc::unbounded::<()>();

    let direct = wait_until(
        || {
            checks.fetch_add(1, Ordering::SeqCst);
            true
        },
        paths,
        Duration::from_secs(3600),
    )
    .await;

    assert!(direct);
    assert_eq!(checks.load(Ordering::SeqCst), 1);
}

/// A connection that stays relayed must not satisfy `--require-direct`.
#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn wait_until_gives_up_on_a_path_that_stays_relayed() {
    use std::time::Duration;

    let (updates, paths) = futures::channel::mpsc::unbounded::<()>();

    // Paths keep updating, but none of the updates adds a direct path.
    for _ in 0..3 {
        updates.unbounded_send(()).expect("receiver is alive");
    }

    assert!(!wait_until(|| false, paths, Duration::from_millis(100)).await);

    drop(updates);
}

/// A connection that closes stops the wait instead of running into the
/// timeout.
#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn wait_until_stops_when_the_updates_end() {
    use std::time::Duration;

    let (updates, paths) = futures::channel::mpsc::unbounded::<()>();
    drop(updates);

    assert!(!wait_until(|| false, paths, Duration::from_secs(3600)).await);
}
