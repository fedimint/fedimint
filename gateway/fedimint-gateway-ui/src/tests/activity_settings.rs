use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use bitcoin::Network;
use fedimint_core::config::FederationId;
use fedimint_core::core::ModuleKind;
use fedimint_core::util::SafeUrl;
use fedimint_eventlog::{Event, EventKind, EventLogId, PersistedLogEntry};
use fedimint_gateway_common::{ChainSource, MnemonicResponse, ModuleEvent, PaymentLogResponse};
use fedimint_gwv2_client::events::OutgoingPaymentSucceeded;
use fedimint_wallet_client::events::DepositConfirmed;

use super::{
    MockGatewayApi, TEST_PASSWORD, body_string, login_cookie, post_form, send_req, test_app,
};
use crate::{
    ACTIVITY_VIEW_ROUTE, EXPORT_INVITE_CODES_ROUTE, MNEMONIC_IFRAME_ROUTE, PAYMENT_LOG_ROUTE,
    SETTINGS_VIEW_ROUTE, STOP_GATEWAY_ROUTE,
};

pub(super) fn sample_log_entry(id: u64, kind: EventKind, ts_usecs: u64) -> PersistedLogEntry {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "kind": kind.to_string(),
        "module": null,
        "ts_usecs": ts_usecs,
        "payload": { "amount_msats": 50000 }
    }))
    .expect("valid persisted log entry")
}

#[tokio::test]
async fn activity_page_and_payment_log_filters_and_pagination() {
    let api = MockGatewayApi::new(true);
    let fed_id = FederationId::dummy();
    api.state.lock().expect("lock").payment_log_result = Ok(PaymentLogResponse(vec![
        sample_log_entry(15, OutgoingPaymentSucceeded::KIND, 1_735_689_600_000_000),
        sample_log_entry(14, DepositConfirmed::KIND, 1_735_689_500_000_000),
    ]));

    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    // 1. Activity page renders 24h KPIs, filter kinds, and preloaded events
    let req = Request::get(ACTIVITY_VIEW_ROUTE)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Payment Summary (Last 24h)"));
    assert!(body.contains("Outgoing Payments"));
    assert!(body.contains("Incoming Payments"));
    assert!(body.contains("Complete LN Payment"));
    assert!(body.contains("Deposit Confirmed"));
    assert!(body.contains("Notes Reissued"));
    assert!(body.contains("Outgoing Succeeded"));
    assert!(body.contains("Amount: 50 sats"));
    assert!(body.contains("data-log-category=\"lightning\""));
    assert!(body.contains("#15"));
    assert!(body.contains("amount_msats"));

    // 2. Repeated event_kinds query params + pagination cursor
    let kind_a = OutgoingPaymentSucceeded::KIND.to_string();
    let kind_b = DepositConfirmed::KIND.to_string();
    let req = Request::get(format!(
        "{PAYMENT_LOG_ROUTE}?federation_id={fed_id}&event_kinds={kind_a}&event_kinds={kind_b}&end_position=20"
    ))
    .header(header::COOKIE, &cookie)
    .body(Body::empty())
    .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    // Next cursor is last entry (14) - 1 = 13, and Reset to Newest is shown
    assert!(body.contains("end_position=13"));
    assert!(body.contains("Reset to Newest"));

    let captured = api
        .state
        .lock()
        .expect("lock")
        .last_payment_log_payload
        .clone()
        .expect("payment log payload recorded");
    assert_eq!(captured.federation_id, fed_id);
    assert_eq!(
        captured.end_position,
        Some("20".parse::<EventLogId>().expect("id"))
    );
    assert_eq!(captured.pagination_size, 10);
    assert_eq!(captured.event_kinds.len(), 2);
    assert_eq!(captured.event_kinds[0], OutgoingPaymentSucceeded::KIND);
    assert_eq!(captured.event_kinds[1], DepositConfirmed::KIND);
}

fn v2_log_entry(
    id: u64,
    module: &str,
    kind: &str,
    payload: &serde_json::Value,
) -> PersistedLogEntry {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "kind": kind,
        "module": { "kind": module, "id": 4 },
        "ts_usecs": 1_735_689_600_000_000_u64,
        "payload": payload
    }))
    .expect("valid persisted log entry")
}

#[tokio::test]
async fn v2_wallet_and_ecash_events_are_requested_and_rendered() {
    const OPERATION_ID: &str = "1d662b09df9878da2be6c65fd8a7ca29ae6025c5eda9528b895d524bba843800";
    const TXID: &str = "5f36ff70756364cafb47bb8664204ac8a2105e86de3ea2b0a781dc7aae908aa9";
    const ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

    let api = MockGatewayApi::new(true);
    let fed_id = FederationId::dummy();
    api.state.lock().expect("lock").payment_log_result = Ok(PaymentLogResponse(vec![
        v2_log_entry(
            9,
            "mintv2",
            "payment-send",
            &serde_json::json!({
                "operation_id": OPERATION_ID, "amount": 5000, "ecash": "spendable-notes"
            }),
        ),
        v2_log_entry(
            7,
            "walletv2",
            "payment-send-update",
            &serde_json::json!({ "operation_id": OPERATION_ID, "status": { "Success": TXID } }),
        ),
        v2_log_entry(
            5,
            "walletv2",
            "payment-send",
            &serde_json::json!({
                "operation_id": OPERATION_ID, "address": ADDRESS, "value": 999_242, "fee": 228
            }),
        ),
    ]));
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    for url in [
        format!("/ui/federations/{fed_id}"),
        ACTIVITY_VIEW_ROUTE.to_owned(),
        // Nothing selected means everything
        format!("{PAYMENT_LOG_ROUTE}?federation_id={fed_id}"),
    ] {
        let req = Request::get(&url)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req");
        let resp = send_req(&app, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp).await;
        assert!(body.contains("E-cash Spent"), "{url}");
        assert!(body.contains("Amount: 5 sats"), "{url}");
        assert!(body.contains("Withdrawal Started"), "{url}");
        assert!(
            body.contains("Amount: 999,242 sats · Fee: 228 sats"),
            "{url}"
        );
        assert!(body.contains("Withdrawal Succeeded"), "{url}");
        assert!(body.contains("txid: 5f36ff...908aa9"), "{url}");
        assert!(!body.contains("spendable-notes"), "{url}");

        let captured = api
            .state
            .lock()
            .expect("lock")
            .last_payment_log_payload
            .take()
            .expect("payment log payload recorded");
        assert_eq!(captured.event_kinds.len(), 11, "{url}");
        assert_eq!(captured.module_events.len(), 7, "{url}");
        // The v1 modules use this kind too, so it must not be requested by itself
        assert!(
            !captured
                .event_kinds
                .contains(&EventKind::from("payment-send")),
            "{url}"
        );
    }
}

#[tokio::test]
async fn module_event_filter_survives_pagination() {
    let api = MockGatewayApi::new(true);
    let fed_id = FederationId::dummy();
    api.state.lock().expect("lock").payment_log_result =
        Ok(PaymentLogResponse(vec![sample_log_entry(
            14,
            DepositConfirmed::KIND,
            1_735_689_500_000_000,
        )]));
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    let req = Request::get(format!(
        "{PAYMENT_LOG_ROUTE}?federation_id={fed_id}&event_kinds=walletv2%2Fpayment-send"
    ))
    .header(header::COOKIE, &cookie)
    .body(Body::empty())
    .expect("req");
    let body = body_string(send_req(&app, req).await).await;
    assert!(body.contains("end_position=13&amp;event_kinds=walletv2%2Fpayment-send"));

    let captured = api
        .state
        .lock()
        .expect("lock")
        .last_payment_log_payload
        .clone()
        .expect("payment log payload recorded");
    assert!(captured.event_kinds.is_empty());
    assert_eq!(
        captured.module_events,
        vec![ModuleEvent {
            module: ModuleKind::from_static_str("walletv2"),
            kind: EventKind::from("payment-send"),
        }]
    );
}

#[tokio::test]
async fn settings_renders_registrations_bitcoind_esplora_export_and_shutdown() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    // 1. Esplora mode + registrations + version hash
    let req = Request::get(SETTINGS_VIEW_ROUTE)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Gateway Network Registrations"));
    assert!(body.contains("Appearance &amp; Units"));
    assert!(body.contains("data-theme-choice=\"dark\""));
    assert!(body.contains("Danger Zone"));
    assert!(body.contains("id=\"cmdk-modal\""));
    assert!(body.contains("https://gw.example.org"));
    assert!(body.contains("abcdef1"));
    assert!(body.contains("Esplora"));
    assert!(body.contains("https://esplora.example.org"));
    assert!(body.contains("sandbox=\"\""));

    // 2. Bitcoind mode masks password with Show/Hide toggle
    api.state.lock().expect("lock").chain_source = (
        ChainSource::Bitcoind {
            username: "btcuser".to_owned(),
            password: "rpc-secret-pw".to_owned(),
            server_url: SafeUrl::parse("http://127.0.0.1:18443").expect("url"),
        },
        Network::Regtest,
    );
    let req = Request::get(SETTINGS_VIEW_ROUTE)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Bitcoind"));
    assert!(body.contains("btcuser"));
    assert!(body.contains("data-secret=\"rpc-secret-pw\""));
    assert!(body.contains("data-toggle-secret=\"btc-password\""));

    // 3. Export Invite Codes JSON download
    let req = Request::get(EXPORT_INVITE_CODES_ROUTE)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    assert!(
        resp.headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("gateway-invite-codes.json"))
    );
    let json_body = body_string(resp).await;
    let parsed: serde_json::Value = serde_json::from_str(&json_body).expect("valid json");
    assert!(parsed.as_object().is_some_and(|m| !m.is_empty()));

    // 4. Safe shutdown (HTMX)
    let resp = send_req(&app, post_form(STOP_GATEWAY_ROUTE, &cookie, "")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Gateway is safely shutting down"));
    assert!(
        api.state
            .lock()
            .expect("lock")
            .calls
            .contains(&"shutdown".to_owned())
    );
}

#[tokio::test]
async fn mnemonic_iframe_preserves_security_headers_theme_and_legacy_federations_warning() {
    let api = MockGatewayApi::new(true);
    let legacy_fed = FederationId::dummy();
    api.state.lock().expect("lock").mnemonic_result = Ok(MnemonicResponse {
        mnemonic: vec![
            "abandon".to_owned(),
            "ability".to_owned(),
            "able".to_owned(),
            "about".to_owned(),
            "above".to_owned(),
            "absent".to_owned(),
            "absorb".to_owned(),
            "abstract".to_owned(),
            "absurd".to_owned(),
            "abuse".to_owned(),
            "access".to_owned(),
            "accident".to_owned(),
        ],
        legacy_federations: vec![legacy_fed],
    });

    let app = test_app(api);
    let cookie = login_cookie(&app).await;

    let assert_sec_headers = |headers: &axum::http::HeaderMap| {
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store, no-cache, must-revalidate, private")
        );
        assert_eq!(
            headers
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            headers
                .get(header::X_FRAME_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("SAMEORIGIN")
        );
        assert_eq!(
            headers
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'")
        );
    };

    // 1. Initial GET with dark theme
    let req = Request::get(format!("{MNEMONIC_IFRAME_ROUTE}?theme=dark"))
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_sec_headers(resp.headers());
    let body = body_string(resp).await;
    assert!(body.contains("#0e1219"), "dark theme background applied");
    assert!(!body.contains("abandon"));

    // 2. Wrong password rejects without revealing mnemonic
    let resp = send_req(
        &app,
        post_form(
            MNEMONIC_IFRAME_ROUTE,
            &cookie,
            "password=wrong-pass&theme=dark",
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_sec_headers(resp.headers());
    let body = body_string(resp).await;
    assert!(body.contains("Invalid password"));
    assert!(!body.contains("abandon"));

    // 3. Valid password reveals 12 words AND surfaces legacy_federations warning
    let resp = send_req(
        &app,
        post_form(
            MNEMONIC_IFRAME_ROUTE,
            &cookie,
            &format!("password={TEST_PASSWORD}&theme=light"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_sec_headers(resp.headers());
    let body = body_string(resp).await;
    assert!(body.contains("abandon"));
    assert!(body.contains("accident"));
    assert!(body.contains("Legacy Federations Notice"));
    assert!(body.contains(&legacy_fed.to_string()));
}
