use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use bitcoin::Network;
use fedimint_core::config::FederationId;
use fedimint_core::util::SafeUrl;
use fedimint_eventlog::{Event, EventKind, EventLogId, PersistedLogEntry};
use fedimint_gateway_common::{ChainSource, MnemonicResponse, PaymentLogResponse};
use fedimint_gwv2_client::events::OutgoingPaymentSucceeded;
use fedimint_wallet_client::events::DepositConfirmed;

use super::{
    MockGatewayApi, TEST_PASSWORD, body_string, login_cookie, post_form, send_req, test_app,
};
use crate::{
    ACTIVITY_VIEW_ROUTE, EXPORT_INVITE_CODES_ROUTE, MNEMONIC_IFRAME_ROUTE, PAYMENT_LOG_ROUTE,
    SETTINGS_VIEW_ROUTE, STOP_GATEWAY_ROUTE,
};

fn sample_log_entry(id: u64, kind: EventKind, ts_usecs: u64) -> PersistedLogEntry {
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

    // 1. Activity page renders 24h KPIs, 11 filter kinds, and preloaded events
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
