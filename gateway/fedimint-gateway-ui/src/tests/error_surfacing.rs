use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use bitcoin::{Address, Network};
use fedimint_core::Amount;
use fedimint_core::config::FederationId;

use super::{
    MockGatewayApi, body_string, login_cookie, post_form, sample_v1_oob_notes, send_req, test_app,
};
use crate::{
    CLOSE_CHANNEL_ROUTE, CONNECT_FEDERATION_ROUTE, CONNECT_PEER_ROUTE,
    CREATE_RECEIVE_INVOICE_ROUTE, DEPOSIT_ADDRESS_ROUTE, MNEMONIC_IFRAME_ROUTE, OPEN_CHANNEL_ROUTE,
    PAY_UNIFIED_ROUTE, PAYMENT_LOG_ROUTE, RECEIVE_ECASH_ROUTE, SEND_ONCHAIN_ROUTE,
    SET_CHANNEL_FEES_ROUTE, SET_FEES_ROUTE, SET_PAYMENT_POLICY_ROUTE, SPEND_ECASH_ROUTE,
    WITHDRAW_CONFIRM_ROUTE, WITHDRAW_PREVIEW_ROUTE,
};

#[tokio::test]
async fn federation_forms_never_return_bare_axum_422_on_malformed_inputs() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api);
    let cookie = login_cookie(&app).await;
    let fed_id = FederationId::dummy();

    // 1. Empty invite code on Connect Federation
    let resp = send_req(
        &app,
        post_form(CONNECT_FEDERATION_ROUTE, &cookie, "invite_code="),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(!body.contains("Failed to deserialize form body"));
    assert!(body.contains("Please paste a federation invite code."));

    // 2. Blank / non-numeric fee fields preserve entered values and highlight
    //    fields
    let resp = send_req(
        &app,
        post_form(
            SET_FEES_ROUTE,
            &cookie,
            &format!(
                "federation_id={fed_id}&lightning_base=&lightning_parts_per_million=-5&transaction_base=abc&transaction_parts_per_million=50"
            ),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(!body.contains("Failed to deserialize form body"));
    assert!(body.contains("Lightning Base Fee is required."));
    assert!(body.contains("must be a non-negative whole number"));
    assert!(
        body.contains("value=\"50\""),
        "valid entered value preserved"
    );

    // 3. Invalid payment policy value
    let resp = send_req(
        &app,
        post_form(
            SET_PAYMENT_POLICY_ROUTE,
            &cookie,
            &format!("federation_id={fed_id}&receive_enabled=maybe"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Invalid payment policy value"));

    // 4. Invalid federation_id on deposit address
    let resp = send_req(
        &app,
        post_form(DEPOSIT_ADDRESS_ROUTE, &cookie, "federation_id=not-a-fed-id"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Invalid federation ID"));

    // 5. Invalid Bitcoin address + invalid amount on Withdraw Preview
    let resp = send_req(
        &app,
        post_form(
            WITHDRAW_PREVIEW_ROUTE,
            &cookie,
            &format!("federation_id={fed_id}&amount=1000+sats&address=not_a_btc_addr"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(!body.contains("Failed to deserialize form body"));
    assert!(body.contains("Expected a whole number of sats or 'all'"));
    assert!(body.contains("Invalid Bitcoin address"));
    assert!(body.contains("value=\"1000 sats\""));
    assert!(body.contains("value=\"not_a_btc_addr\""));

    // 6. Malformed Withdraw Confirm fields
    let resp = send_req(
        &app,
        post_form(
            WITHDRAW_CONFIRM_ROUTE,
            &cookie,
            &format!(
                "federation_id={fed_id}&amount=nope&address=bad&fee_rate_sats_per_kvb=1&total_weight=1"
            ),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Invalid withdrawal amount"));

    // 7. Zero / non-numeric amount on Spend Ecash
    let resp = send_req(
        &app,
        post_form(
            SPEND_ECASH_ROUTE,
            &cookie,
            &format!("federation_id={fed_id}&amount=0"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Amount must be at least 1 msat."));

    // 8. Garbage notes on Receive Ecash preserves pasted text
    let resp = send_req(
        &app,
        post_form(
            RECEIVE_ECASH_ROUTE,
            &cookie,
            &format!("federation_id={fed_id}&notes=not_valid_ecash_notes"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Invalid ecash format"));
    assert!(body.contains("not_valid_ecash_notes"));
}

#[tokio::test]
async fn post_action_balance_fetch_failure_never_panics_or_displays_zero() {
    let api = MockGatewayApi::new(true);
    // Simulate Lightning backend temporarily failing balance lookups
    api.state.lock().expect("lock").balances = Err("Lightning RPC disconnected".to_owned());
    let app = test_app(api);
    let cookie = login_cookie(&app).await;
    let fed_id = FederationId::dummy();
    let addr = Address::p2wsh(bitcoin::Script::new(), Network::Regtest).to_string();

    // 1. Withdraw confirm succeeds without replacing balance with 0
    let resp = send_req(
        &app,
        post_form(
            WITHDRAW_CONFIRM_ROUTE,
            &cookie,
            &format!(
                "federation_id={fed_id}&amount=50000&address={addr}&fee_rate_sats_per_kvb=2500&total_weight=680"
            ),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Withdrawal successful"));
    assert!(body.contains("Balance display could not refresh"));
    assert!(!body.contains("Zero balance"));
    assert!(!body.contains("hx-swap-oob=\"true\""));

    // 2. Spend ecash succeeds without replacing balance with 0
    let resp = send_req(
        &app,
        post_form(
            SPEND_ECASH_ROUTE,
            &cookie,
            &format!("federation_id={fed_id}&amount=1000"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Ecash Generated"));
    assert!(body.contains("Balance display could not refresh"));
    assert!(!body.contains("Zero balance"));

    // 3. Receive ecash succeeds WITHOUT panicking (previously .expect("Federation
    //    not found"))
    let v1_notes = sample_v1_oob_notes(fed_id, Amount::from_msats(4_096));
    let resp = send_req(
        &app,
        post_form(
            RECEIVE_ECASH_ROUTE,
            &cookie,
            &format!("federation_id={fed_id}&notes={v1_notes}"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Ecash received successfully"));
    assert!(body.contains("Balance display could not refresh"));
}

#[tokio::test]
async fn backend_fee_limit_error_renders_actionable_hint_and_diagnostic_trigger() {
    let api = MockGatewayApi::new(true);
    api.state.lock().expect("lock").set_fees_error =
        Some("Error configuring the gateway: Total Send fees exceeded SEND_FEE_LIMIT".to_owned());
    let app = test_app(api);
    let cookie = login_cookie(&app).await;
    let fed_id = FederationId::dummy();

    let resp = send_req(
        &app,
        post_form(
            SET_FEES_ROUTE,
            &cookie,
            &format!(
                "federation_id={fed_id}&lightning_base=9999999&lightning_parts_per_million=999999&transaction_base=0&transaction_parts_per_million=0"
            ),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()
            .get("hx-trigger")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("gw:error"))
    );
    let body = body_string(resp).await;
    assert!(body.contains("Total Send fees exceeded SEND_FEE_LIMIT"));
    assert!(body.contains("What to check:"));
    assert!(body.contains("Copy Diagnostic"));
}

#[tokio::test]
async fn lightning_activity_and_settings_forms_never_return_bare_axum_422() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;
    let fed_id = FederationId::dummy();

    // 1. Connect Peer with malformed address preserves input
    let resp = send_req(
        &app,
        post_form(CONNECT_PEER_ROUTE, &cookie, "node_address=not-a-peer"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(!body.contains("Failed to deserialize form body"));
    assert!(body.contains("Invalid peer address"));
    assert!(body.contains("value=\"not-a-peer\""));

    // 2. Open Channel with malformed pubkey, empty host, bad size preserves values
    let resp = send_req(
        &app,
        post_form(
            OPEN_CHANNEL_ROUTE,
            &cookie,
            "pubkey=badkey&host=&channel_size_sats=abc",
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(!body.contains("Failed to deserialize form body"));
    assert!(body.contains("Invalid secp256k1 public key"));
    assert!(body.contains("Peer host"));
    assert!(body.contains("Channel size must be a whole number of sats"));
    assert!(body.contains("value=\"badkey\""));

    // 3. Set Channel Fees with invalid outpoint + non-numeric fee
    let resp = send_req(
        &app,
        post_form(
            SET_CHANNEL_FEES_ROUTE,
            &cookie,
            "funding_outpoint=nope&base_fee_msat=xyz&parts_per_million=",
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(!body.contains("Failed to deserialize form body"));
    assert!(body.contains("Invalid channel fee settings"));

    // 4. Close Channel on LND missing sats_per_vbyte on cooperative close
    api.set_lnd_mode();
    let pubkey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let resp = send_req(
        &app,
        post_form(
            CLOSE_CHANNEL_ROUTE,
            &cookie,
            &format!("pubkey={pubkey}&sats_per_vbyte="),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Closing fee rate (sat/vB) is required by LND"));

    // 5. Pay Unified with unrecognized string preserves input
    let resp = send_req(
        &app,
        post_form(PAY_UNIFIED_ROUTE, &cookie, "payment_string=garbage_invoice"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Unrecognized payment string"));
    assert!(body.contains("garbage_invoice"));

    // 6. Receive invoice with non-numeric amount preserves input
    let resp = send_req(
        &app,
        post_form(
            CREATE_RECEIVE_INVOICE_ROUTE,
            &cookie,
            "amount_msats=notanumber&description=keepme",
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Amount must be a positive integer in msats"));
    assert!(body.contains("value=\"keepme\""));

    // 7. Send On-Chain with bad address, bad amount, 0 feerate preserves inputs
    let resp = send_req(
        &app,
        post_form(
            SEND_ONCHAIN_ROUTE,
            &cookie,
            "address=not_btc&amount=zero_sats&fee_rate_sats_per_vbyte=0",
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Invalid Bitcoin address"));
    assert!(body.contains("Expected a whole number of sats or 'all'"));
    assert!(body.contains("Fee rate must be at least 1 sat/vB"));
    assert!(body.contains("value=\"not_btc\""));

    // 8. Payment Log with malformed federation_id and malformed end_position
    let req = Request::get(format!("{PAYMENT_LOG_ROUTE}?federation_id=bad_fed"))
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Invalid federation ID"));

    let req = Request::get(format!(
        "{PAYMENT_LOG_ROUTE}?federation_id={fed_id}&end_position=not_a_num"
    ))
    .header(header::COOKIE, &cookie)
    .body(Body::empty())
    .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Invalid pagination cursor"));

    // 9. Mnemonic iframe with missing password field returns styled iframe error
    //    (not bare 422)
    let resp = send_req(&app, post_form(MNEMONIC_IFRAME_ROUTE, &cookie, "")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Invalid password"));
}

#[tokio::test]
async fn error_cards_carry_their_diagnostics_entry() {
    let api = MockGatewayApi::new(true);
    api.state.lock().expect("lock").payment_log_result = Err("log <unavailable>".to_owned());
    let app = test_app(api);
    let cookie = login_cookie(&app).await;

    let url = format!("/ui/federations/{}", FederationId::dummy());
    let req = Request::get(url)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert!(resp.headers().get("hx-trigger").is_none());
    let body = body_string(resp).await;

    let attr = body
        .split_once("data-diagnostic=\"")
        .expect("error card has a diagnostics entry")
        .1
        .split_once('"')
        .expect("attribute is closed")
        .0;
    let json = attr
        .replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    let entry: serde_json::Value = serde_json::from_str(&json).expect("entry is valid JSON");
    assert_eq!(entry["title"], "Could not load recent events");
    assert_eq!(entry["details"], "log <unavailable>");
    assert_eq!(entry["silentToast"], true);
}
