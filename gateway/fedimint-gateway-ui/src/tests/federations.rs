use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use bitcoin::{Address, Network};
use fedimint_core::base32::{self, FEDIMINT_PREFIX};
use fedimint_core::config::FederationId;
use fedimint_core::{Amount, TieredCounts};
use fedimint_eventlog::Event as _;
use fedimint_gateway_common::PaymentLogResponse;
use fedimint_wallet_client::events::WithdrawRequest;

use super::activity_settings::sample_log_entry;
use super::{
    MockGatewayApi, body_string, login_cookie, post_form, sample_v1_oob_notes, send_req, test_app,
};
use crate::{
    CONNECT_FEDERATION_ROUTE, DEPOSIT_ADDRESS_ROUTE, FEDERATIONS_VIEW_ROUTE, RECEIVE_ECASH_ROUTE,
    SET_FEES_ROUTE, SET_PAYMENT_POLICY_ROUTE, SPEND_ECASH_ROUTE, WITHDRAW_CONFIRM_ROUTE,
    WITHDRAW_PREVIEW_ROUTE,
};

#[tokio::test]
async fn federations_directory_renders_cards_and_disables_batch_recover_when_not_running() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    let resp = send_req(
        &app,
        Request::get(FEDERATIONS_VIEW_ROUTE)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Test Federation"));
    assert!(body.contains("tpl-connect-federation"));
    assert!(body.contains("tpl-batch-recover"));
    assert!(body.contains("Recover from File"));

    // When gateway is Syncing, Recover from File is disabled
    api.state.lock().expect("lock").gateway_info.gateway_state = "Syncing".to_owned();
    let resp = send_req(
        &app,
        Request::get(FEDERATIONS_VIEW_ROUTE)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    let body = body_string(resp).await;
    assert!(body.contains("Gateway must be in Running state"));
}

#[tokio::test]
async fn connect_federation_supports_htmx_redirect_and_json_batch_recovery() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;
    let fed_id = FederationId::dummy();

    // HTMX drawer submission -> HX-Redirect to /ui/federations/{id}?joined=1
    let resp = send_req(
        &app,
        post_form(
            CONNECT_FEDERATION_ROUTE,
            &cookie,
            "invite_code=fed11test&recover=true",
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("hx-redirect")
            .and_then(|v| v.to_str().ok()),
        Some(format!("/ui/federations/{fed_id}?joined=1").as_str())
    );

    // JSON batch recovery mode -> returns JSON success payload
    let resp = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(CONNECT_FEDERATION_ROUTE)
            .header(header::COOKIE, &cookie)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("invite_code=fed11test&recover=true"))
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body_string(resp).await).expect("json");
    assert_eq!(json["status"], "success");
    assert_eq!(
        json["federation_info"]["federation_name"],
        "Test Federation"
    );

    // Backend join error surfaces full cause in both JSON and HTMX
    api.state.lock().expect("lock").connect_fed_result =
        Some(Err("Federation has already been registered".to_owned()));

    let resp = send_req(
        &app,
        post_form(CONNECT_FEDERATION_ROUTE, &cookie, "invite_code=fed11dup"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("hx-trigger").is_some());
    let body = body_string(resp).await;
    assert!(body.contains("Federation has already been registered"));
    assert!(body.contains("fed11dup"), "invite code must be preserved");
}

#[tokio::test]
async fn federation_detail_workspace_renders_action_dock_sections_and_joined_reminder() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api);
    let cookie = login_cookie(&app).await;
    let fed_id = FederationId::dummy();

    let resp = send_req(
        &app,
        Request::get(format!("/ui/federations/{fed_id}?joined=1"))
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;

    assert!(body.contains("Successfully joined Test Federation"));
    assert!(body.contains("Export Invite Codes"));
    assert!(body.contains("hero-action-dock"));
    assert!(body.contains(&format!("tpl-fed-deposit-{fed_id}")));
    assert!(body.contains(&format!("tpl-fed-withdraw-{fed_id}")));
    assert!(body.contains(&format!("tpl-fed-spend-{fed_id}")));
    assert!(body.contains(&format!("tpl-fed-receive-{fed_id}")));
    assert!(body.contains("Routing &amp; Transaction Fees"));
    assert!(body.contains("data-fee-calc=\"true\""));
    assert!(body.contains("Incoming Payment Policy"));
    assert!(body.contains("role=\"switch\""));
    assert!(body.contains("Recent Federation Activity"));
    assert!(body.contains("Guardian-0"));
    assert!(body.contains("Ecash Note Denominations"));
    assert!(body.contains("denom-bar-fill"));
    assert!(body.contains("Danger Zone"));
    assert!(body.contains("Leave Federation"));
}

#[tokio::test]
async fn recent_activity_balance_and_notes_refresh_themselves() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;
    let fed_id = FederationId::dummy();
    let fragment_url = format!("/ui/federations/{fed_id}/activity");
    let get = |url: String| {
        Request::get(url)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req")
    };
    let refresh_attrs = format!(
        "hx-get=\"{fragment_url}\" hx-trigger=\"gw:toast from:body delay:500ms, every 5s\""
    );

    let page = body_string(send_req(&app, get(format!("/ui/federations/{fed_id}"))).await).await;
    assert!(page.contains(&refresh_attrs));
    assert!(page.contains("No recent activity yet"));
    assert!(page.contains("id=\"fed-notes-card\" class=\"card\">"));

    // A failed refresh must not stop later ones, nor replace the last known
    // balance and notes
    {
        let mut state = api.state.lock().expect("lock");
        state.payment_log_result = Err("log unavailable".to_owned());
        state.note_summary = Err("notes unavailable".to_owned());
    }
    let resp = send_req(&app, get(fragment_url.clone())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let failed = body_string(resp).await;
    assert!(failed.contains("log unavailable"));
    assert!(failed.contains(&refresh_attrs));
    assert!(!failed.contains("hx-swap-oob"));

    {
        let mut notes = TieredCounts::default();
        notes.inc(Amount::from_sats(64), 3);
        let mut state = api.state.lock().expect("lock");
        state.note_summary = Ok(notes);
        state.payment_log_result = Ok(PaymentLogResponse(vec![sample_log_entry(
            14,
            WithdrawRequest::KIND,
            1_735_689_500_000_000,
        )]));
    }
    let refreshed = body_string(send_req(&app, get(fragment_url)).await).await;
    assert!(refreshed.contains("Withdraw Request"));
    assert!(refreshed.contains(&refresh_attrs));
    assert!(!refreshed.contains("<html"), "only fragments are returned");
    assert!(refreshed.contains("id=\"fed-notes-card\" class=\"card\" hx-swap-oob=\"true\""));
    let balance = refreshed
        .split_once(&format!("id=\"fed-balance-{fed_id}\""))
        .expect("balance is refreshed")
        .1;
    assert!(balance.contains("hx-swap-oob=\"true\""));
    assert!(balance.contains("data-msats=\"192000\""));
}

#[tokio::test]
async fn fees_and_payment_policy_update_inline_with_oob_badges() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;
    let fed_id = FederationId::dummy();

    // Update fees
    let resp = send_req(
        &app,
        post_form(
            SET_FEES_ROUTE,
            &cookie,
            &format!(
                "federation_id={fed_id}&lightning_base=100&lightning_parts_per_million=500&transaction_base=10&transaction_parts_per_million=50"
            ),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()
            .get("hx-trigger")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("Fees updated"))
    );
    let last_fees = api
        .state
        .lock()
        .expect("lock")
        .last_set_fees
        .clone()
        .expect("fees recorded");
    assert_eq!(last_fees.lightning_base, Some(Amount::from_msats(100)));
    assert_eq!(last_fees.lightning_parts_per_million, Some(500));

    // Disable receives updates policy card + hero badge OOB + sidebar dot OOB
    let resp = send_req(
        &app,
        post_form(
            SET_PAYMENT_POLICY_ROUTE,
            &cookie,
            &format!("federation_id={fed_id}&receive_enabled=false"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Incoming payments are paused"));
    assert!(body.contains(&format!("id=\"fed-policy-badge-{fed_id}\"")));
    assert!(body.contains(&format!("id=\"sidebar-fed-dot-{fed_id}\"")));
    assert!(body.contains("hx-swap-oob=\"true\""));
}

#[tokio::test]
async fn deposit_and_two_step_withdraw_cover_standard_max_and_flat_walletv2() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;
    let fed_id = FederationId::dummy();
    let addr = Address::p2wsh(bitcoin::Script::new(), Network::Regtest).to_string();

    // Deposit address with QR SVG
    let resp = send_req(
        &app,
        post_form(
            DEPOSIT_ADDRESS_ROUTE,
            &cookie,
            &format!("federation_id={fed_id}"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains(&addr));
    assert!(body.contains("<svg"));

    // Withdraw preview (standard with fee rate, weight, mint_fees)
    let resp = send_req(
        &app,
        post_form(
            WITHDRAW_PREVIEW_ROUTE,
            &cookie,
            &format!("federation_id={fed_id}&amount=all&address={addr}"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("50000 sats (max)"));
    assert!(body.contains("2500 sats/kvB"));
    assert!(body.contains("680 weight units"));
    assert!(body.contains("~5000 msats"));
    assert!(body.contains("Confirm Withdrawal"));

    // Withdraw preview with flat_peg_out_fee (walletv2) omits fee rate & weight
    {
        let mut st = api.state.lock().expect("lock");
        if let Ok(prev) = &mut st.withdraw_preview_result {
            prev.flat_peg_out_fee = true;
        }
    }
    let resp = send_req(
        &app,
        post_form(
            WITHDRAW_PREVIEW_ROUTE,
            &cookie,
            &format!("federation_id={fed_id}&amount=50000&address={addr}"),
        ),
    )
    .await;
    let body = body_string(resp).await;
    assert!(!body.contains("sats/kvB"));
    assert!(!body.contains("weight units"));

    // Withdraw confirm broadcasts txid and emits OOB balance update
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
    assert!(body.contains("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"));
    assert!(body.contains(&format!("id=\"fed-balance-{fed_id}\"")));
    assert!(body.contains("hx-swap-oob=\"true\""));
}

#[tokio::test]
async fn spend_and_receive_ecash_handle_v1_and_v2_notes_and_leave_federation() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;
    let fed_id = FederationId::dummy();

    // Spend ecash (v1 OOBNotes with 4,096 msat note -> triggers overspend rounding
    // notice for 1,000 msat)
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
    assert!(body.contains("Denomination rounding"));
    assert!(body.contains(&format!("id=\"fed-balance-{fed_id}\"")));

    // Receive ecash (v1 OOBNotes)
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
    assert!(
        resp.headers()
            .get("hx-trigger-after-swap")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("gw:close-drawer"))
    );
    let body = body_string(resp).await;
    assert!(body.contains("Ecash received successfully"));
    assert!(body.contains(&format!("id=\"fed-balance-{fed_id}\"")));

    // The drawer stays open to show that the balance could not be refreshed
    let balances = std::mem::replace(
        &mut api.state.lock().expect("lock").balances,
        Err("backend unreachable".to_owned()),
    );
    let resp = send_req(
        &app,
        post_form(
            RECEIVE_ECASH_ROUTE,
            &cookie,
            &format!("federation_id={fed_id}&notes={v1_notes}"),
        ),
    )
    .await;
    assert!(resp.headers().get("hx-trigger-after-swap").is_none());
    let body = body_string(resp).await;
    assert!(body.contains("Balance display could not refresh"));
    api.state.lock().expect("lock").balances = balances;

    // Receive ecash (v2 ECash)
    let v2_notes = base32::encode_prefixed(
        FEDIMINT_PREFIX,
        &fedimint_mintv2_client::ECash::new(fed_id, Vec::new()),
    );
    let resp = send_req(
        &app,
        post_form(
            RECEIVE_ECASH_ROUTE,
            &cookie,
            &format!("federation_id={fed_id}&notes={v2_notes}"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Ecash received successfully"));

    // Leave federation redirects with export reminder
    let resp = send_req(
        &app,
        post_form(&format!("/ui/federations/{fed_id}/leave"), &cookie, ""),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let redirect = resp
        .headers()
        .get("hx-redirect")
        .and_then(|v| v.to_str().ok())
        .expect("hx-redirect");
    assert!(redirect.starts_with("/ui/federations?left="));
}
