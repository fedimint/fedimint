use std::str::FromStr as _;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use bitcoin::hashes::{Hash as _, sha256};
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Address, Network, OutPoint, Txid};
use fedimint_core::{Amount, BitcoinAmountOrAll};
use fedimint_gateway_common::{
    ChannelInfo, ListTransactionsResponse, PaymentDetails, PaymentDirection, PaymentKind,
    PaymentStatus, PendingOpen,
};

use super::{
    MockGatewayApi, body_string, login_cookie, post_form, sample_bolt11_invoice,
    sample_bolt12_offer, send_req, test_app,
};
use crate::{
    CHANNEL_FRAGMENT_ROUTE, CLOSE_CHANNEL_ROUTE, CONNECT_PEER_ROUTE, CREATE_RECEIVE_INVOICE_ROUTE,
    DETECT_PAYMENT_TYPE_ROUTE, LIGHTNING_CHANNELS_VIEW_ROUTE, LIGHTNING_NODE_VIEW_ROUTE,
    LIGHTNING_PAYMENTS_VIEW_ROUTE, LIGHTNING_TXS_VIEW_ROUTE, LIGHTNING_WALLET_VIEW_ROUTE,
    LN_ONCHAIN_ADDRESS_ROUTE, OPEN_CHANNEL_ROUTE, PAY_UNIFIED_ROUTE, SEND_ONCHAIN_ROUTE,
    SET_CHANNEL_FEES_ROUTE, TRANSACTIONS_FRAGMENT_ROUTE, WALLET_FRAGMENT_ROUTE,
};

#[tokio::test]
async fn node_and_peers_renders_ldk_and_lnd_details_including_new_lnd_params() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    // 1. LDK mode
    let req = Request::get(LIGHTNING_NODE_VIEW_ROUTE)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Internal LDK"));
    assert!(body.contains("9735"));
    assert!(body.contains("test-ldk-node"));

    // 2. Switch to LND mode and verify newly surfaced time_pref + timeout
    api.set_lnd_mode();
    let req = Request::get(LIGHTNING_NODE_VIEW_ROUTE)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("External LND"));
    assert!(body.contains("https://127.0.0.1:10009"));
    assert!(body.contains("/etc/lnd/tls.cert"));
    assert!(body.contains("/etc/lnd/admin.macaroon"));
    assert!(body.contains("0.75"));
    assert!(body.contains("240s"));

    // 3. Connect peer succeeds
    let pubkey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let resp = send_req(
        &app,
        post_form(
            CONNECT_PEER_ROUTE,
            &cookie,
            &format!("node_address={pubkey}@127.0.0.1:9735"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Peer connected"));
    assert!(api.state.lock().expect("lock").last_connect_peer.is_some());
}

#[tokio::test]
async fn channels_multi_channel_same_peer_has_unique_ids_and_actions_work() {
    let api = MockGatewayApi::new(true);
    let peer_pk =
        PublicKey::from_str("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .expect("pubkey");
    let txid1 = Txid::from_str("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")
        .expect("txid1");
    let txid2 = Txid::from_str("0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098")
        .expect("txid2");
    let op1 = OutPoint::new(txid1, 0);
    let op2 = OutPoint::new(txid2, 1);

    // Two distinct channels with the exact same peer public key
    api.state.lock().expect("lock").channels = Ok(vec![
        ChannelInfo {
            remote_pubkey: peer_pk,
            channel_size_sats: 1_000_000,
            outbound_liquidity_sats: 600_000,
            inbound_liquidity_sats: 400_000,
            is_active: true,
            funding_outpoint: Some(op1),
            remote_node_alias: Some("PeerAlpha".to_owned()),
            remote_address: Some("10.0.0.1:9735".to_owned()),
            base_fee_msat: Some(1_000),
            parts_per_million: Some(250),
            pending_open: None,
        },
        ChannelInfo {
            remote_pubkey: peer_pk,
            channel_size_sats: 2_000_000,
            outbound_liquidity_sats: 500_000,
            inbound_liquidity_sats: 1_500_000,
            is_active: false,
            funding_outpoint: Some(op2),
            remote_node_alias: Some("PeerAlpha".to_owned()),
            remote_address: Some("10.0.0.1:9735".to_owned()),
            base_fee_msat: Some(2_000),
            parts_per_million: Some(500),
            pending_open: None,
        },
    ]);

    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    let req = Request::get(LIGHTNING_CHANNELS_VIEW_ROUTE)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("PeerAlpha"));
    assert!(body.contains("tpl-connect-peer"));
    // Assert unique template & close-checkbox IDs for both rows with the same peer
    let op1_sanitized = format!("{txid1}-0");
    let op2_sanitized = format!("{txid2}-1");
    assert!(body.contains(&format!("id=\"tpl-ch-close-0-{op1_sanitized}\"")));
    assert!(body.contains(&format!("id=\"tpl-ch-close-1-{op2_sanitized}\"")));
    assert!(body.contains(&format!("id=\"tpl-ch-fees-0-{op1_sanitized}\"")));
    assert!(body.contains(&format!("id=\"tpl-ch-fees-1-{op2_sanitized}\"")));
    assert!(body.contains(&format!("id=\"close-force-0-{op1_sanitized}\"")));
    assert!(body.contains(&format!("id=\"close-force-1-{op2_sanitized}\"")));

    // Open channel (LDK)
    let resp = send_req(
        &app,
        post_form(
            OPEN_CHANNEL_ROUTE,
            &cookie,
            &format!(
                "pubkey={peer_pk}&host=10.0.0.1:9735&channel_size_sats=500000&base_fee_msat=500&parts_per_million=100"
            ),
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
    assert!(body.contains("Channel open initiated"));
    assert!(body.contains(&txid1.to_string()));
    let opened = api
        .state
        .lock()
        .expect("lock")
        .last_open_channel
        .clone()
        .expect("open_channel recorded");
    assert_eq!(opened.channel_size_sats, 500_000);
    assert_eq!(opened.base_fee_msat, Some(500));
    assert_eq!(opened.parts_per_million, Some(100));

    // Edit channel routing fees
    let resp = send_req(
        &app,
        post_form(
            SET_CHANNEL_FEES_ROUTE,
            &cookie,
            &format!("funding_outpoint={op1}&base_fee_msat=1234&parts_per_million=567"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    // Closing the drawer before the swap would drop the refreshed table.
    assert!(resp.headers().get("hx-trigger").is_none());
    assert!(resp.headers().get("hx-trigger-after-swap").is_some());
    let body = body_string(resp).await;
    assert!(body.contains("Routing fees updated"));
    let fees = api
        .state
        .lock()
        .expect("lock")
        .last_set_channel_fees
        .clone()
        .expect("fees recorded");
    assert_eq!(fees.funding_outpoint, op1);
    assert_eq!(fees.base_fee_msat, 1234);
    assert_eq!(fees.parts_per_million, 567);

    // Close channel on LDK (no sats_per_vbyte needed)
    let resp = send_req(
        &app,
        post_form(CLOSE_CHANNEL_ROUTE, &cookie, &format!("pubkey={peer_pk}")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Initiated close for 1 channel(s)."));

    // Close channel on LND: force close succeeds without sats_per_vbyte
    api.set_lnd_mode();
    let resp = send_req(
        &app,
        post_form(
            CLOSE_CHANNEL_ROUTE,
            &cookie,
            &format!("pubkey={peer_pk}&force=true"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Initiated force-close for 1 channel(s)."));
    let close_req = api
        .state
        .lock()
        .expect("lock")
        .last_close_channel
        .clone()
        .expect("close recorded");
    assert!(close_req.force);
    assert_eq!(close_req.sats_per_vbyte, None);
}

#[tokio::test]
async fn payments_detect_send_receive_and_post_payment_balance_ordering() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    let bolt11 = sample_bolt11_invoice(Some(75_000), "coffee payment").to_string();
    let bolt12_fixed = sample_bolt12_offer(Some(25_000), "fixed offer");
    let bolt12_var = sample_bolt12_offer(None, "variable offer");

    // 1. Payments page renders balances
    let req = Request::get(LIGHTNING_PAYMENTS_VIEW_ROUTE)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("500,000 sats"));
    assert!(body.contains("750,000 sats"));
    assert!(body.contains("Recent Lightning Payments (7d)"));
    assert!(body.contains("data-paste-target=\"payment_string\""));

    // 2. Detect BOLT11
    let resp = send_req(
        &app,
        post_form(
            DETECT_PAYMENT_TYPE_ROUTE,
            &cookie,
            &format!("payment_string={bolt11}"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Decoded BOLT11 Invoice"));
    assert!(body.contains("coffee payment"));
    assert!(body.contains("data-send-submit-disabled=\"false\""));

    // 3. Detect fixed-amount and variable-amount BOLT12 on LDK
    let resp = send_req(
        &app,
        post_form(
            DETECT_PAYMENT_TYPE_ROUTE,
            &cookie,
            &format!("payment_string={bolt12_fixed}"),
        ),
    )
    .await;
    let body = body_string(resp).await;
    assert!(body.contains("Decoded BOLT12 Offer"));
    assert!(body.contains("value=\"25000\""));
    assert!(body.contains("readonly"));

    let resp = send_req(
        &app,
        post_form(
            DETECT_PAYMENT_TYPE_ROUTE,
            &cookie,
            &format!("payment_string={bolt12_var}"),
        ),
    )
    .await;
    let body = body_string(resp).await;
    assert!(body.contains("Decoded BOLT12 Offer"));
    assert!(body.contains("(required)"));

    // 4. Pay BOLT11 and assert get_balances happens STRICTLY AFTER pay_invoice
    api.state.lock().expect("lock").calls.clear();
    let resp = send_req(
        &app,
        post_form(
            PAY_UNIFIED_ROUTE,
            &cookie,
            &format!("payment_string={bolt11}"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("BOLT11 Invoice Paid"));
    let calls = api.state.lock().expect("lock").calls.clone();
    assert_eq!(calls, vec!["pay_invoice", "get_balances"]);

    // 5. Pay variable-amount BOLT12 on LDK and assert ordering
    api.state.lock().expect("lock").calls.clear();
    let resp = send_req(
        &app,
        post_form(
            PAY_UNIFIED_ROUTE,
            &cookie,
            &format!("payment_string={bolt12_var}&amount_msats=12000&payer_note=thanks"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("BOLT12 Offer Paid"));
    let calls = api.state.lock().expect("lock").calls.clone();
    assert_eq!(calls, vec!["pay_offer", "get_balances"]);
    let paid_offer = api
        .state
        .lock()
        .expect("lock")
        .last_pay_offer
        .clone()
        .expect("pay_offer recorded");
    assert_eq!(paid_offer.amount, Some(Amount::from_msats(12_000)));
    assert_eq!(paid_offer.payer_note.as_deref(), Some("thanks"));

    // 6. Receive dual BOLT11 + BOLT12 on LDK
    let resp = send_req(
        &app,
        post_form(
            CREATE_RECEIVE_INVOICE_ROUTE,
            &cookie,
            "amount_msats=50000&description=test+receive",
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("BOLT11 Invoice"));
    assert!(body.contains("BOLT12 Offer"));
    assert!(body.contains("<svg"));

    // 7. LND blocks BOLT12 detect/send and requires amount on receive
    api.set_lnd_mode();
    let resp = send_req(
        &app,
        post_form(
            DETECT_PAYMENT_TYPE_ROUTE,
            &cookie,
            &format!("payment_string={bolt12_fixed}"),
        ),
    )
    .await;
    let body = body_string(resp).await;
    assert!(body.contains("BOLT12 offers are not supported with external LND"));
    assert!(body.contains("data-send-submit-disabled=\"true\""));

    api.state.lock().expect("lock").calls.clear();
    let resp = send_req(
        &app,
        post_form(
            PAY_UNIFIED_ROUTE,
            &cookie,
            &format!("payment_string={bolt12_fixed}"),
        ),
    )
    .await;
    let body = body_string(resp).await;
    assert!(body.contains("BOLT12 not supported on LND"));
    assert!(
        !api.state
            .lock()
            .expect("lock")
            .calls
            .contains(&"pay_offer".to_owned())
    );

    let resp = send_req(
        &app,
        post_form(CREATE_RECEIVE_INVOICE_ROUTE, &cookie, "amount_msats="),
    )
    .await;
    let body = body_string(resp).await;
    assert!(body.contains("Amount is required when using external LND"));
}

#[tokio::test]
async fn onchain_wallet_surfaces_spendable_balance_and_send_receive() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    // 1. Wallet page shows Total (1,000,000 sats) + Spendable (850,000 sats) +
    //    reserve pill
    let req = Request::get(LIGHTNING_WALLET_VIEW_ROUTE)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("1,000,000 sats"));
    assert!(body.contains("850,000 sats"));
    assert!(body.contains("Reserve / Unconfirmed"));
    assert!(body.contains("tpl-wallet-send"));
    assert!(body.contains("tpl-wallet-receive"));
    assert!(body.contains("Recent On-Chain Activity (30d)"));

    // 2. Receive on-chain address + QR
    let req = Request::get(LN_ONCHAIN_ADDRESS_ROUTE)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("On-Chain Deposit Address"));
    assert!(body.contains("<svg"));

    // 3. Send on-chain ("all")
    let dest = Address::p2wsh(bitcoin::Script::new(), Network::Regtest).to_string();
    let resp = send_req(
        &app,
        post_form(
            SEND_ONCHAIN_ROUTE,
            &cookie,
            &format!("address={dest}&amount=all&fee_rate_sats_per_vbyte=5"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("On-Chain Transaction Broadcast"));
    let sent = api
        .state
        .lock()
        .expect("lock")
        .last_send_onchain
        .clone()
        .expect("send_onchain recorded");
    assert_eq!(sent.amount, BitcoinAmountOrAll::All);
    assert_eq!(sent.fee_rate_sats_per_vbyte, 5);
}

#[tokio::test]
async fn transactions_workspace_presets_and_custom_utc_range() {
    let api = MockGatewayApi::new(true);
    let hash = sha256::Hash::hash(b"tx-payment-hash");
    api.state.lock().expect("lock").transactions_result = Ok(ListTransactionsResponse {
        transactions: vec![
            PaymentDetails {
                payment_hash: Some(hash),
                preimage: Some("ef".repeat(32)),
                payment_kind: PaymentKind::Bolt11,
                amount: Amount::from_sats(42_000),
                direction: PaymentDirection::Outbound,
                status: PaymentStatus::Succeeded,
                timestamp_secs: 1_735_689_600, // 2025-01-01 00:00:00 UTC
                txid: None,
            },
            PaymentDetails {
                payment_hash: None,
                preimage: None,
                payment_kind: PaymentKind::Onchain,
                amount: Amount::from_sats(100_000),
                direction: PaymentDirection::Inbound,
                status: PaymentStatus::Pending,
                timestamp_secs: 1_735_776_000, // 2025-01-02 00:00:00 UTC
                txid: None,
            },
        ],
    });

    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    // 1. Initial page load renders both transactions
    let req = Request::get(LIGHTNING_TXS_VIEW_ROUTE)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("BOLT11"));
    assert!(body.contains("On-Chain"));
    assert!(body.contains("42,000 sats"));
    assert!(body.contains("2025-01-01 00:00:00 UTC"));

    // 2. Quick preset 7d
    let req = Request::get(format!("{TRANSACTIONS_FRAGMENT_ROUTE}?preset=7d"))
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let payload = api
        .state
        .lock()
        .expect("lock")
        .last_transactions_payload
        .clone()
        .expect("tx query recorded");
    assert_eq!(payload.end_secs - payload.start_secs, 7 * 86_400);

    // 3. Custom UTC range
    let req = Request::get(format!(
        "{TRANSACTIONS_FRAGMENT_ROUTE}?start_secs=2025-01-01T00:00:00&end_secs=2025-01-02T00:00:00"
    ))
    .header(header::COOKIE, &cookie)
    .body(Body::empty())
    .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let payload = api
        .state
        .lock()
        .expect("lock")
        .last_transactions_payload
        .clone()
        .expect("tx query recorded");
    assert_eq!(payload.start_secs, 1_735_689_600);
    assert_eq!(payload.end_secs, 1_735_776_000);

    // 4. Inverted range renders warning
    let req = Request::get(format!(
        "{TRANSACTIONS_FRAGMENT_ROUTE}?start_secs=2025-01-03T00:00:00&end_secs=2025-01-01T00:00:00"
    ))
    .header(header::COOKIE, &cookie)
    .body(Body::empty())
    .expect("req");
    let resp = send_req(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Invalid date range"));
}

#[tokio::test]
async fn channels_show_opening_channels_and_poll_until_open() {
    let api = MockGatewayApi::new(true);
    let remote_pubkey =
        PublicKey::from_str("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .expect("pubkey");
    let txid = Txid::from_str("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")
        .expect("txid");
    let open = ChannelInfo {
        remote_pubkey,
        channel_size_sats: 1_000_000,
        outbound_liquidity_sats: 600_000,
        inbound_liquidity_sats: 400_000,
        is_active: true,
        funding_outpoint: Some(OutPoint::new(txid, 0)),
        remote_node_alias: None,
        remote_address: None,
        base_fee_msat: None,
        parts_per_million: None,
        pending_open: None,
    };
    let opening = |vout, confirmations, confirmations_required| ChannelInfo {
        outbound_liquidity_sats: 77_000,
        is_active: false,
        funding_outpoint: Some(OutPoint::new(txid, vout)),
        pending_open: Some(PendingOpen {
            confirmations,
            confirmations_required,
        }),
        ..open.clone()
    };
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;
    let fragment = async |channels: Vec<ChannelInfo>| {
        api.state.lock().expect("lock").channels = Ok(channels);
        let req = Request::get(CHANNEL_FRAGMENT_ROUTE)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req");
        body_string(send_req(&app, req).await).await
    };

    let body = fragment(vec![
        open.clone(),
        opening(1, Some(1), Some(3)),
        opening(2, None, None),
    ])
    .await;
    assert!(body.contains("1 active · 0 inactive · 2 opening"));
    assert!(body.contains("1 of 3 confirmations"));
    assert!(body.contains("Awaiting confirmations"));
    assert!(body.contains("every 5s"));
    // Only the open channel counts towards the totals and can be managed.
    assert!(body.contains("data-msats=\"600000000\""));
    assert!(!body.contains("data-msats=\"754000000\""));
    assert_eq!(body.matches("Edit channel routing fees").count(), 1);
    assert_eq!(body.matches("title=\"Close channels with").count(), 1);

    let body = fragment(vec![open.clone()]).await;
    assert!(!body.contains("opening"));
    assert!(!body.contains("every 5s"));
}

#[tokio::test]
async fn onchain_send_refreshes_recent_activity_newest_first() {
    let api = MockGatewayApi::new(true);
    let txid = Txid::from_str("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")
        .expect("txid");
    let onchain = |sats, timestamp_secs, txid| PaymentDetails {
        payment_hash: None,
        preimage: None,
        payment_kind: PaymentKind::Onchain,
        amount: Amount::from_sats(sats),
        direction: PaymentDirection::Outbound,
        status: PaymentStatus::Pending,
        timestamp_secs,
        txid,
    };
    // Backends may list the newest transaction last, beyond the card's limit.
    let mut transactions: Vec<_> = (1..=20).map(|i| onchain(1_000 + i, i, None)).collect();
    transactions.push(onchain(77_777, 1_000, Some(txid)));
    api.state.lock().expect("lock").transactions_result =
        Ok(ListTransactionsResponse { transactions });
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    let before = fedimint_core::time::duration_since_epoch().as_secs();
    let dest = Address::p2wsh(bitcoin::Script::new(), Network::Regtest).to_string();
    let resp = send_req(
        &app,
        post_form(
            SEND_ONCHAIN_ROUTE,
            &cookie,
            &format!("address={dest}&amount=77777&fee_rate_sats_per_vbyte=5"),
        ),
    )
    .await;
    let body = body_string(resp).await;
    assert!(body.contains("77,777 sats"));
    assert!(body.contains(&txid.to_string()));
    assert!(!body.contains("1,001 sats"));

    // The exclusive end of the range must cover a payment made just now.
    let payload = api
        .state
        .lock()
        .expect("lock")
        .last_transactions_payload
        .clone()
        .expect("transactions were listed");
    assert!(before < payload.end_secs);
}

#[tokio::test]
async fn onchain_send_form_does_not_suggest_fee_rates() {
    let api = MockGatewayApi::new(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;
    let req = Request::get(LIGHTNING_WALLET_VIEW_ROUTE)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("req");
    let body = body_string(send_req(&app, req).await).await;
    assert!(body.contains("id=\"onchain-feerate\""));
    assert!(!body.contains("data-fill-target=\"onchain-feerate\""));
}

#[tokio::test]
async fn onchain_wallet_polls_until_transactions_confirm() {
    let api = MockGatewayApi::new(true);
    let txid = Txid::from_str("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")
        .expect("txid");
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;
    let fragment = async |query: &str, status: Option<PaymentStatus>| {
        let transactions = status
            .map(|status| PaymentDetails {
                payment_hash: None,
                preimage: None,
                payment_kind: PaymentKind::Onchain,
                amount: Amount::from_sats(77_777),
                direction: PaymentDirection::Outbound,
                status,
                timestamp_secs: 1_000,
                txid: Some(txid),
            })
            .into_iter()
            .collect();
        api.state.lock().expect("lock").transactions_result =
            Ok(ListTransactionsResponse { transactions });
        let req = Request::get(format!("{WALLET_FRAGMENT_ROUTE}{query}"))
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req");
        let resp = send_req(&app, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        body_string(resp).await
    };

    assert!(!fragment("", None).await.contains("every 5s"));
    let pending = fragment("", Some(PaymentStatus::Pending)).await;
    assert!(pending.contains("every 5s"));
    let succeeded = fragment("", Some(PaymentStatus::Succeeded)).await;
    assert!(!succeeded.contains("every 5s"));

    // A sent transaction keeps its receipt, and is polled for until it is
    // listed and confirmed.
    let receipt = format!("?receipt_txid={txid}");
    let unlisted = fragment(&receipt, None).await;
    assert!(unlisted.contains("On-Chain Transaction Broadcast"));
    assert!(unlisted.contains(&format!("hx-get=\"{WALLET_FRAGMENT_ROUTE}{receipt}\"")));
    let confirmed = fragment(&receipt, Some(PaymentStatus::Succeeded)).await;
    assert!(confirmed.contains("On-Chain Transaction Broadcast"));
    assert!(!confirmed.contains("every 5s"));
}
