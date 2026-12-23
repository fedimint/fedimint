use fedimint_core::core::ModuleKind;
use fedimint_eventlog::{EventKind, PersistedLogEntry};

use super::{
    ConnectPeerRequest, EventFilter, GatewayBalances, NodeAddress, SendOnchainOutcome,
    SendOnchainRequest,
};

const NODE_PUBKEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

#[test]
fn node_address_defaults_lightning_port() {
    let node_address: NodeAddress = format!("{NODE_PUBKEY}@example.com")
        .parse()
        .expect("valid node address");

    assert_eq!(node_address.host_with_port(), "example.com:9735");
    assert_eq!(
        node_address.to_string(),
        format!("{NODE_PUBKEY}@example.com")
    );
}

#[test]
fn node_address_keeps_explicit_non_default_port() {
    let node_address: NodeAddress = format!("{NODE_PUBKEY}@example.com:9736")
        .parse()
        .expect("valid node address");

    assert_eq!(node_address.host_with_port(), "example.com:9736");
    assert_eq!(
        node_address.to_string(),
        format!("{NODE_PUBKEY}@example.com:9736")
    );
}

#[test]
fn node_address_handles_bracketed_ipv6_address() {
    let node_address: NodeAddress = format!("{NODE_PUBKEY}@[::1]")
        .parse()
        .expect("valid node address");

    assert_eq!(
        node_address.host_with_port(),
        "[0000:0000:0000:0000:0000:0000:0000:0001]:9735"
    );
    assert_eq!(
        node_address.to_string(),
        format!("{NODE_PUBKEY}@[0000:0000:0000:0000:0000:0000:0000:0001]")
    );

    let node_address: NodeAddress = format!("{NODE_PUBKEY}@[::1]:9736")
        .parse()
        .expect("valid node address");

    assert_eq!(
        node_address.host_with_port(),
        "[0000:0000:0000:0000:0000:0000:0000:0001]:9736"
    );
    assert_eq!(
        node_address.to_string(),
        format!("{NODE_PUBKEY}@[0000:0000:0000:0000:0000:0000:0000:0001]:9736")
    );
}

#[test]
fn node_address_serde_uses_display_format() {
    let request = ConnectPeerRequest {
        node_address: format!("{NODE_PUBKEY}@127.0.0.1:9735")
            .parse()
            .expect("valid node address"),
    };

    let json = serde_json::to_string(&request).expect("can serialize request");
    assert_eq!(
        json,
        format!(r#"{{"node_address":"{NODE_PUBKEY}@127.0.0.1"}}"#)
    );

    let request: ConnectPeerRequest = serde_json::from_str(&json).expect("can deserialize request");
    assert_eq!(request.node_address.host_with_port(), "127.0.0.1:9735");
}

#[test]
fn gateway_balances_spendable_onchain_is_optional() {
    let older: GatewayBalances = serde_json::from_value(serde_json::json!({
        "onchain_balance_sats": 100_000,
        "lightning_balance_msats": 0,
        "ecash_balances": [],
        "inbound_lightning_liquidity_msats": 0,
    }))
    .expect("balances without the spendable field");
    assert_eq!(older.spendable_onchain_balance_sats, None);

    let current: GatewayBalances = serde_json::from_value(serde_json::json!({
        "onchain_balance_sats": 100_000,
        "spendable_onchain_balance_sats": 40_000,
        "lightning_balance_msats": 0,
        "ecash_balances": [],
        "inbound_lightning_liquidity_msats": 0,
    }))
    .expect("balances with the spendable field");
    assert_eq!(current.spendable_onchain_balance_sats, Some(40_000));
}

#[test]
fn event_filters_are_written_as_kind_or_module_and_kind() {
    let any_module: EventFilter = "payment-send".parse().expect("valid filter");
    assert_eq!(
        any_module,
        EventFilter::from(EventKind::from("payment-send"))
    );

    let walletv2: EventFilter = "walletv2/payment-send".parse().expect("valid filter");
    assert_eq!(
        walletv2,
        EventFilter {
            module: Some(ModuleKind::from_static_str("walletv2")),
            kind: EventKind::from("payment-send"),
        }
    );

    // JSON uses the same text, so an API caller can keep sending plain kinds
    for filter in [any_module, walletv2] {
        let json = serde_json::to_value(&filter).expect("serializes");
        assert_eq!(json, serde_json::Value::String(filter.to_string()));
        assert_eq!(
            serde_json::from_value::<EventFilter>(json).expect("deserializes"),
            filter
        );
    }

    for invalid in ["", "walletv2/", "/payment-send"] {
        assert!(invalid.parse::<EventFilter>().is_err(), "{invalid:?}");
    }
}

#[test]
fn event_filters_match_on_the_module_only_if_they_name_one() {
    let entry = |module: Option<&str>| -> PersistedLogEntry {
        serde_json::from_value(serde_json::json!({
            "id": 1,
            "kind": "payment-send",
            "module": module.map(|kind| serde_json::json!({ "kind": kind, "id": 4 })),
            "ts_usecs": 0,
            "payload": {}
        }))
        .expect("valid log entry")
    };
    let filter = |text: &str| text.parse::<EventFilter>().expect("valid filter");

    assert!(filter("payment-send").matches(&entry(Some("mintv2"))));
    assert!(filter("payment-send").matches(&entry(None)));
    assert!(filter("mintv2/payment-send").matches(&entry(Some("mintv2"))));
    assert!(!filter("walletv2/payment-send").matches(&entry(Some("mintv2"))));
    assert!(!filter("walletv2/payment-send").matches(&entry(None)));
    assert!(!filter("payment-receive").matches(&entry(Some("mintv2"))));
}

#[test]
fn onchain_send_outcomes_keep_the_bare_txid_for_older_peers() {
    let txid = "ab".repeat(32);

    // What gateways answered before refusals were reported
    let sent: SendOnchainOutcome =
        serde_json::from_value(serde_json::json!(txid)).expect("a bare txid decodes");
    assert_eq!(
        sent,
        SendOnchainOutcome::Sent(txid.parse().expect("valid txid"))
    );
    assert_eq!(serde_json::to_value(&sent).expect("serializes"), txid);

    let refused = SendOnchainOutcome::Refused {
        refused: "insufficient funds".to_owned(),
    };
    let json = serde_json::to_value(&refused).expect("serializes");
    assert_eq!(json, serde_json::json!({ "refused": "insufficient funds" }));
    assert_eq!(
        serde_json::from_value::<SendOnchainOutcome>(json).expect("deserializes"),
        refused
    );

    // An answer that says both proves neither
    serde_json::from_value::<SendOnchainOutcome>(serde_json::json!({
        "txid": txid,
        "refused": "insufficient funds"
    }))
    .expect_err("a contradictory answer is no refusal");
}

#[test]
fn onchain_send_requests_do_not_ask_for_refusals_by_default() {
    let request: SendOnchainRequest = serde_json::from_value(serde_json::json!({
        "address": "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
        "amount": 1000,
        "fee_rate_sats_per_vbyte": 1
    }))
    .expect("requests from older clients decode");
    assert!(!request.report_refusal);
}
