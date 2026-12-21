use std::str::FromStr;

use bitcoin::OutPoint;
use fedimint_core::secp256k1::PublicKey;
use fedimint_gateway_common::{ChannelInfo, PendingOpen};

use super::channels_fragment_markup;
use crate::{CLOSE_CHANNEL_ROUTE, SET_CHANNEL_FEES_ROUTE};

const PEER: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const TXID: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

fn channel(funding_vout: u32, pending_open: Option<PendingOpen>) -> ChannelInfo {
    ChannelInfo {
        remote_pubkey: PublicKey::from_str(PEER).expect("valid public key"),
        channel_size_sats: 1_000_000,
        outbound_liquidity_sats: 500_000,
        inbound_liquidity_sats: 500_000,
        is_active: pending_open.is_none(),
        funding_outpoint: Some(
            OutPoint::from_str(&format!("{TXID}:{funding_vout}")).expect("valid outpoint"),
        ),
        remote_node_alias: None,
        remote_address: None,
        base_fee_msat: None,
        parts_per_million: None,
        pending_open,
    }
}

/// Closing addresses the peer, and LND only closes its established channels,
/// so a Close on the opening row would close the other channel instead.
#[test]
fn opening_channel_offers_no_close_when_the_peer_has_another_channel() {
    let opening = PendingOpen {
        confirmations: None,
        confirmations_required: None,
    };
    let markup = channels_fragment_markup::<String>(
        Ok(vec![channel(0, None), channel(1, Some(opening))]),
        None,
        None,
        true,
    )
    .into_string();

    let established = channel_row(&markup, 0);
    let opening = channel_row(&markup, 1);
    assert!(established.contains(r##"data-bs-target="#close-form-"##));
    assert!(!opening.contains(r##"data-bs-target="#close-form-"##));
    // Only the established channel's close form exists, so the form the button
    // opens belongs to it.
    assert_eq!(
        markup
            .matches(&format!("hx-post=\"{CLOSE_CHANNEL_ROUTE}\""))
            .count(),
        1
    );

    // Setting fees, like closing, only reaches established channels
    assert!(established.contains(r#"title="Edit routing fees""#));
    assert!(!opening.contains(r#"title="Edit routing fees""#));
    assert_eq!(markup.matches(SET_CHANNEL_FEES_ROUTE).count(), 1);
}

#[test]
fn opening_channels_do_not_count_towards_the_liquidity_totals() {
    let opening = PendingOpen {
        confirmations: None,
        confirmations_required: None,
    };
    let markup = channels_fragment_markup::<String>(
        Ok(vec![channel(0, None), channel(1, Some(opening))]),
        None,
        None,
        true,
    )
    .into_string();

    // Each channel has 500,000 sats on either side, and only one is open
    assert!(
        markup.contains("Total Outbound:</strong>0.00500000 BTC"),
        "{markup}"
    );
    assert!(
        markup.contains("Total Inbound:</strong>0.00500000 BTC"),
        "{markup}"
    );
}

/// The markup of the main row of the channel with funding output `vout`.
fn channel_row(markup: &str, vout: u32) -> &str {
    let copies_outpoint = format!("writeText('{TXID}:{vout}')");
    markup
        .split("<tr")
        .find(|row| row.contains(&copies_outpoint))
        .expect("channel row is rendered")
}
