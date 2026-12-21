use std::str::FromStr;

use bitcoin::OutPoint;
use fedimint_core::secp256k1::PublicKey;
use fedimint_gateway_common::{ChannelInfo, PendingOpen};

use super::channels_fragment_markup;
use crate::CLOSE_CHANNEL_ROUTE;

const PEER: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn channel(funding_vout: u32, pending_open: Option<PendingOpen>) -> ChannelInfo {
    ChannelInfo {
        remote_pubkey: PublicKey::from_str(PEER).expect("valid public key"),
        channel_size_sats: 1_000_000,
        outbound_liquidity_sats: 500_000,
        inbound_liquidity_sats: 500_000,
        is_active: pending_open.is_none(),
        funding_outpoint: Some(
            OutPoint::from_str(&format!(
                "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b:{funding_vout}"
            ))
            .expect("valid outpoint"),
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

    assert_eq!(
        markup
            .matches(&format!("hx-post=\"{CLOSE_CHANNEL_ROUTE}\""))
            .count(),
        1,
        "only the established channel can be closed"
    );
    assert_eq!(
        markup.matches(r##"data-bs-target="#close-form-"##).count(),
        1
    );
}
