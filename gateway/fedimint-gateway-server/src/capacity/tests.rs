use std::sync::atomic::{AtomicUsize, Ordering};

use fedimint_core::Amount;
use fedimint_gateway_common::ChannelInfo;

use super::{RoutableCapacity, RoutableCapacityCache, round_down};

fn channel(inbound_sats: u64, outbound_sats: u64, is_active: bool) -> ChannelInfo {
    ChannelInfo {
        remote_pubkey: "02eec7245d6b7d2ccb30380bfbe2a3648cd7a942653f5aa340edcea1f283686619"
            .parse()
            .expect("A valid public key"),
        channel_size_sats: inbound_sats + outbound_sats,
        outbound_liquidity_sats: outbound_sats,
        inbound_liquidity_sats: inbound_sats,
        is_active,
        funding_outpoint: None,
        remote_node_alias: None,
        remote_address: None,
        base_fee_msat: None,
        parts_per_million: None,
    }
}

#[test]
fn rounding_keeps_two_significant_digits_and_never_rounds_up() {
    assert_eq!(round_down(0), 0);
    assert_eq!(round_down(9), 9);
    assert_eq!(round_down(99), 99);
    assert_eq!(round_down(100), 100);
    assert_eq!(round_down(123), 120);
    assert_eq!(round_down(999), 990);
    assert_eq!(round_down(5_000_000), 5_000_000);
    assert_eq!(round_down(4_999_999), 4_900_000);
    assert_eq!(round_down(u64::MAX), 18_000_000_000_000_000_000);
}

#[test]
fn capacity_sums_active_channels_only() {
    let capacity = RoutableCapacity::from_channels(&[
        channel(1_000, 200, true),
        channel(500, 300, true),
        channel(9_000_000, 9_000_000, false),
    ]);

    assert_eq!(capacity.max_receivable, Amount::from_sats(1_500));
    assert_eq!(capacity.max_sendable, Amount::from_sats(500));
}

#[test]
fn capacity_without_usable_channels_is_zero() {
    let capacity = RoutableCapacity::from_channels(&[channel(1_000, 1_000, false)]);

    assert_eq!(capacity.max_receivable, Amount::ZERO);
    assert_eq!(capacity.max_sendable, Amount::ZERO);
    assert_eq!(
        RoutableCapacity::from_channels(&[]).max_receivable,
        Amount::ZERO
    );
}

#[test]
fn capacity_sum_saturates() {
    let capacity = RoutableCapacity::from_channels(&[
        channel(u64::MAX, 0, true),
        channel(u64::MAX, 0, true),
    ]);

    assert_eq!(capacity.max_receivable, Amount::from_sats(round_down(u64::MAX)));
    assert!(!capacity.exceeds_receive_capacity(Amount::from_sats(u64::MAX)));
}

#[test]
fn receive_capacity_check_uses_unrounded_value() {
    let capacity = RoutableCapacity::from_channels(&[channel(1_099_999, 0, true)]);

    assert_eq!(capacity.max_receivable, Amount::from_sats(1_000_000));
    assert!(!capacity.exceeds_receive_capacity(Amount::from_sats(1_050_000)));
    assert!(!capacity.exceeds_receive_capacity(Amount::from_sats(1_099_999)));
    assert!(capacity.exceeds_receive_capacity(Amount::from_msats(1_099_999_001)));
}

#[tokio::test]
async fn cache_refreshes_once_while_fresh_and_remembers_failures() {
    let cache = RoutableCapacityCache::default();
    let refreshes = AtomicUsize::new(0);
    let capacity = RoutableCapacity {
        max_receivable: Amount::from_sats(1),
        max_sendable: Amount::from_sats(2),
        max_receivable_unrounded: Amount::from_sats(1),
    };

    for _ in 0..3 {
        let got = cache
            .get_or_refresh(|| async {
                refreshes.fetch_add(1, Ordering::SeqCst);
                Some(capacity)
            })
            .await;
        assert_eq!(got, Some(capacity));
    }
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);

    let failing = RoutableCapacityCache::default();
    for _ in 0..3 {
        let got = failing
            .get_or_refresh(|| async {
                refreshes.fetch_add(1, Ordering::SeqCst);
                None
            })
            .await;
        assert_eq!(got, None);
    }
    assert_eq!(
        refreshes.load(Ordering::SeqCst),
        2,
        "a failed refresh is cached too"
    );
}
