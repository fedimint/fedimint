use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use fedimint_core::time::now;

use super::{PerIpRateLimiter, TokenBucketRateLimiter};

#[test]
fn burst_is_granted_then_rejected() {
    let limiter = TokenBucketRateLimiter::new(3, 1);
    let start = now();

    for _ in 0..3 {
        assert!(limiter.try_acquire_at(start));
    }
    assert!(!limiter.try_acquire_at(start));
}

#[test]
fn tokens_refill_over_time() {
    let limiter = TokenBucketRateLimiter::new(2, 5);
    let start = now();

    assert!(limiter.try_acquire_at(start));
    assert!(limiter.try_acquire_at(start));
    assert!(!limiter.try_acquire_at(start));

    // 200ms at 5 tokens/sec refills exactly one token.
    let later = start + Duration::from_millis(200);
    assert!(limiter.try_acquire_at(later));
    assert!(!limiter.try_acquire_at(later));
}

#[test]
fn refill_is_capped_at_burst() {
    let limiter = TokenBucketRateLimiter::new(2, 5);
    let start = now();

    // After a long idle period only `burst` tokens are available.
    let much_later = start + Duration::from_secs(60);
    assert!(limiter.try_acquire_at(much_later));
    assert!(limiter.try_acquire_at(much_later));
    assert!(!limiter.try_acquire_at(much_later));
}

#[test]
fn backwards_clock_jump_refills_nothing() {
    let limiter = TokenBucketRateLimiter::new(2, 5);
    let start = now();

    assert!(limiter.try_acquire_at(start));
    assert!(limiter.try_acquire_at(start));

    // A clock rollback must not grant tokens or panic.
    let earlier = start - Duration::from_secs(60);
    assert!(!limiter.try_acquire_at(earlier));
}

fn ip(last_octet: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, last_octet))
}

#[test]
fn per_ip_buckets_are_independent() {
    let limiter = PerIpRateLimiter::new(2, 1);
    let start = now();

    assert!(limiter.try_acquire_at(ip(1), start));
    assert!(limiter.try_acquire_at(ip(1), start));
    assert!(!limiter.try_acquire_at(ip(1), start));

    // A different IP has its own, untouched burst.
    assert!(limiter.try_acquire_at(ip(2), start));
    assert!(limiter.try_acquire_at(ip(2), start));
    assert!(!limiter.try_acquire_at(ip(2), start));
}

#[test]
fn per_ip_refill_is_per_minute() {
    let limiter = PerIpRateLimiter::new(1, 1);
    let start = now();

    assert!(limiter.try_acquire_at(ip(1), start));
    assert!(!limiter.try_acquire_at(ip(1), start));

    // Half the refill period grants no token yet.
    let halfway = start + Duration::from_secs(30);
    assert!(!limiter.try_acquire_at(ip(1), halfway));

    // A full minute at 1 token/minute refills exactly one token.
    let later = start + Duration::from_secs(60);
    assert!(limiter.try_acquire_at(ip(1), later));
}

#[test]
fn idle_buckets_are_evicted_without_resetting_active_ones() {
    let limiter = PerIpRateLimiter::new(1, 1);
    let start = now();

    assert!(limiter.try_acquire_at(ip(1), start));
    assert!(!limiter.try_acquire_at(ip(1), start));

    // Long enough for `ip(1)`'s bucket to fully refill and become idle.
    let much_later = start + Duration::from_secs(120);
    assert_eq!(limiter.buckets.lock().expect("not poisoned").len(), 1);

    // A different IP triggers the opportunistic GC pass; `ip(1)` is idle and
    // gets dropped rather than kept at its stale, empty state.
    assert!(limiter.try_acquire_at(ip(2), much_later));
    assert_eq!(limiter.buckets.lock().expect("not poisoned").len(), 1);

    // `ip(1)` is tracked fresh (and full) again on its next request.
    assert!(limiter.try_acquire_at(ip(1), much_later));
}
