use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::SystemTime;

use fedimint_core::time::now;

/// Token-bucket state shared by [`TokenBucketRateLimiter`] and
/// [`PerIpRateLimiter`].
#[derive(Debug, Clone, Copy)]
struct TokenBucketState {
    tokens: f64,
    last_refill: SystemTime,
}

impl TokenBucketState {
    fn full(burst: f64, now: SystemTime) -> Self {
        Self {
            tokens: burst,
            last_refill: now,
        }
    }

    /// Refills for the time elapsed since the last refill and takes a token
    /// if one is available, returning whether the request may proceed.
    ///
    /// `SystemTime` is not monotonic; if the clock moved backwards, refill
    /// nothing and restart the refill measurement from the earlier time.
    fn try_acquire(&mut self, burst: f64, refill_per_second: f64, now: SystemTime) -> bool {
        let elapsed = now
            .duration_since(self.last_refill)
            .unwrap_or_default()
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * refill_per_second).min(burst);
        self.last_refill = now;

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether the bucket would be back to full by `now`, meaning its owner
    /// has been idle for at least `burst / refill_per_second` seconds.
    fn is_idle(&self, burst: f64, refill_per_second: f64, now: SystemTime) -> bool {
        let elapsed = now
            .duration_since(self.last_refill)
            .unwrap_or_default()
            .as_secs_f64();
        self.tokens + elapsed * refill_per_second >= burst
    }
}

/// A global token bucket limiting the rate of unauthenticated requests that
/// create state on the gateway or its Lightning node.
///
/// The bucket holds at most `burst` tokens and refills at `refill_per_second`;
/// each request takes one token and is rejected if none is available. The
/// limiter is transport-agnostic since it guards the request handler itself
/// rather than the HTTP layer, so requests arriving over Iroh are limited as
/// well.
#[derive(Debug)]
pub struct TokenBucketRateLimiter {
    burst: f64,
    refill_per_second: f64,
    state: Mutex<TokenBucketState>,
}

impl TokenBucketRateLimiter {
    pub fn new(burst: u32, refill_per_second: u32) -> Self {
        let burst = f64::from(burst);
        Self {
            burst,
            refill_per_second: f64::from(refill_per_second),
            state: Mutex::new(TokenBucketState::full(burst, now())),
        }
    }

    /// Takes a token from the bucket if one is available, returning whether
    /// the request may proceed.
    pub fn try_acquire(&self) -> bool {
        self.try_acquire_at(now())
    }

    fn try_acquire_at(&self, now: SystemTime) -> bool {
        self.state
            .lock()
            .expect("No code holding the lock can panic")
            .try_acquire(self.burst, self.refill_per_second, now)
    }
}

/// A token bucket per source IP, limiting how often a single client can
/// attempt an admin login regardless of how many other clients are also
/// probing it.
///
/// Buckets that have fully refilled (the IP has been idle for at least
/// `burst / refill_per_second` seconds) are dropped opportunistically on
/// every call, so memory use stays bounded by the number of IPs currently
/// being throttled rather than growing with every distinct IP ever seen.
///
/// Like [`TokenBucketRateLimiter`], this sees only the address of the direct
/// TCP peer; behind a reverse proxy that is the proxy's address rather than
/// the original client's.
#[derive(Debug)]
pub struct PerIpRateLimiter {
    burst: f64,
    refill_per_second: f64,
    buckets: Mutex<HashMap<IpAddr, TokenBucketState>>,
}

impl PerIpRateLimiter {
    pub fn new(burst: u32, refill_per_minute: u32) -> Self {
        Self {
            burst: f64::from(burst),
            refill_per_second: f64::from(refill_per_minute) / 60.0,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes a token from `ip`'s bucket if one is available, returning
    /// whether the request may proceed.
    pub fn try_acquire(&self, ip: IpAddr) -> bool {
        self.try_acquire_at(ip, now())
    }

    fn try_acquire_at(&self, ip: IpAddr, now: SystemTime) -> bool {
        let mut buckets = self
            .buckets
            .lock()
            .expect("No code holding the lock can panic");

        buckets.retain(|other, state| {
            *other == ip || !state.is_idle(self.burst, self.refill_per_second, now)
        });

        buckets
            .entry(ip)
            .or_insert_with(|| TokenBucketState::full(self.burst, now))
            .try_acquire(self.burst, self.refill_per_second, now)
    }
}

#[cfg(test)]
mod tests;
