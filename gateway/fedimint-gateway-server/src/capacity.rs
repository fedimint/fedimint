use std::future::Future;
use std::time::Duration;

use fedimint_core::Amount;
use fedimint_core::runtime::Instant;
use fedimint_gateway_common::ChannelInfo;
use fedimint_lightning::ILnRpcClient;
use fedimint_logging::LOG_GATEWAY;
use tokio::sync::Mutex;
use tracing::debug;

/// How long a snapshot of the Lightning node's channels is reused.
///
/// `routing_info` is public and unauthenticated, and listing channels costs
/// several RPCs on some Lightning backends, so requests must not each reach
/// the node. Capacity is a best-effort hint, so a few seconds of staleness is
/// harmless.
const CAPACITY_TTL: Duration = Duration::from_secs(10);

/// The longest a refresh may take before the capacity is reported as unknown,
/// so a slow Lightning node cannot stall `routing_info`.
const CAPACITY_REFRESH_TIMEOUT: Duration = Duration::from_secs(3);

/// Capacities are published with this many significant decimal digits.
///
/// `routing_info` is public, and the exact liquidity of a channel is private
/// state of the Lightning node. A coarse figure is all a client needs to fail
/// fast, and rounding down keeps it conservative.
const SIGNIFICANT_DIGITS: u32 = 2;

/// A conservative snapshot of how much the gateway can currently route over
/// Lightning, per direction.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct RoutableCapacity {
    /// A rounded-down public estimate of the largest amount that can be
    /// received and forwarded to a federation.
    pub max_receivable: Amount,
    /// A rounded-down public estimate of the largest amount that can be
    /// forwarded out over Lightning.
    pub max_sendable: Amount,
    max_receivable_unrounded: Amount,
}

impl RoutableCapacity {
    /// Derives the capacity from the node's channels.
    ///
    /// Only usable channels count, since an offline channel cannot route.
    /// The liquidity of the channels is added up because the Lightning
    /// backends split a payment over several channels, and the sum is rounded
    /// down, see [`SIGNIFICANT_DIGITS`].
    pub fn from_channels(channels: &[ChannelInfo]) -> Self {
        let (inbound_sats, outbound_sats) = channels
            .iter()
            .filter(|channel| channel.is_active)
            .fold((0u64, 0u64), |(inbound, outbound), channel| {
                (
                    inbound.saturating_add(channel.inbound_liquidity_sats),
                    outbound.saturating_add(channel.outbound_liquidity_sats),
                )
            });

        Self {
            max_receivable: Amount::from_sats(round_down(inbound_sats)),
            max_sendable: Amount::from_sats(round_down(outbound_sats)),
            max_receivable_unrounded: Amount::from_sats(inbound_sats),
        }
    }

    /// Returns whether `amount` exceeds the exact inbound capacity snapshot.
    pub fn exceeds_receive_capacity(&self, amount: Amount) -> bool {
        self.max_receivable_unrounded < amount
    }
}

/// Rounds `value` down to [`SIGNIFICANT_DIGITS`] significant decimal digits.
fn round_down(value: u64) -> u64 {
    let digits = value.checked_ilog10().map_or(0, |log| log + 1);

    match digits.checked_sub(SIGNIFICANT_DIGITS) {
        Some(dropped) if dropped > 0 => {
            let step = 10u64.pow(dropped);
            value / step * step
        }
        _ => value,
    }
}

/// Caches the gateway's [`RoutableCapacity`] for [`CAPACITY_TTL`].
#[derive(Debug, Default)]
pub struct RoutableCapacityCache {
    cached: Mutex<Option<CachedCapacity>>,
}

#[derive(Debug)]
struct CachedCapacity {
    fetched_at: Instant,
    capacity: Option<RoutableCapacity>,
}

impl RoutableCapacityCache {
    /// Returns the capacity of the Lightning node behind `lnrpc`, or `None`
    /// if it is unknown because the node could not be queried in time.
    pub async fn get(&self, lnrpc: &dyn ILnRpcClient) -> Option<RoutableCapacity> {
        self.get_or_refresh(|| async {
            match fedimint_core::runtime::timeout(CAPACITY_REFRESH_TIMEOUT, lnrpc.list_channels())
                .await
            {
                Ok(Ok(response)) => Some(RoutableCapacity::from_channels(&response.channels)),
                Ok(Err(err)) => {
                    debug!(
                        target: LOG_GATEWAY,
                        %err,
                        "Failed to list channels for the routable capacity"
                    );
                    None
                }
                Err(_) => {
                    debug!(
                        target: LOG_GATEWAY,
                        "Listing channels for the routable capacity timed out"
                    );
                    None
                }
            }
        })
        .await
    }

    /// Returns the cached capacity while it is fresh, and otherwise awaits
    /// `refresh` for a new one. The lock is held while refreshing, so
    /// concurrent callers share one refresh. A failed refresh is cached as
    /// well, so a struggling node is not hit by every request.
    async fn get_or_refresh<F, Fut>(&self, refresh: F) -> Option<RoutableCapacity>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Option<RoutableCapacity>>,
    {
        let mut cached = self.cached.lock().await;

        if let Some(entry) = cached.as_ref()
            && entry.fetched_at.elapsed() < CAPACITY_TTL
        {
            return entry.capacity;
        }

        let capacity = refresh().await;

        *cached = Some(CachedCapacity {
            fetched_at: Instant::now(),
            capacity,
        });

        capacity
    }
}

#[cfg(test)]
mod tests;
