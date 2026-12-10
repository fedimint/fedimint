// nosemgrep: ban-system-time-now
use std::time::{Duration, SystemTime};

use crate::encoding::{Decodable, DecodeError, Encodable};
use crate::module::registry::ModuleDecoderRegistry;

/// A nonnegative Unix timestamp with nanosecond precision.
///
/// Its binary and serde layouts match persisted `SystemTime`s, but decoding
/// and comparing it does not depend on the host clock's range or resolution.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Encodable,
    Decodable,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename = "SystemTime")]
pub struct UnixTimestamp {
    secs_since_epoch: u64,
    nanos_since_epoch: Nanoseconds,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Encodable,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(try_from = "u32", into = "u32")]
struct Nanoseconds(u32);

impl TryFrom<u32> for Nanoseconds {
    type Error = &'static str;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        (value < 1_000_000_000)
            .then_some(Self(value))
            .ok_or("timestamp nanoseconds out of range")
    }
}

impl From<Nanoseconds> for u32 {
    fn from(value: Nanoseconds) -> Self {
        value.0
    }
}

impl Decodable for Nanoseconds {
    fn consensus_decode_partial_from_finite_reader<R: std::io::Read>(
        reader: &mut R,
        modules: &ModuleDecoderRegistry,
    ) -> Result<Self, DecodeError> {
        u32::consensus_decode_partial_from_finite_reader(reader, modules)?
            .try_into()
            .map_err(DecodeError::from_str)
    }
}

impl UnixTimestamp {
    pub const UNIX_EPOCH: Self = Self::from_duration_since_epoch(Duration::ZERO);

    pub fn now() -> Self {
        Self::from_duration_since_epoch(duration_since_epoch())
    }

    pub const fn from_duration_since_epoch(duration: Duration) -> Self {
        Self {
            secs_since_epoch: duration.as_secs(),
            nanos_since_epoch: Nanoseconds(duration.subsec_nanos()),
        }
    }

    pub const fn duration_since_epoch(self) -> Duration {
        Duration::new(self.secs_since_epoch, self.nanos_since_epoch.0)
    }

    pub fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        self.duration_since_epoch()
            .checked_sub(earlier.duration_since_epoch())
    }

    pub fn saturating_add(self, duration: Duration) -> Self {
        Self::from_duration_since_epoch(self.duration_since_epoch().saturating_add(duration))
    }

    pub fn checked_sub(self, duration: Duration) -> Option<Self> {
        self.duration_since_epoch()
            .checked_sub(duration)
            .map(Self::from_duration_since_epoch)
    }

    /// Wait out the remaining duration without passing an unbounded deadline
    /// to the platform timer (browser timeouts use signed 32-bit milliseconds).
    pub async fn sleep_until(self) {
        const CHUNK: Duration = Duration::from_hours(24);
        let Some(mut remaining) = self.checked_duration_since(Self::now()) else {
            return;
        };
        while remaining > CHUNK {
            crate::runtime::sleep(CHUNK).await;
            remaining -= CHUNK;
        }
        crate::runtime::sleep(remaining).await;
    }
}

#[cfg(not(target_family = "wasm"))]
pub fn now() -> SystemTime {
    // nosemgrep: ban-system-time-now
    SystemTime::now()
}

#[cfg(target_family = "wasm")]
pub fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH
        + std::time::Duration::from_secs_f64(js_sys::Date::new_0().get_time() / 1000.)
}

/// Returns the duration since the Unix epoch
pub fn duration_since_epoch() -> std::time::Duration {
    now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("time to work")
}
