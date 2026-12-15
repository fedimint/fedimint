use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Formats an amount in millisatoshis as a sensible server-rendered default
/// string (`sats`). Client JS immediately re-formats `[data-msats]` elements to
/// the operator's persisted BTC/sats/msats unit preference.
pub(crate) fn format_msats_default(msats: u64) -> String {
    let whole_sats = msats / 1_000;
    let rem_msats = msats % 1_000;
    let formatted = format_with_commas(whole_sats);
    if rem_msats == 0 {
        format!("{formatted} sats")
    } else {
        let frac = format!("{rem_msats:03}");
        let trimmed = frac.trim_end_matches('0');
        format!("{formatted}.{trimmed} sats")
    }
}

pub(crate) fn format_with_commas(value: u64) -> String {
    let s = value.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().enumerate() {
        if 0 < idx && (s.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub(crate) fn format_duration(d: Duration) -> String {
    if 0 < d.as_secs() {
        format!("{:.2}s", d.as_secs_f64())
    } else {
        format!("{} ms", d.as_millis())
    }
}

pub(crate) fn format_relative_time(t: SystemTime) -> String {
    let now = fedimint_core::time::now();
    let diff = now.duration_since(t).unwrap_or(Duration::ZERO);
    let secs = diff.as_secs();

    match secs {
        0..=9 => "just now".to_owned(),
        10..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86400),
    }
}

#[allow(dead_code)]
pub(crate) fn format_utc_timestamp_usecs(ts_usecs: u64) -> String {
    let secs = ts_usecs / 1_000_000;
    let nanos = (ts_usecs % 1_000_000) * 1_000;
    let ts = UNIX_EPOCH + Duration::new(secs, nanos as u32);
    let dt: chrono::DateTime<chrono::Utc> = ts.into();
    dt.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

pub(crate) fn abbreviate_middle(text: &str, head: usize, tail: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= head + tail + 3 {
        return text.to_owned();
    }
    let start: String = chars.iter().take(head).collect();
    let end: String = chars.iter().skip(chars.len() - tail).collect();
    format!("{start}...{end}")
}

pub(crate) fn short_version_hash(hash: &str) -> String {
    hash.chars().take(7).collect()
}
