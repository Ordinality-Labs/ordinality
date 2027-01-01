//! Bounded exponential backoff and `Retry-After` parsing for idempotent HTTP requests.
//!
//! Guardrails:
//! - Only idempotent `GET` and `HEAD` methods are ever retried.
//! - Non-idempotent mutations (`POST`, `PATCH`, `PUT`, `DELETE`) are never retried.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::forge::http::HttpResponse;

/// Maximum number of automatic retries after the initial attempt (4 total attempts).
pub(crate) const MAX_RETRIES: usize = 3;

/// Base delay for exponential backoff when no `Retry-After` header is present.
const BASE_BACKOFF_MS: u64 = 250;

/// Maximum delay honored from `Retry-After` or exponential backoff.
pub(crate) const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);

/// Returns `true` if `method` is safe to retry automatically.
pub(crate) fn is_retryable_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
}

/// Returns `Some(delay)` if `resp` should be retried on `attempt` (0-indexed), or `None`.
pub(crate) fn retry_delay_for(
    method: &str,
    resp: &HttpResponse,
    attempt: usize,
) -> Option<Duration> {
    if attempt >= MAX_RETRIES || !is_retryable_method(method) {
        return None;
    }
    let retry_after = resp.header("retry-after");
    let retryable_status = match resp.status {
        429 | 502 | 503 | 504 => true,
        403 => retry_after.is_some(),
        _ => false,
    };
    if !retryable_status {
        return None;
    }
    if let Some(raw) = retry_after
        && let Some(delay) = parse_retry_after(raw, SystemTime::now())
    {
        return Some(delay.min(MAX_RETRY_DELAY));
    }
    let shift = u32::try_from(attempt).unwrap_or(0).min(6);
    let factor = 1u64.checked_shl(shift).unwrap_or(64);
    let ms = BASE_BACKOFF_MS.saturating_mul(factor);
    Some(Duration::from_millis(ms).min(MAX_RETRY_DELAY))
}

/// Parses an HTTP `Retry-After` header value (delta-seconds or RFC 7231 IMF-fixdate).
pub(crate) fn parse_retry_after(raw: &str, now: SystemTime) -> Option<Duration> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let target_unix = parse_http_date_unix(trimmed)?;
    let now_unix = now.duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(Duration::from_secs(target_unix.saturating_sub(now_unix)))
}

/// Parses an IMF-fixdate HTTP date (e.g. `Wed, 21 Oct 2015 07:28:00 GMT`) into Unix seconds.
fn parse_http_date_unix(raw: &str) -> Option<u64> {
    let after_comma = raw.split_once(',').map_or(raw, |(_, rest)| rest).trim();
    let mut parts = after_comma.split_whitespace();
    let day = parts.next()?.parse::<u32>().ok()?;
    let month = parse_month(parts.next()?)?;
    let year = parts.next()?.parse::<i64>().ok()?;
    let time_str = parts.next()?;
    let tz = parts.next()?;
    if !tz.eq_ignore_ascii_case("GMT") && !tz.eq_ignore_ascii_case("UTC") {
        return None;
    }
    let mut t = time_str.split(':');
    let hour = t.next()?.parse::<u64>().ok()?;
    let minute = t.next()?.parse::<u64>().ok()?;
    let second = t.next()?.parse::<u64>().ok()?;
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 || year < 1970 {
        return None;
    }
    let days = days_from_civil(year, month, i64::from(day))?;
    if days < 0 {
        return None;
    }
    let total = u64::try_from(days)
        .ok()?
        .saturating_mul(86_400)
        .saturating_add(hour.saturating_mul(3600))
        .saturating_add(minute.saturating_mul(60))
        .saturating_add(second);
    Some(total)
}

fn parse_month(m: &str) -> Option<u32> {
    match m.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

/// Howard Hinnant's civil-from-epoch algorithm returning days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: i64) -> Option<i64> {
    let m = i64::from(month);
    let y = if m <= 2 { year.checked_sub(1)? } else { year };
    let era = y.div_euclid(400);
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let adj_m = if m > 2 {
        m.checked_sub(3)?
    } else {
        m.checked_add(9)?
    };
    let doy = adj_m
        .checked_mul(153)?
        .checked_add(2)?
        .div_euclid(5)
        .checked_add(day)?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe.div_euclid(4))?
        .checked_sub(yoe.div_euclid(100))?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}
