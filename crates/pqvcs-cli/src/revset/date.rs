//! UTC timestamp and relative duration parsing for revsets (`after(...)`,
//! `before(...)`, `--since`, `--until`).

use crate::display::escape;
use crate::error::CliError;

/// Parsed UTC timestamp or relative duration used by `after(...)`,
/// `before(...)`, `--since`, and `--until`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateSpec {
    /// Exact UTC timestamp in milliseconds since Unix epoch.
    ExactMs(u64),
    /// Calendar date in UTC (`YYYY-MM-DD`); stores `00:00:00.000Z` in ms.
    DateOnlyStartMs(u64),
    /// Relative duration in milliseconds before `now`.
    RelativeAgoMs(u64),
    /// Start of the current UTC day (`00:00:00.000Z`).
    Today,
    /// Start of yesterday in UTC (`00:00:00.000Z`).
    Yesterday,
}

/// Whether a date-only [`DateSpec`] resolves to the start or end of its UTC day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateBound {
    /// `00:00:00.000Z` of that UTC date.
    Start,
    /// `23:59:59.999Z` of that UTC date.
    End,
}

const MS_PER_SECOND: u64 = 1_000;
const MS_PER_MINUTE: u64 = 60_000;
const MS_PER_HOUR: u64 = 3_600_000;
const MS_PER_DAY: u64 = 86_400_000;
const MS_PER_WEEK: u64 = 604_800_000;

impl DateSpec {
    /// Resolves this specification to a UTC millisecond timestamp relative to
    /// `now_ms`.
    pub fn to_millis(self, now_ms: u64, bound: DateBound) -> u64 {
        let day_end = |start: u64| start.saturating_add(MS_PER_DAY.saturating_sub(1));
        match self {
            Self::ExactMs(ms) => ms,
            Self::DateOnlyStartMs(start) => match bound {
                DateBound::Start => start,
                DateBound::End => day_end(start),
            },
            Self::RelativeAgoMs(delta) => now_ms.saturating_sub(delta),
            Self::Today => {
                let start = now_ms
                    .checked_div(MS_PER_DAY)
                    .and_then(|d| d.checked_mul(MS_PER_DAY))
                    .unwrap_or(0);
                match bound {
                    DateBound::Start => start,
                    DateBound::End => day_end(start),
                }
            }
            Self::Yesterday => {
                let today_start = now_ms
                    .checked_div(MS_PER_DAY)
                    .and_then(|d| d.checked_mul(MS_PER_DAY))
                    .unwrap_or(0);
                let start = today_start.saturating_sub(MS_PER_DAY);
                match bound {
                    DateBound::Start => start,
                    DateBound::End => day_end(start),
                }
            }
        }
    }
}

/// Parses a UTC date/timestamp or relative duration string without external
/// crates.
///
/// Supported formats:
/// - `YYYY-MM-DD`
/// - `YYYY-MM-DDTHH:MM[:SS[.mmm]][Z]` or `YYYY-MM-DD HH:MM[:SS[.mmm]][Z]`
/// - `ms:<u64>`
/// - Relative durations: `<N>s`, `<N>m`, `<N>h`, `<N>d`, `<N>w` (with optional ` ago`)
/// - Keywords: `now`, `today`, `yesterday`
pub fn parse_date_spec(raw: &str) -> Result<DateSpec, CliError> {
    let trimmed = raw.trim();
    let invalid = || {
        CliError::InvalidRevset(format!(
            "invalid date or duration '{}'",
            escape(trimmed.as_bytes())
        ))
    };
    if trimmed.is_empty() {
        return Err(invalid());
    }

    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "now" => return Ok(DateSpec::RelativeAgoMs(0)),
        "today" => return Ok(DateSpec::Today),
        "yesterday" => return Ok(DateSpec::Yesterday),
        _ => {}
    }

    if let Some(ms_str) = lower.strip_prefix("ms:") {
        if ms_str.is_empty() || !ms_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        let ms: u64 = ms_str.parse().map_err(|_| invalid())?;
        return Ok(DateSpec::ExactMs(ms));
    }

    if let Some(rel) = parse_relative_duration(&lower) {
        return Ok(DateSpec::RelativeAgoMs(rel));
    }

    parse_utc_datetime(trimmed).ok_or_else(invalid)
}

fn parse_relative_duration(lower: &str) -> Option<u64> {
    let body = lower.strip_suffix(" ago").map(str::trim).unwrap_or(lower);
    if body.len() < 2 {
        return None;
    }
    let unit = *body.as_bytes().last()?;
    let num_str = body.get(..body.len().checked_sub(1)?)?;
    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let count: u64 = num_str.parse().ok()?;
    let factor = match unit {
        b's' => MS_PER_SECOND,
        b'm' => MS_PER_MINUTE,
        b'h' => MS_PER_HOUR,
        b'd' => MS_PER_DAY,
        b'w' => MS_PER_WEEK,
        _ => return None,
    };
    count.checked_mul(factor)
}

fn parse_utc_datetime(s: &str) -> Option<DateSpec> {
    let (date_part, time_part) = if let Some(pair) = s.split_once('T') {
        (pair.0, Some(pair.1))
    } else if let Some(pair) = s.split_once('t') {
        (pair.0, Some(pair.1))
    } else if let Some(pair) = s.split_once(' ') {
        (pair.0, Some(pair.1.trim_start()))
    } else {
        (s, None)
    };

    let (year, month, day) = parse_ymd(date_part)?;
    let days = days_from_civil(year, month, day)?;
    let day_ms = days.checked_mul(MS_PER_DAY)?;

    let Some(time_raw) = time_part else {
        return Some(DateSpec::DateOnlyStartMs(day_ms));
    };
    let time_no_z = time_raw
        .strip_suffix('Z')
        .or_else(|| time_raw.strip_suffix('z'))
        .unwrap_or(time_raw);
    let (hms_part, frac_part) = match time_no_z.split_once('.') {
        Some((hms, frac)) => (hms, Some(frac)),
        None => (time_no_z, None),
    };
    let mut parts = hms_part.split(':');
    let hour = parse_fixed_u64(parts.next()?, 2)?;
    let minute = parse_fixed_u64(parts.next()?, 2)?;
    let second = match parts.next() {
        Some(sec) => parse_fixed_u64(sec, 2)?,
        None => 0,
    };
    if parts.next().is_some() || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let millis = match frac_part {
        None => 0,
        Some(frac) => parse_fractional_ms(frac)?,
    };
    let in_day = hour
        .checked_mul(MS_PER_HOUR)?
        .checked_add(minute.checked_mul(MS_PER_MINUTE)?)?
        .checked_add(second.checked_mul(MS_PER_SECOND)?)?
        .checked_add(millis)?;
    Some(DateSpec::ExactMs(day_ms.checked_add(in_day)?))
}

fn parse_ymd(s: &str) -> Option<(u64, u64, u64)> {
    let mut parts = s.split('-');
    let year = parse_fixed_u64(parts.next()?, 4)?;
    let month = parse_fixed_u64(parts.next()?, 2)?;
    let day = parse_fixed_u64(parts.next()?, 2)?;
    if parts.next().is_some() {
        return None;
    }
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day < 1 || day > max_day {
        return None;
    }
    Some((year, month, day))
}

fn parse_fixed_u64(s: &str, len: usize) -> Option<u64> {
    if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_fractional_ms(frac: &str) -> Option<u64> {
    if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut ms: u64 = 0;
    let mut weight: u64 = 100;
    for b in frac.bytes().take(3) {
        let digit = u64::from(b.checked_sub(b'0')?);
        ms = ms.checked_add(digit.checked_mul(weight)?)?;
        weight = weight.checked_div(10)?;
    }
    Some(ms)
}

fn is_leap_year(year: u64) -> bool {
    let div4 = year.checked_rem(4) == Some(0);
    let div100 = year.checked_rem(100) == Some(0);
    let div400 = year.checked_rem(400) == Some(0);
    div4 && (!div100 || div400)
}

fn days_in_month(year: u64, month: u64) -> Option<u64> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Days since 1970-01-01 using Howard Hinnant's `days_from_civil` algorithm
/// with checked arithmetic.
fn days_from_civil(year: u64, month: u64, day: u64) -> Option<u64> {
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y.checked_div(400)?;
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let m_adj = if month > 2 {
        month.checked_sub(3)?
    } else {
        month.checked_add(9)?
    };
    let doy = m_adj
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day.checked_sub(1)?)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe.checked_div(4)?)?
        .checked_sub(yoe.checked_div(100)?)?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}
