//! Checked UTC and relative timestamp formatting helpers.

use super::TimeFormat;

pub(super) fn format_timestamp_impl(ms: u64, mode: TimeFormat, now_ms: u64) -> String {
    match mode {
        TimeFormat::Utc => format_utc_time_impl(ms),
        TimeFormat::Relative => format_relative_time_impl(ms, now_ms),
    }
}

pub(super) fn format_utc_time_impl(ms: u64) -> String {
    civil_parts(ms).map_or_else(
        || format!("ms:{ms}"),
        |(year, month, day, hour, minute, second)| {
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
        },
    )
}

pub(super) fn format_utc_date_impl(ms: u64) -> String {
    civil_parts(ms).map_or_else(
        || format!("ms:{ms}"),
        |(year, month, day, _, _, _)| format!("{year:04}-{month:02}-{day:02}"),
    )
}

pub(super) fn format_relative_time_impl(ms: u64, now_ms: u64) -> String {
    const SECS_PER_MINUTE: u64 = 60;
    const SECS_PER_HOUR: u64 = 3_600;
    const SECS_PER_DAY: u64 = 86_400;
    const SECS_PER_30_DAYS: u64 = 2_592_000;

    let (is_future, diff_ms) = if ms > now_ms {
        (true, ms.saturating_sub(now_ms))
    } else {
        (false, now_ms.saturating_sub(ms))
    };
    let secs = diff_ms.checked_div(1000).unwrap_or(0);
    if secs < SECS_PER_MINUTE {
        return "just now".to_owned();
    }
    if secs < SECS_PER_HOUR {
        let mins = secs.checked_div(SECS_PER_MINUTE).unwrap_or(0);
        return if is_future {
            format!("in {mins}m")
        } else {
            format!("{mins}m ago")
        };
    }
    if secs < SECS_PER_DAY {
        let hours = secs.checked_div(SECS_PER_HOUR).unwrap_or(0);
        return if is_future {
            format!("in {hours}h")
        } else {
            format!("{hours}h ago")
        };
    }
    if secs < SECS_PER_30_DAYS {
        let days = secs.checked_div(SECS_PER_DAY).unwrap_or(0);
        return if is_future {
            format!("in {days}d")
        } else {
            format!("{days}d ago")
        };
    }
    format_utc_date_impl(ms)
}

/// The proleptic Gregorian `(year, month, day, hour, minute, second)` of `ms`,
/// by Howard Hinnant's days-to-civil algorithm, with checked arithmetic throughout.
fn civil_parts(ms: u64) -> Option<(u64, u64, u64, u64, u64, u64)> {
    let secs = ms.checked_div(1000)?;
    let days = secs.checked_div(86_400)?;
    let in_day = secs.checked_rem(86_400)?;
    let hour = in_day.checked_div(3600)?;
    let minute = in_day.checked_rem(3600)?.checked_div(60)?;
    let second = in_day.checked_rem(60)?;

    // Days from 0000-03-01.
    let z = days.checked_add(719_468)?;
    let era = z.checked_div(146_097)?;
    let day_of_era = z.checked_rem(146_097)?;
    let year_of_era = day_of_era
        .checked_sub(day_of_era.checked_div(1460)?)?
        .checked_add(day_of_era.checked_div(36_524)?)?
        .checked_sub(day_of_era.checked_div(146_096)?)?
        .checked_div(365)?;
    let day_of_year = day_of_era.checked_sub(
        year_of_era
            .checked_mul(365)?
            .checked_add(year_of_era.checked_div(4)?)?
            .checked_sub(year_of_era.checked_div(100)?)?,
    )?;
    let mp = day_of_year
        .checked_mul(5)?
        .checked_add(2)?
        .checked_div(153)?;
    let day = day_of_year
        .checked_sub(mp.checked_mul(153)?.checked_add(2)?.checked_div(5)?)?
        .checked_add(1)?;
    let month = if mp < 10 {
        mp.checked_add(3)?
    } else {
        mp.checked_sub(9)?
    };
    let mut year = year_of_era.checked_add(era.checked_mul(400)?)?;
    if month <= 2 {
        year = year.checked_add(1)?;
    }
    if year > 9999 {
        return None;
    }
    Some((year, month, day, hour, minute, second))
}
