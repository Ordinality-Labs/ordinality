//! Deterministic human-readable byte size and millisecond duration formatters.
//!
//! Formatting is independent of [`super::Style`] so colored and plain renders
//! emit identical characters after stripping ANSI SGR sequences.

use std::fmt::Write as _;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;

const MS_PER_SEC: u64 = 1_000;
const MS_PER_MIN: u64 = 60_000;
const MS_PER_HOUR: u64 = 3_600_000;
const MS_PER_DAY: u64 = 86_400_000;

/// Formats a byte count using compact binary IEC units (`B`, `KiB`, `MiB`,
/// `GiB`) with checked/saturating integer arithmetic.
///
/// Exact multiples render without a fractional suffix (e.g. `1 KiB`);
/// non-exact values above `1023 B` render rounded to one decimal place (e.g.
/// `1.5 KiB`).
pub(super) fn format_bytes(bytes: u64) -> String {
    if bytes < KIB {
        return format!("{bytes} B");
    }
    if bytes < MIB {
        let (whole, tenths) = scaled_tenths(bytes, KIB);
        if whole >= 1024 {
            return format_scaled(1, 0, "MiB");
        }
        return format_scaled(whole, tenths, "KiB");
    }
    if bytes < GIB {
        let (whole, tenths) = scaled_tenths(bytes, MIB);
        if whole >= 1024 {
            return format_scaled(1, 0, "GiB");
        }
        return format_scaled(whole, tenths, "MiB");
    }
    let (whole, tenths) = scaled_tenths(bytes, GIB);
    format_scaled(whole, tenths, "GiB")
}

fn scaled_tenths(bytes: u64, unit: u64) -> (u64, u64) {
    let whole = bytes.checked_div(unit).unwrap_or(0);
    let rem = bytes.checked_rem(unit).unwrap_or(0);
    let half = unit.checked_div(2).unwrap_or(0);
    // `rem < unit <= GIB`, so `rem * 10 + half` cannot overflow `u64`.
    let tenths = rem
        .saturating_mul(10)
        .saturating_add(half)
        .checked_div(unit)
        .unwrap_or(0);
    if tenths >= 10 {
        (whole.saturating_add(1), 0)
    } else {
        (whole, tenths)
    }
}

fn format_scaled(whole: u64, tenths: u64, suffix: &str) -> String {
    if tenths == 0 {
        format!("{whole} {suffix}")
    } else {
        format!("{whole}.{tenths} {suffix}")
    }
}

/// Formats a millisecond duration into compact human-readable units (`ms`, `s`,
/// `m`, `h`, `d`) using checked arithmetic.
///
/// Zero-valued sub-units are omitted, so `30_000` renders as `30s`, `90_000`
/// as `1m 30s`, and `86_400_000` as `1d`.
pub(super) fn format_duration_ms(ms: u64) -> String {
    if ms < MS_PER_SEC {
        return format!("{ms}ms");
    }
    let mut rem = ms;
    let mut out = String::new();
    for (unit_ms, suffix) in [
        (MS_PER_DAY, "d"),
        (MS_PER_HOUR, "h"),
        (MS_PER_MIN, "m"),
        (MS_PER_SEC, "s"),
    ] {
        let count = rem.checked_div(unit_ms).unwrap_or(0);
        if count > 0 {
            if !out.is_empty() {
                out.push(' ');
            }
            let _ = write!(out, "{count}{suffix}");
            rem = rem.checked_rem(unit_ms).unwrap_or(0);
        }
    }
    if rem > 0 {
        if !out.is_empty() {
            out.push(' ');
        }
        let _ = write!(out, "{rem}ms");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{format_bytes, format_duration_ms};

    #[test]
    fn format_bytes_covers_binary_unit_boundaries() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1), "1 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(1024 * 1024 - 1), "1 MiB");
        assert_eq!(format_bytes(1024 * 1024), "1 MiB");
        assert_eq!(format_bytes(1024 * 1024 + 512 * 1024), "1.5 MiB");
        assert_eq!(format_bytes(1024 * 1024 * 1024 - 1), "1 GiB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1 GiB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2 GiB");
        assert_eq!(format_bytes(u64::MAX), "17179869184 GiB");
    }

    #[test]
    fn format_duration_ms_covers_units_and_compounds() {
        assert_eq!(format_duration_ms(0), "0ms");
        assert_eq!(format_duration_ms(1), "1ms");
        assert_eq!(format_duration_ms(999), "999ms");
        assert_eq!(format_duration_ms(1_000), "1s");
        assert_eq!(format_duration_ms(5_000), "5s");
        assert_eq!(format_duration_ms(30_000), "30s");
        assert_eq!(format_duration_ms(30_001), "30s 1ms");
        assert_eq!(format_duration_ms(60_000), "1m");
        assert_eq!(format_duration_ms(90_000), "1m 30s");
        assert_eq!(format_duration_ms(3_600_000), "1h");
        assert_eq!(format_duration_ms(86_400_000), "1d");
        assert_eq!(format_duration_ms(30 * 86_400_000), "30d");
        assert_eq!(
            format_duration_ms(86_400_000 + 3_600_000 + 60_000 + 1_000 + 500),
            "1d 1h 1m 1s 500ms"
        );
    }
}
