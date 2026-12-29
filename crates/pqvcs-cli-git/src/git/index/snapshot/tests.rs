use std::time::{Duration, UNIX_EPOCH};

use super::{
    windows_mtime_is_settled, FAST_PATH_MARGIN_NS, NANOS_PER_SEC, WINDOWS_SUBSECOND_MARGIN_NS,
};

#[test]
fn windows_mtime_settled_subsecond_uses_50ms_margin() {
    let mtime_ns = 1_700_000_000 * NANOS_PER_SEC + 123_456_700;
    let at_mtime = UNIX_EPOCH + Duration::from_nanos(mtime_ns);
    let just_under = UNIX_EPOCH + Duration::from_nanos(mtime_ns + WINDOWS_SUBSECOND_MARGIN_NS - 1);
    let at_margin = UNIX_EPOCH + Duration::from_nanos(mtime_ns + WINDOWS_SUBSECOND_MARGIN_NS);
    let well_after =
        UNIX_EPOCH + Duration::from_nanos(mtime_ns + WINDOWS_SUBSECOND_MARGIN_NS + 10_000_000);
    let before_mtime = UNIX_EPOCH + Duration::from_nanos(mtime_ns - 1);

    assert!(!windows_mtime_is_settled(mtime_ns, before_mtime));
    assert!(!windows_mtime_is_settled(mtime_ns, at_mtime));
    assert!(!windows_mtime_is_settled(mtime_ns, just_under));
    assert!(windows_mtime_is_settled(mtime_ns, at_margin));
    assert!(windows_mtime_is_settled(mtime_ns, well_after));
}

#[test]
fn windows_mtime_settled_whole_second_uses_coarse_2s_margin() {
    let mtime_ns = 1_700_000_000 * NANOS_PER_SEC;
    let after_50ms = UNIX_EPOCH + Duration::from_nanos(mtime_ns + WINDOWS_SUBSECOND_MARGIN_NS);
    let just_under = UNIX_EPOCH + Duration::from_nanos(mtime_ns + FAST_PATH_MARGIN_NS - 1);
    let at_margin = UNIX_EPOCH + Duration::from_nanos(mtime_ns + FAST_PATH_MARGIN_NS);
    let well_after =
        UNIX_EPOCH + Duration::from_nanos(mtime_ns + FAST_PATH_MARGIN_NS + NANOS_PER_SEC);

    assert!(!windows_mtime_is_settled(mtime_ns, after_50ms));
    assert!(!windows_mtime_is_settled(mtime_ns, just_under));
    assert!(windows_mtime_is_settled(mtime_ns, at_margin));
    assert!(windows_mtime_is_settled(mtime_ns, well_after));
}

#[test]
fn windows_mtime_settled_rejects_zero_pre_epoch_and_overflow() {
    let normal_capture = UNIX_EPOCH + Duration::from_secs(1_700_000_100);
    let normal_mtime_ns = 1_700_000_000 * NANOS_PER_SEC + 500;

    // Zero mtime (used for zero or pre-epoch FILETIME) is never settled.
    assert!(!windows_mtime_is_settled(0, normal_capture));
    // Pre-epoch or epoch capture_time is never settled.
    assert!(!windows_mtime_is_settled(normal_mtime_ns, UNIX_EPOCH));
    if let Some(pre_epoch) = UNIX_EPOCH.checked_sub(Duration::from_secs(10)) {
        assert!(!windows_mtime_is_settled(normal_mtime_ns, pre_epoch));
        assert!(!windows_mtime_is_settled(0, pre_epoch));
    }
    // Overflowing mtime_ns + margin is rejected rather than wrapping.
    assert!(!windows_mtime_is_settled(u64::MAX, normal_capture));
    assert!(!windows_mtime_is_settled(
        u64::MAX - WINDOWS_SUBSECOND_MARGIN_NS + 1,
        normal_capture
    ));
}
