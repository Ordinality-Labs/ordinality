use pqvcs_cli::commands::log::{GraphStyle, RenderOptions};

use pqvcs_cli::commands::log::*;

#[test]
fn times_are_utc_dates() {
    assert_eq!(format_time(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_time(999), "1970-01-01T00:00:00Z");
    assert_eq!(format_time(1_000_000_000_000), "2001-09-09T01:46:40Z");
    // A leap day, and the day after it.
    assert_eq!(format_time(951_782_400_000), "2000-02-29T00:00:00Z");
    assert_eq!(format_time(951_868_800_000), "2000-03-01T00:00:00Z");
    // 2100 is not a leap year.
    assert_eq!(format_time(4_107_542_400_000), "2100-03-01T00:00:00Z");
    assert_eq!(format_time(4_107_456_000_000), "2100-02-28T00:00:00Z");
    assert_eq!(format_time(253_402_300_799_999), "9999-12-31T23:59:59Z");
}

#[test]
fn times_past_year_9999_and_u64_max_do_not_panic() {
    assert_eq!(format_time(253_402_300_800_000), "ms:253402300800000");
    assert_eq!(format_time(u64::MAX), format!("ms:{}", u64::MAX));
}

#[test]
fn prefixes_cut_and_never_panic() {
    assert_eq!(prefix("abcdef", 3), "abc");
    assert_eq!(prefix("ab", 3), "ab");
    assert_eq!(hex_prefix(&[0xab, 0xcd, 0xef], 4), "abcd");
    assert_eq!(hex_prefix(&[], 4), "");
}

#[test]
fn type_names_cover_every_type() {
    for t in 1..=12 {
        assert!(!type_name(t).starts_with("type "), "type {t}");
    }
    assert_eq!(type_name(99), "type 99");
    assert_eq!(type_name(0), "type 0");
}

#[test]
fn render_options_respect_terminal_and_no_color() {
    assert_eq!(
        resolve_render_options(GraphStyleArg::Auto, true, true, true),
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: true,
        }
    );
    assert_eq!(
        resolve_render_options(GraphStyleArg::Auto, false, false, true),
        RenderOptions::ascii_plain()
    );
    assert_eq!(
        resolve_render_options(GraphStyleArg::Auto, false, true, false),
        RenderOptions::ascii_plain()
    );
    assert_eq!(
        resolve_render_options(GraphStyleArg::Unicode, false, false, false),
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: false,
        }
    );
    assert_eq!(
        resolve_render_options(GraphStyleArg::Ascii, true, false, false),
        RenderOptions {
            style: GraphStyle::Ascii,
            use_color: true,
        }
    );
}

#[test]
fn env_guard_controls_no_color_detection() {
    let mut guard = pqvcs_cli::env::EnvGuard::new();
    guard.remove("NO_COLOR");
    assert!(pqvcs_cli::env::var_os("NO_COLOR").is_none());
    guard.set("NO_COLOR", "1");
    assert!(pqvcs_cli::env::var_os("NO_COLOR").is_some());
}
