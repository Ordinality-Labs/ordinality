#![allow(unused_imports)]
use clap::Args;
use pqvcs_cli_core::display::{escape, utf8_or_escape};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::{IndexedOp, OpIndex};
use pqvcs_cli_core::prefs::{LayeredPreferences, LogTemplate, PrefKey};
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_engine::commands::log_graph::GraphStyle;
use pqvcs_cli_engine::commands::log_graph::RenderOptions;
use pqvcs_cli_engine::commands::log_helpers::{format_stat_bar, type_name};
use pqvcs_cli_engine::diff_search::DiffFilter;
use pqvcs_cli_engine::revset::{self, DateBound, RevsetContext};
use pqvcs_cli_engine::wc::state::Entry;
use pqvcs_cli_engine::wc::tree::{EmptyDirs, TreeCache};
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::mapping::{self, Mapping};
use pqvcs_cli_inspect::commands::log::format::resolve_render_options;
use pqvcs_cli_inspect::commands::log::{format_time, hex_prefix, prefix, GraphStyleArg};
use pqvcs_cli_runtime::term::{
    format_timestamp, format_utc_time, shortest_unique_prefixes, Presentation, Style,
    MIN_UNIQUE_PREFIX,
};
use pqvcs_cli_runtime::trust::TrustStore;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyId, Profile, SigAlgorithm};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{parse_commit_body, GitCommitRecord, GitSyncRecord, ObjectFormat, Origin};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::{FsStore, ObjectStore};
use pqvcs_kernel::KernelError;
use pqvcs_keystore::{device_entry_name, KeyStore, KeyStoreError};
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;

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
    let mut guard = pqvcs_cli_core::env::EnvGuard::new();
    guard.remove("NO_COLOR");
    assert!(pqvcs_cli_core::env::var_os("NO_COLOR").is_none());
    guard.set("NO_COLOR", "1");
    assert!(pqvcs_cli_core::env::var_os("NO_COLOR").is_some());
}

#[test]
fn format_stat_bar_styles_added_and_deleted_segments() {
    assert_eq!(format_stat_bar(0, 0, Style::plain()), "");
    assert_eq!(format_stat_bar(0, 0, Style::colored()), "");

    let plain = format_stat_bar(3, 2, Style::plain());
    assert_eq!(plain, "+++--");
    assert!(!plain.as_bytes().contains(&0x1b));

    let colored = format_stat_bar(3, 2, Style::colored());
    assert_eq!(colored, "\x1b[32m+++\x1b[0m\x1b[31m--\x1b[0m");

    let add_only = format_stat_bar(2, 0, Style::colored());
    assert_eq!(add_only, "\x1b[32m++\x1b[0m");

    let del_only = format_stat_bar(0, 4, Style::colored());
    assert_eq!(del_only, "\x1b[31m----\x1b[0m");

    let scaled = format_stat_bar(100, 1, Style::colored());
    assert!(scaled.contains("\x1b[32m"));
    assert!(scaled.contains("\x1b[31m-\x1b[0m"));
}
