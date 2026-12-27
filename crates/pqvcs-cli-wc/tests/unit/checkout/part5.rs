#![allow(unused_imports)]
use super::helpers::{
    assert_checkout_differential, canonical_wc_state, case_transition_scenario, content_in,
    crash_before_changes, current_flat, dir_entries, fixed_wc_records, measure_drop,
    measure_one_leaf, measure_replacement, measure_subtree_leaves, measure_subtree_root,
    pending_obstructed_scenario, print_scaling_measurement, resume_left_scenario,
    run_checkout_once, scaling_records, serialized_records, set_listable, tree_of, with,
    with_folding, with_reasons, LegacyDropGuard, APFS, NTFS,
};
use crate::test_support::{
    assert_no_temp_files, blob, current_tree, file, go, read, record_restore, root, setup,
    snap_changed as snap, write,
};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::test_support::Fixture;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::portable::{NameFolding, Normalization, Problem};
use pqvcs_cli_core::wc::state::{
    self, Entry, PathState, WcFingerprint, WcRecord, WcRecords, WcState,
};
use pqvcs_cli_core::wc::tree::{build_tree, EmptyDirs, TreeCache};
use pqvcs_cli_wc::wc::checkout::dir_cache::probe::checkout_probe;
use pqvcs_cli_wc::wc::checkout::dir_cache::{self, DirCache};
use pqvcs_cli_wc::wc::checkout::fault::{self, Point};
#[cfg(unix)]
use pqvcs_cli_wc::wc::checkout::os_name_for_unix;
use pqvcs_cli_wc::wc::checkout::plan::{name_problem_for_platform, plan_and_diff_trees, Plan};
use pqvcs_cli_wc::wc::checkout::sync::PendingSync;
use pqvcs_cli_wc::wc::checkout::sync::{self, SyncPool, SYNC_WORKERS};
use pqvcs_cli_wc::wc::checkout::{
    abs_path, checkout, checkout_with_state, clash_losers, conflict_render_probe, drop_probe,
    drop_records, drop_records_keeping, format_marker, is_real_dir, legacy_drop,
    listing_has_folded_name, load_flat, marker_path, os_bytes, parse_marker, put_path, reason,
    rescue_parent, resume_report, retry_pending_report, same_entry, temp_path, Action,
    CheckoutReport, Ctx, Listing, Marker, MarkerDirty, PreparedWrite, Staged,
};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

#[test]
fn macos_rejects_non_utf8_names_as_not_utf8_while_linux_allows_raw_bytes() {
    assert_eq!(
        name_problem_for_platform(b"nonutf8-\xff", false, true),
        Some(Problem::NotUtf8)
    );
    assert_eq!(
        name_problem_for_platform(b"nonutf8-\xff", false, false),
        None
    );
    assert_eq!(
        name_problem_for_platform(b"nonutf8-\xff", true, false),
        Some(Problem::NotUtf8)
    );
    assert_eq!(name_problem_for_platform(b"CON", false, true), None);
    assert_eq!(
        name_problem_for_platform(b"CON", true, false),
        Some(Problem::ReservedName)
    );
    assert_eq!(name_problem_for_platform(b"valid.txt", false, true), None);

    #[cfg(unix)]
    {
        assert!(os_name_for_unix(b"nonutf8-\xff", true).is_none());
        assert!(os_name_for_unix(b"nonutf8-\xff", false).is_some());
        assert!(os_name_for_unix(b"valid.txt", true).is_some());
        assert!(os_name_for_unix(b".git", true).is_none());
        assert!(os_name_for_unix(b".git", false).is_none());
    }
}
