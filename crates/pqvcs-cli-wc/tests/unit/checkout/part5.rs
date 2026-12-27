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
#[cfg(unix)]
#[test]
fn settled_prepass_skips_step3_read_and_falls_back_on_racy_or_modified_or_missing_object() {
    let mut f = setup();
    let initial_files = [
        ("a.txt", b"alpha-01".as_slice()),
        ("b.txt", b"bravo-02".as_slice()),
        ("c.txt", b"charl-03".as_slice()),
        ("d.txt", b"delta-04".as_slice()),
        ("e.txt", b"echoo-05".as_slice()),
        ("f.txt", b"foxtr-06".as_slice()),
    ];
    for (p, data) in initial_files {
        write(&f, p, data);
    }
    // Let files settle past FAST_PATH_MARGIN_NS (2s), then snapshot (like `ord status`)
    // so `.ord/wc-state` records settled Unix fingerprints with `written_ms > ctime_ns + 2s`.
    std::thread::sleep(Duration::from_millis(2200));
    assert!(snap(&mut f));

    // Part 1: Settled regular files with matching wc-state fingerprints and
    // present store objects skip Step 3 disk reads AND reuse Step 3 in Step 4.
    let mut map1 = current_flat(&f);
    map1 = with(map1, "a.txt", Some(file(&f, b"alpha-v2")));
    map1 = with(map1, "b.txt", Some(file(&f, b"bravo-v2")));
    let to1 = tree_of(&f, &map1);
    checkout_probe::reset();
    let r1 = go(&mut f, &to1);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 2);
    assert!(r1.rescues.is_empty());
    assert_eq!(
        c1.settled_prepass_hits, 2,
        "settled files should hit Step 3 fast path: {c1:?}"
    );
    assert_eq!(
        c1.recheck_hits, 2,
        "settled files should also reuse Step 3 in Step 4: {c1:?}"
    );
    assert_eq!(
        c1.file_reads, 0,
        "settled files should require zero working-copy file reads: {c1:?}"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"alpha-v2");
    assert_eq!(read(&f, "b.txt").unwrap(), b"bravo-v2");

    // Part 2: A file just written by Part 1 has a racy ctime_ns within
    // FAST_PATH_MARGIN_NS, so it must fall back to full disk reads in Step 3
    // and Step 4.
    let mut map2 = current_flat(&f);
    map2 = with(map2, "a.txt", Some(file(&f, b"alpha-v3")));
    let to2 = tree_of(&f, &map2);
    checkout_probe::reset();
    let r2 = go(&mut f, &to2);
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 1);
    assert_eq!(
        c2.settled_prepass_hits, 0,
        "racy file must not hit Step 3 settled fast path: {c2:?}"
    );
    assert_eq!(
        c2.file_reads, 2,
        "racy file must be read in both Step 3 and Step 4: {c2:?}"
    );

    // Part 3: Modified content with preserved mtime_ns and size still updates
    // ctime_ns on Unix, forcing Step 3 fallback and rescue.
    let c_path = root(&f).join("c.txt");
    let c_mtime = fs::metadata(&c_path).unwrap().modified().unwrap();
    fs::write(&c_path, b"MODIF-03").unwrap();
    File::options()
        .write(true)
        .open(&c_path)
        .unwrap()
        .set_modified(c_mtime)
        .unwrap();
    let mut map3 = current_flat(&f);
    map3 = with(map3, "c.txt", Some(file(&f, b"charl-v2")));
    let to3 = tree_of(&f, &map3);
    checkout_probe::reset();
    let r3 = go(&mut f, &to3);
    let c3 = checkout_probe::counts();
    assert_eq!(c3.settled_prepass_hits, 0);
    assert!(c3.file_reads >= 1);
    assert_eq!(
        r3.rescues.len(),
        1,
        "modified c.txt must be rescued: {r3:?}"
    );
    assert_eq!(
        content_in(&f, &r3.rescues[0].revision, "c.txt").unwrap(),
        b"MODIF-03"
    );

    // Part 4: Changed inode (atomic rename replacement with same size & mtime)
    // must miss Step 3 settled fast path and rescue the replacement bytes.
    let d_path = root(&f).join("d.txt");
    let d_mtime = fs::metadata(&d_path).unwrap().modified().unwrap();
    let d_tmp = root(&f).join(".tmp-replace-d");
    fs::write(&d_tmp, b"INODE-04").unwrap();
    File::options()
        .write(true)
        .open(&d_tmp)
        .unwrap()
        .set_modified(d_mtime)
        .unwrap();
    #[allow(clippy::disallowed_methods)]
    fs::rename(&d_tmp, &d_path).unwrap();
    let mut map4 = current_flat(&f);
    map4 = with(map4, "d.txt", Some(file(&f, b"delta-v2")));
    let to4 = tree_of(&f, &map4);
    checkout_probe::reset();
    let r4 = go(&mut f, &to4);
    let c4 = checkout_probe::counts();
    assert_eq!(c4.settled_prepass_hits, 0);
    assert!(c4.file_reads >= 1);
    assert_eq!(
        r4.rescues.len(),
        1,
        "replaced-inode d.txt must be rescued: {r4:?}"
    );
    assert_eq!(
        content_in(&f, &r4.rescues[0].revision, "d.txt").unwrap(),
        b"INODE-04"
    );

    // Part 5: Missing store object forces Step 3 fallback even when the disk
    // fingerprint is settled and unchanged, re-storing the missing blob.
    let old_e_id = WcState::load(&f.repo)
        .unwrap()
        .records
        .get(b"e.txt".as_slice())
        .unwrap()
        .state
        .disk_content()
        .unwrap()
        .clone();
    let digest_hex = hex::encode(old_e_id.digest());
    let obj_path = f
        .repo
        .dir()
        .join("objects")
        .join(old_e_id.alg().name())
        .join(&digest_hex[..2])
        .join(&digest_hex[2..]);
    assert!(obj_path.exists(), "expected object file at {obj_path:?}");
    fs::remove_file(&obj_path).unwrap();
    assert!(!f.repo.store().contains(&old_e_id).unwrap());

    let mut map5 = current_flat(&f);
    map5 = with(map5, "e.txt", Some(file(&f, b"echoo-v2")));
    let to5 = tree_of(&f, &map5);
    checkout_probe::reset();
    let r5 = go(&mut f, &to5);
    let c5 = checkout_probe::counts();
    assert_eq!(r5.written.len(), 1);
    assert_eq!(
        c5.settled_prepass_hits, 0,
        "missing store object must disable Step 3 fast path: {c5:?}"
    );
    assert!(c5.file_reads >= 1);
    assert!(
        f.repo.store().contains(&old_e_id).unwrap(),
        "fallback Step 3 read must re-store the missing object before replacing e.txt"
    );

    // Part 6: Older wc-state record without fingerprint metadata falls back to
    // reading from disk in Step 3.
    let mut state = WcState::load(&f.repo).unwrap();
    state
        .records
        .get_mut(b"f.txt".as_slice())
        .unwrap()
        .fingerprint = None;
    state.save(&f.repo).unwrap();

    let mut map6 = current_flat(&f);
    map6 = with(map6, "f.txt", Some(file(&f, b"foxtr-v2")));
    let to6 = tree_of(&f, &map6);
    checkout_probe::reset();
    let r6 = go(&mut f, &to6);
    let c6 = checkout_probe::counts();
    assert_eq!(r6.written.len(), 1);
    assert_eq!(c6.settled_prepass_hits, 0);
    assert_eq!(
        c6.file_reads, 1,
        "record without fingerprint must read in Step 3 (and reuse in Step 4): {c6:?}"
    );
}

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
