#![cfg(unix)]
#![allow(unused_imports)]
use super::helpers::{
    assert_checkout_differential, canonical_wc_state, case_transition_scenario, content_in,
    crash_before_changes, current_flat, dir_entries, fixed_wc_records, measure_drop,
    measure_one_leaf, measure_replacement, measure_subtree_leaves, measure_subtree_root,
    pending_obstructed_scenario, print_scaling_measurement, resume_left_scenario,
    run_checkout_once, scaling_records, serialized_records, set_listable, tree_of, with,
    with_folding, with_reasons, LegacyDropGuard,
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

use pqvcs_cli_wc::wc::checkout::dir_cache::{
    configured_dir_fd_cache_cap, dir_fd_cache_cap_for_nofile, DirFdCache, DirLookup,
    DEFAULT_DIR_FD_CACHE_CAP, MAX_DIR_FD_CACHE_CAP, MIN_DIR_FD_CACHE_CAP,
};

const NTFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::None,
};

const APFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::Canonical,
};

#[test]
fn configured_dir_fd_cache_cap_scales_with_rlimit_and_honors_override() {
    struct CapReset;
    impl Drop for CapReset {
        fn drop(&mut self) {
            checkout_probe::set_dir_fd_cache_cap(None);
        }
    }
    let _reset = CapReset;

    // Fallback when soft limit is unavailable (RLIM_INFINITY / None).
    assert_eq!(dir_fd_cache_cap_for_nofile(None), DEFAULT_DIR_FD_CACHE_CAP);

    // Below 512: reserve half the soft limit, clamped to lower floor of 64.
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(0)), MIN_DIR_FD_CACHE_CAP);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(64)), MIN_DIR_FD_CACHE_CAP);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(100)), MIN_DIR_FD_CACHE_CAP);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(128)), 64);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(256)), 128);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(400)), 200);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(511)), 255);

    // At or above 512: reserve 256 descriptors for staging/sync/repo/std streams.
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(512)), 256);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(1024)), 768);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(4096)), 3840);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(4352)), 4096);

    // Upper ceiling clamp at 4096.
    assert_eq!(
        dir_fd_cache_cap_for_nofile(Some(8192)),
        MAX_DIR_FD_CACHE_CAP
    );
    assert_eq!(
        dir_fd_cache_cap_for_nofile(Some(u64::MAX)),
        MAX_DIR_FD_CACHE_CAP
    );

    // Default cap queries live RLIMIT_NOFILE and stays within [64, 4096].
    checkout_probe::set_dir_fd_cache_cap(None);
    let live_cap = configured_dir_fd_cache_cap();
    assert!(
        (MIN_DIR_FD_CACHE_CAP..=MAX_DIR_FD_CACHE_CAP).contains(&live_cap),
        "live configured cap {live_cap} out of [{MIN_DIR_FD_CACHE_CAP}, {MAX_DIR_FD_CACHE_CAP}]"
    );

    // Test override takes precedence.
    checkout_probe::set_dir_fd_cache_cap(Some(3));
    assert_eq!(configured_dir_fd_cache_cap(), 3);
}

#[test]
fn dir_fd_cache_lru_order_eviction_counts_and_emfile_shrink_retry() {
    struct ProbeReset;
    impl Drop for ProbeReset {
        fn drop(&mut self) {
            checkout_probe::set_next_dir_open_errno(None);
        }
    }
    let _reset = ProbeReset;

    let f = setup();
    let wc_root = root(&f);
    for i in 0..8 {
        fs::create_dir_all(wc_root.join(format!("d{i}"))).unwrap();
    }

    let mut cache = DirFdCache::new(&wc_root, 3).unwrap();
    checkout_probe::reset();

    // Fill cache to capacity: LRU tail is d0, MRU head is d2.
    assert!(matches!(
        cache.resolve(&wc_root, b"d0").unwrap(),
        DirLookup::Dir(_)
    ));
    assert!(matches!(
        cache.resolve(&wc_root, b"d1").unwrap(),
        DirLookup::Dir(_)
    ));
    assert!(matches!(
        cache.resolve(&wc_root, b"d2").unwrap(),
        DirLookup::Dir(_)
    ));
    assert_eq!(cache.len(), 3);
    assert_eq!(checkout_probe::counts().dir_fd_evictions, 0);

    // Promote d0 to MRU via cache hit; now d1 is the LRU tail.
    assert!(matches!(
        cache.resolve(&wc_root, b"d0").unwrap(),
        DirLookup::Dir(_)
    ));
    assert_eq!(checkout_probe::counts().dir_fd_evictions, 0);

    // Inserting d3 must evict d1 (the LRU tail), keeping d0, d2, d3.
    assert!(matches!(
        cache.resolve(&wc_root, b"d3").unwrap(),
        DirLookup::Dir(_)
    ));
    assert_eq!(cache.len(), 3);
    assert!(cache.contains(b"d0"));
    assert!(!cache.contains(b"d1"));
    assert!(cache.contains(b"d2"));
    assert!(cache.contains(b"d3"));
    assert_eq!(checkout_probe::counts().dir_fd_evictions, 1);

    // Exact-verified hit also promotes d2 to MRU, making d0 the LRU tail.
    cache.mark_exact_verified(b"d2");
    assert!(cache.is_exact_verified(b"d2"));
    assert!(matches!(
        cache.resolve(&wc_root, b"d4").unwrap(),
        DirLookup::Dir(_)
    ));
    assert!(!cache.contains(b"d0"));
    assert!(cache.contains(b"d2"));
    assert!(cache.contains(b"d3"));
    assert!(cache.contains(b"d4"));
    assert_eq!(checkout_probe::counts().dir_fd_evictions, 2);

    // Verify EMFILE shrink-and-retry: with 6 cached entries (cap 8), an EMFILE
    // on openat evicts half (3 LRU entries), shrinks cap to 3, retries once,
    // and inserts the new entry while keeping len <= shrunk cap.
    let mut cache2 = DirFdCache::new(&wc_root, 8).unwrap();
    checkout_probe::reset();
    for i in 0..6 {
        let name = format!("d{i}");
        assert!(matches!(
            cache2.resolve(&wc_root, name.as_bytes()).unwrap(),
            DirLookup::Dir(_)
        ));
    }
    assert_eq!(cache2.len(), 6);
    assert_eq!(cache2.cap(), 8);

    #[cfg(target_os = "linux")]
    let fd_count = || fs::read_dir("/proc/self/fd").unwrap().count();
    #[cfg(target_os = "linux")]
    let fds_before_emfile = fd_count();

    checkout_probe::set_next_dir_open_errno(Some(rustix::io::Errno::MFILE));
    assert!(matches!(
        cache2.resolve(&wc_root, b"d6").unwrap(),
        DirLookup::Dir(_)
    ));
    assert_eq!(
        cache2.cap(),
        3,
        "cap should shrink to half the cached count"
    );
    assert_eq!(cache2.len(), 3, "len must stay within shrunk cap");
    assert!(cache2.contains(b"d6"));
    assert!(!cache2.contains(b"d0"));
    assert!(!cache2.contains(b"d1"));
    assert!(!cache2.contains(b"d2"));
    assert_eq!(
        checkout_probe::counts().dir_fd_evictions,
        4,
        "3 evicted on EMFILE + 1 evicted on inserting d6 into shrunk cap=3"
    );

    #[cfg(target_os = "linux")]
    {
        let fds_after_emfile = fd_count();
        assert!(
            fds_after_emfile <= fds_before_emfile,
            "evicted FDs must be closed without leaking: before={fds_before_emfile}, after={fds_after_emfile}"
        );
    }

    // Verify ENFILE also shrinks cap further (3 -> evict 1 -> cap=2) and retries.
    checkout_probe::set_next_dir_open_errno(Some(rustix::io::Errno::NFILE));
    assert!(matches!(
        cache2.resolve(&wc_root, b"d7").unwrap(),
        DirLookup::Dir(_)
    ));
    assert_eq!(cache2.cap(), 2);
    assert_eq!(cache2.len(), 2);
    assert!(cache2.contains(b"d7"));
}

#[test]
fn dir_fd_cache_invalidate_evicts_folded_aliases_and_clears_exact_verified() {
    let f = setup();
    let wc_root = root(&f);
    for rel in [
        "Dir",
        "dir",
        "dir/sub",
        "DIR/sub/leaf",
        "dir2",
        "other/dir",
        "cafe\u{0301}",
        "cafe\u{0301}/sub",
        "cafe2",
    ] {
        fs::create_dir_all(wc_root.join(rel)).unwrap();
    }

    let mut cache = DirFdCache::new(&wc_root, 64).unwrap();
    assert!(cache.is_exact_verified(b""));

    // Case-folding (NTFS): invalidating `Dir` evicts `Dir`, `dir`, and folded
    // descendants while preserving siblings and unrelated prefixes.
    for d in [
        b"Dir".as_slice(),
        b"dir",
        b"dir/sub",
        b"DIR/sub/leaf",
        b"dir2",
        b"other/dir",
    ] {
        assert!(matches!(
            cache.resolve(&wc_root, d).unwrap(),
            DirLookup::Dir(_)
        ));
        assert!(!cache.is_exact_verified(d));
        cache.mark_exact_verified(d);
        assert!(cache.is_exact_verified(d));
    }
    cache.invalidate(b"Dir", NTFS);
    for evicted in [b"Dir".as_slice(), b"dir", b"dir/sub", b"DIR/sub/leaf"] {
        assert!(!cache.contains(evicted));
        assert!(!cache.is_exact_verified(evicted));
    }
    assert!(cache.contains(b"dir2"));
    assert!(cache.is_exact_verified(b"dir2"));
    assert!(cache.contains(b"other/dir"));
    assert!(cache.is_exact_verified(b"other/dir"));

    // Normalization-folding (APFS): invalidating NFC evicts NFD alias and
    // descendants while preserving unrelated siblings.
    for d in [
        "cafe\u{0301}".as_bytes(),
        "cafe\u{0301}/sub".as_bytes(),
        b"cafe2".as_slice(),
    ] {
        assert!(matches!(
            cache.resolve(&wc_root, d).unwrap(),
            DirLookup::Dir(_)
        ));
        cache.mark_exact_verified(d);
    }
    cache.invalidate("Caf\u{00e9}".as_bytes(), APFS);
    assert!(!cache.contains("cafe\u{0301}".as_bytes()));
    assert!(!cache.is_exact_verified("cafe\u{0301}".as_bytes()));
    assert!(!cache.contains("cafe\u{0301}/sub".as_bytes()));
    assert!(!cache.is_exact_verified("cafe\u{0301}/sub".as_bytes()));
    assert!(cache.contains(b"cafe2"));
    assert!(cache.is_exact_verified(b"cafe2"));

    // Exact-byte mode: invalidating `Dir` keeps `dir` and `dir/sub`.
    let exact = NameFolding::default();
    fs::create_dir_all(wc_root.join("Dir/sub")).unwrap();
    for d in [b"Dir".as_slice(), b"Dir/sub", b"dir", b"dir/sub"] {
        assert!(matches!(
            cache.resolve(&wc_root, d).unwrap(),
            DirLookup::Dir(_)
        ));
        cache.mark_exact_verified(d);
    }
    cache.invalidate(b"Dir", exact);
    assert!(!cache.contains(b"Dir"));
    assert!(!cache.contains(b"Dir/sub"));
    assert!(cache.contains(b"dir"));
    assert!(cache.is_exact_verified(b"dir"));
    assert!(cache.contains(b"dir/sub"));
    assert!(cache.is_exact_verified(b"dir/sub"));

    // Empty path clears the entire cache.
    cache.invalidate(b"", APFS);
    assert_eq!(cache.len(), 0);
    assert!(!cache.is_exact_verified(b"dir"));
    assert!(cache.is_exact_verified(b""));
}

#[test]
fn make_parents_caches_exact_spelling_on_folding_volumes_and_reverifies_on_invalidation() {
    let mut f = setup();
    fs::create_dir_all(root(&f).join("dir/sub")).unwrap();
    fs::create_dir_all(root(&f).join("dir/sub2")).unwrap();

    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    ctx.folding = APFS;

    // First write into existing `dir/sub` verifies `dir` and `dir/sub` once.
    assert_eq!(ctx.make_parents(b"dir/sub/f1.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 2);
    assert!(ctx.dir_cache.is_exact_verified(b"dir"));
    assert!(ctx.dir_cache.is_exact_verified(b"dir/sub"));

    // Subsequent sibling writes into `dir/sub` hit the O(1) fast path without
    // re-running `other_alias_of`.
    assert_eq!(ctx.make_parents(b"dir/sub/f2.txt").unwrap(), Ok(()));
    assert_eq!(ctx.make_parents(b"dir/sub/f3.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 2);

    // Writing into sibling directory `dir/sub2` reuses exact-verified `dir`
    // and only checks `dir/sub2` once.
    assert_eq!(ctx.make_parents(b"dir/sub2/f4.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 3);
    assert_eq!(ctx.make_parents(b"dir/sub2/f5.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 3);

    // Invalidating `dir/sub` clears its exact-verified state so the next write
    // re-verifies `dir/sub` (while `dir` remains verified).
    ctx.invalidate_dir_cache(b"dir/sub");
    assert!(!ctx.dir_cache.is_exact_verified(b"dir/sub"));
    assert!(ctx.dir_cache.is_exact_verified(b"dir"));
    assert_eq!(ctx.make_parents(b"dir/sub/f6.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 4);
    assert_eq!(ctx.make_parents(b"dir/sub/f7.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 4);

    // `clear_alias_dir` removes the empty directory and invalidates its cache
    // entry, forcing `make_parents` to recreate and re-cache it cleanly.
    assert!(ctx.clear_alias_dir(b"dir/sub").unwrap());
    assert!(!ctx.dir_cache.contains(b"dir/sub"));
    assert!(!ctx.dir_cache.is_exact_verified(b"dir/sub"));
    assert_eq!(ctx.make_parents(b"dir/sub/f8.txt").unwrap(), Ok(()));
    assert!(ctx.dir_cache.is_exact_verified(b"dir/sub"));
    assert_eq!(ctx.make_parents(b"dir/sub/f9.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 4);
}

#[test]
fn search_only_ancestor_checkout_succeeds_under_apfs_folding() {
    use super::helpers::{current_flat, tree_of, with, with_folding};
    use crate::test_support::{file, read, record_restore, snap_changed as snap, write};
    use std::os::unix::fs::PermissionsExt;

    let mut f = with_folding(setup(), APFS);
    write(&f, "private/docs/notes.txt", b"old");
    assert!(snap(&mut f));

    let map = with(
        current_flat(&f),
        "private/docs/notes.txt",
        Some(file(&f, b"new")),
    );
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    let private = root(&f).join("private");
    let docs = private.join("docs");
    fs::set_permissions(&docs, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o100)).unwrap();
    if File::open(&private).is_ok() {
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    fault::set(|p| *p == Point::PathDone(1));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(
        read(&f, "private/docs/notes.txt").unwrap(),
        b"new",
        "{crashed:?}"
    );

    pqvcs_cli_core::repo::dir_flush_log::take();
    let resumed = resume_report(&f.repo, &mut f.idx, &f.device);
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    let report = resumed.unwrap().unwrap();
    assert!(report.written.is_empty());
    assert!(report.removed.is_empty());
    assert!(!marker_path(&f.repo).exists());

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    assert!(
        flushed.contains(&docs),
        "expected {docs:?} flush: {flushed:?}"
    );
    assert!(
        !flushed.contains(&private),
        "unchanged search-only ancestor {private:?} should not be flushed: {flushed:?}"
    );
}

#[test]
fn search_only_mutated_parent_fails_closed_under_apfs_folding() {
    use super::helpers::{current_flat, tree_of, with, with_folding};
    use crate::test_support::{file, read, record_restore, snap_changed as snap, write};
    use std::os::unix::fs::PermissionsExt;

    let mut f = with_folding(setup(), APFS);
    write(&f, "private/keep.txt", b"keep");
    assert!(snap(&mut f));

    let map = with(
        current_flat(&f),
        "private/sub/new.txt",
        Some(file(&f, b"new")),
    );
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    let private = root(&f).join("private");
    fs::set_permissions(&private, fs::Permissions::from_mode(0o300)).unwrap();
    if File::open(&private).is_ok() {
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    fault::set(|p| *p == Point::PathDone(1));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(
        read(&f, "private/sub/new.txt").as_deref(),
        Some(b"new".as_slice()),
        "{crashed:?}"
    );

    let blocked = resume_report(&f.repo, &mut f.idx, &f.device);
    let still_marked = marker_path(&f.repo).exists();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        matches!(
            blocked,
            Err(CliError::Io { ref path, ref source })
                if path == &private && source.kind() == io::ErrorKind::PermissionDenied
        ),
        "expected PermissionDenied flushing changed parent {private:?}, got {blocked:?}"
    );
    assert!(still_marked, "marker must remain when barrier fails");

    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(report.written.is_empty());
    assert!(!marker_path(&f.repo).exists());
}
