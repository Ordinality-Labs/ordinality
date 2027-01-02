use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::parallel::{
    last_scan_bg_threads, last_scan_lookup_searches, last_scan_preread_fallbacks,
    last_scan_preread_files, set_preread_budget_override,
};
use pqvcs_kernel::chunk::CHUNK_THRESHOLD;

use super::*;

struct PrereadBudgetGuard;

impl PrereadBudgetGuard {
    fn set(limit: usize) -> Self {
        set_preread_budget_override(Some(limit));
        Self
    }
}

impl Drop for PrereadBudgetGuard {
    fn drop(&mut self) {
        set_preread_budget_override(None);
    }
}

const FIXED_CHANGE_TIME: u64 = 1_700_000_000_000;

fn run_scan(
    f: &Fixture,
    workers: usize,
    min_entries: usize,
    base_tree: Option<&ObjectId>,
) -> RevisionScan {
    let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    scan_revision_with_store_and_rules_configured(
        &f.repo,
        &f.idx,
        ExplicitView::LoadCurrent,
        &[],
        &[],
        &[],
        &overlay,
        ScanTimestamp::Explicit(FIXED_CHANGE_TIME),
        GitWcRules::default(),
        None,
        true,
        SnapshotRetention::FOR_STATUS,
        base_tree,
        Some(workers),
        min_entries,
    )
    .unwrap()
}

#[test]
fn old_tree_state_unified_lookup_runs_one_binary_search_per_clean_file() {
    let mut f = setup();
    // 10 subdirs x 15 files + 150 flat root files = 300 files (exercises both
    // subdir work items and flat-directory WorkItem::Chunk batches).
    let mut total_files = 0usize;
    for d in 0..10usize {
        for i in 0..15usize {
            write(
                &f,
                &format!("sub_{d:02}/f_{i:02}.txt"),
                format!("sub-{d}-{i}").as_bytes(),
            );
            total_files = total_files.saturating_add(1);
        }
    }
    for i in 0..150usize {
        write(
            &f,
            &format!("root_{i:03}.txt"),
            format!("root-{i}").as_bytes(),
        );
        total_files = total_files.saturating_add(1);
    }

    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    // Advance written_ms past the racy-clean window so all 300 files take the
    // clean fresh fast path (and verify zero file opens).
    let mut s = state(&f);
    s.written_ms = s.written_ms.saturating_add(10_000);
    s.save(&f.repo).unwrap();

    // Sequential scan on synchronized OldTree::State fast path: 1 binary search per file.
    reset_file_open_count();
    let serial = run_scan(&f, 1, 0, None);
    let serial_searches = last_scan_lookup_searches();
    assert_eq!(file_open_count(), 0);
    assert!(serial.changed.is_none());
    assert_eq!(last_scan_bg_threads(), 0);
    assert_eq!(
        serial_searches, total_files,
        "sequential OldTree::State scan must run 1 binary search per clean file"
    );

    // Parallel scan on synchronized OldTree::State fast path: 1 binary search per file.
    reset_file_open_count();
    let par = run_scan(&f, 4, 0, None);
    let par_searches = last_scan_lookup_searches();
    assert_eq!(file_open_count(), 0);
    assert!(par.changed.is_none());
    assert!(last_scan_bg_threads() > 0);
    assert_eq!(
        par_searches, total_files,
        "parallel OldTree::State scan must run 1 binary search per clean file"
    );

    // Explicit base_tree forces OldTree::Flattened fallback: 2 binary searches per file.
    let (_, cur_change) = current_change(&f);
    let flattened = run_scan(&f, 1, 0, Some(&cur_change.tree));
    let flattened_searches = last_scan_lookup_searches();
    assert!(flattened.changed.is_none());
    assert_eq!(
        flattened_searches,
        total_files.saturating_mul(2),
        "OldTree::Flattened fallback runs separate lookups for old tree and state records"
    );
}

#[cfg(unix)]
#[test]
fn emfile_and_enfile_fallback_preserves_scan_results() {
    use rustix::io::Errno;

    let mut f = setup();
    write(&f, ".gitignore", b"*.ign\n");
    write(&f, "clean.txt", b"clean");
    write(&f, "sub/a.txt", b"alpha");
    write(&f, "sub/b.txt", b"beta");
    write(&f, "skip.ign", b"ignored");
    let _ = std::os::unix::fs::symlink("clean.txt", root(&f).join("link_clean"));
    let _ = snap(&mut f);

    // Make one file dirty and add one untracked file.
    write(&f, "sub/a.txt", b"alpha-edited");
    write(&f, "sub/new.txt", b"new-file");

    // Normal listing acquires a scoped directory FD.
    let normal_listing = meta::list_dir_with_handle(&root(&f), dir_fd::DirAnchor::none()).unwrap();
    assert!(normal_listing.dir_fd.is_some());

    // Injected EMFILE/ENFILE falls back cleanly to fs::read_dir with dir_fd == None.
    for errno in [Errno::MFILE, Errno::NFILE] {
        meta::inject_next_dir_open_errno(Some(errno));
        let fallback_listing =
            meta::list_dir_with_handle(&root(&f), dir_fd::DirAnchor::none()).unwrap();
        assert!(
            fallback_listing.dir_fd.is_none(),
            "expected fallback dir_fd == None on {errno:?}"
        );
        let normal_names: Vec<_> = normal_listing
            .entries
            .iter()
            .map(|e| e.name.as_deref())
            .collect();
        let fallback_names: Vec<_> = fallback_listing
            .entries
            .iter()
            .map(|e| e.name.as_deref())
            .collect();
        assert_eq!(fallback_names, normal_names);
    }

    let baseline = run_scan(&f, 1, 0, None);
    for errno in [Errno::MFILE, Errno::NFILE] {
        meta::inject_next_dir_open_errno(Some(errno));
        let serial_fb = run_scan(&f, 1, 0, None);
        assert_eq!(serial_fb.changed, baseline.changed);
        assert_eq!(serial_fb.report.warnings, baseline.report.warnings);
        assert_eq!(serial_fb.state.records, baseline.state.records);

        meta::inject_next_dir_open_errno(Some(errno));
        let par_fb = run_scan(&f, 4, 0, None);
        assert_eq!(par_fb.changed, baseline.changed);
        assert_eq!(par_fb.report.warnings, baseline.report.warnings);
        assert_eq!(par_fb.state.records, baseline.state.records);
    }
}

#[cfg(unix)]
#[test]
fn dir_open_nofollow_rejects_directory_symlink() {
    let f = setup();
    write(&f, "real_dir/secret.txt", b"inside");
    let link_dir = root(&f).join("link_dir");
    std::os::unix::fs::symlink(root(&f).join("real_dir"), &link_dir).unwrap();

    // Direct list_dir_with_handle on a symlink must fail due to O_NOFOLLOW | O_DIRECTORY.
    let err = meta::list_dir_with_handle(&link_dir, dir_fd::DirAnchor::none())
        .err()
        .expect("O_NOFOLLOW must reject directory symlink");
    assert!(
        err.raw_os_error().is_some(),
        "expected OS errno when opening symlink with O_NOFOLLOW, got {err}"
    );

    // Both sequential and parallel scans classify link_dir as a symlink and never descend.
    let serial = run_scan(&f, 1, 0, None);
    let par = run_scan(&f, 4, 0, None);
    assert_eq!(serial.changed, par.changed);
    assert_eq!(serial.report.warnings, par.report.warnings);
    assert_eq!(serial.state.records, par.state.records);
    let entries = serial
        .snapshot_tree
        .as_ref()
        .unwrap()
        .entries
        .as_ref()
        .unwrap();
    assert_eq!(
        entries.get(b"link_dir".as_slice()).map(|e| e.kind),
        Some(EntryKind::Symlink)
    );
    assert!(entries.get(b"link_dir/secret.txt".as_slice()).is_none());
    assert!(entries.get(b"real_dir/secret.txt".as_slice()).is_some());
}

#[cfg(unix)]
#[test]
fn execute_only_nested_repo_matches_between_serial_and_parallel_scans() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = setup();
    write(&f, "nested/tracked.txt", b"keep-me");
    write(&f, "other/ok.txt", b"ok");
    let _ = snap(&mut f);

    let nested_dir = root(&f).join("nested");
    fs::create_dir(nested_dir.join(".git")).unwrap();
    fs::set_permissions(&nested_dir, fs::Permissions::from_mode(0o111)).unwrap();

    // Verify we are not running with root/CAP_DAC_OVERRIDE that bypasses 0111.
    let can_list = meta::list_dir_with_handle(&nested_dir, dir_fd::DirAnchor::none()).is_ok();
    let serial = run_scan(&f, 1, 0, None);
    let par = run_scan(&f, 4, 0, None);

    fs::set_permissions(&nested_dir, fs::Permissions::from_mode(0o755)).unwrap();

    if can_list {
        return;
    }

    assert_eq!(serial.changed, par.changed);
    assert_eq!(serial.report.warnings, par.report.warnings);
    assert_eq!(serial.state.records, par.state.records);
    assert!(
        serial.report.warnings.contains(&Warning::NestedRepository {
            path: b"nested".to_vec(),
        }),
        "expected NestedRepository warning, got {:?}",
        serial.report.warnings
    );
    assert!(
        serial
            .snapshot_tree
            .as_ref()
            .unwrap()
            .entries
            .as_ref()
            .unwrap()
            .get(b"nested/tracked.txt".as_slice())
            .is_some(),
        "tracked file inside execute-only nested repo must be preserved"
    );
}

#[test]
fn dirty_parallel_scan_runs_one_binary_search_per_entry_across_preread_and_fallback() {
    let mut f = setup();
    let mut total_entries = 0usize;
    for d in 0..4usize {
        for i in 0..5usize {
            write(
                &f,
                &format!("sub_{d}/f_{i}.txt"),
                format!("orig-{d}-{i}").as_bytes(),
            );
            total_entries = total_entries.saturating_add(1);
        }
    }
    // Track a large file (>= CHUNK_THRESHOLD) so modifying it exercises DirtyFile fallback.
    let large_orig = vec![b'A'; usize::try_from(CHUNK_THRESHOLD).unwrap() + 1024];
    write(&f, "sub_0/large.bin", &large_orig);
    total_entries = total_entries.saturating_add(1);

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("f_0.txt", root(&f).join("sub_1/link_a")).unwrap();
        total_entries = total_entries.saturating_add(1);
    }

    let r = snap_with(&mut f, &["sub_0/large.bin"]);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert!(r.too_large.is_empty(), "{:?}", r.too_large);

    // Dirty small files, the large file, the symlink, and add untracked files.
    for d in 0..4usize {
        for i in 0..5usize {
            write(
                &f,
                &format!("sub_{d}/f_{i}.txt"),
                format!("dirty-{d}-{i}-updated").as_bytes(),
            );
        }
    }
    let large_dirty = vec![b'B'; usize::try_from(CHUNK_THRESHOLD).unwrap() + 2048];
    write(&f, "sub_0/large.bin", &large_dirty);
    write(&f, "sub_2/untracked_new.txt", b"brand-new-file");
    total_entries = total_entries.saturating_add(1);

    #[cfg(unix)]
    {
        let link = root(&f).join("sub_1/link_a");
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("f_1.txt", &link).unwrap();
    }

    // 1. Serial baseline on synchronized OldTree::State.
    reset_file_open_count();
    let serial = run_scan(&f, 1, 0, None);
    let serial_opens = file_open_count();
    assert_eq!(last_scan_lookup_searches(), total_entries);

    // 2. Parallel scan with default budget: small dirty files pre-read in workers,
    // large file falls back to DirtyFile, still exactly 1 binary search per entry.
    reset_file_open_count();
    let par = run_scan(&f, 4, 0, None);
    let par_opens = file_open_count();
    let par_searches = last_scan_lookup_searches();
    assert!(last_scan_bg_threads() > 0);
    assert_eq!(last_scan_preread_files(), 21);
    assert_eq!(last_scan_preread_fallbacks(), 1);
    assert_eq!(par_opens, serial_opens);
    assert_eq!(
        par_searches, total_entries,
        "parallel dirty OldTree::State scan must run 1 binary search per entry"
    );
    assert_eq!(par.changed, serial.changed);
    assert_eq!(par.report.warnings, serial.report.warnings);
    assert_eq!(par.state.records, serial.state.records);

    // 3. Parallel scan with zero pre-read budget: every dirty entry falls back to
    // DirtyFile / DirtySymlink and reconstructs EntryLookup via lookup_from_indices
    // with still exactly 1 binary search per entry.
    {
        let _guard = PrereadBudgetGuard::set(0);
        reset_file_open_count();
        let par_fb = run_scan(&f, 4, 0, None);
        let par_fb_opens = file_open_count();
        let par_fb_searches = last_scan_lookup_searches();
        assert_eq!(last_scan_preread_files(), 0);
        assert_eq!(last_scan_preread_fallbacks(), 22);
        assert_eq!(par_fb_opens, serial_opens);
        assert_eq!(
            par_fb_searches, total_entries,
            "deferred DirtyFile/DirtySymlink fallback must not repeat binary searches"
        );
        assert_eq!(par_fb.changed, serial.changed);
        assert_eq!(par_fb.report.warnings, serial.report.warnings);
        assert_eq!(par_fb.state.records, serial.state.records);
    }

    // 4. Parallel dirty scan on OldTree::Flattened fallback: 2 binary searches per entry
    // (one lookup_entry in worker, zero in apply_dir_result).
    let (_, cur_change) = current_change(&f);
    let par_flat = run_scan(&f, 4, 0, Some(&cur_change.tree));
    assert_eq!(
        last_scan_lookup_searches(),
        total_entries.saturating_mul(2),
        "parallel dirty OldTree::Flattened scan must not repeat binary searches on coordinator"
    );
    assert_eq!(par_flat.changed, serial.changed);
}

#[cfg(unix)]
struct RetainedFdBudgetGuard;

#[cfg(unix)]
impl RetainedFdBudgetGuard {
    fn set(limit: usize) -> Self {
        dir_fd::set_retained_fd_budget_override(Some(limit));
        Self
    }
}

#[cfg(unix)]
impl Drop for RetainedFdBudgetGuard {
    fn drop(&mut self) {
        dir_fd::set_retained_fd_budget_override(None);
    }
}

#[cfg(unix)]
struct PostReadHookGuard;

#[cfg(unix)]
impl Drop for PostReadHookGuard {
    fn drop(&mut self) {
        meta::set_before_post_read_fstat_hook(None);
    }
}

#[cfg(unix)]
fn set_unix_mtime_secs(path: &Path, secs: i64) {
    use rustix::fs::{utimensat, AtFlags, Timespec, Timestamps, CWD};
    let ts = Timespec {
        tv_sec: secs,
        tv_nsec: 0,
    };
    utimensat(
        CWD,
        path,
        &Timestamps {
            last_access: ts,
            last_modification: ts,
        },
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .unwrap();
}

#[cfg(unix)]
fn make_test_scan_input<'a>(
    old: &'a FlatEntries,
    old_state: &'a WcState,
    include: &'a [Vec<u8>],
) -> ScanInput<'a> {
    use std::sync::atomic::AtomicUsize;

    ScanInput {
        max_new: 0,
        include,
        path_scope: Vec::new(),
        scope_folded: Vec::new(),
        old: old_tree::OldTree::Flattened(old),
        old_state,
        started: 0,
        symlinks_as_files: false,
        folding: NameFolding::default(),
        skip_paths: BTreeSet::new(),
        skip_folded: BTreeSet::new(),
        watch_seen: HashSet::new(),
        lookup_binary_searches: AtomicUsize::new(0),
    }
}

#[cfg(unix)]
fn make_test_scan<'a>(f: &'a Fixture, input: &'a ScanInput<'a>) -> Scan<'a> {
    Scan {
        batch: f.repo.store(),
        alg: f.repo.config().hash,
        params: ChunkerParams::default(),
        input,
        rules: IgnoreRules::new(),
        visited_old: Vec::new(),
        entry_delta: BTreeMap::new(),
        visited_records: Vec::new(),
        upserts: BTreeMap::new(),
        gains_freshness: false,
        seen: HashSet::new(),
        kept: Vec::new(),
        small_batch: Vec::new(),
        small_batch_bytes: 0,
        read_buf: Vec::new(),
        report: SnapshotReport::default(),
    }
}

#[cfg(unix)]
#[test]
fn post_open_fstat_records_replaced_file_mode_mtime_and_fingerprint() {
    use std::ffi::OsStr;
    use std::os::fd::AsFd;
    use std::os::unix::fs::PermissionsExt;

    use crate::wc::scan::parallel::{WalkEvent, WorkQueue};
    use crate::wc::scan::parallel_worker::classify_file;
    use crate::wc::state::{fingerprint_of_metadata, mtime_ns};

    let f = setup();
    let dir = root(&f);
    let target = dir.join("script.sh");
    fs::write(&target, b"12345678").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    set_unix_mtime_secs(&target, 1_700_000_100);

    let listing = meta::list_dir_with_handle(&dir, dir_fd::DirAnchor::none()).unwrap();
    let dir_borrowed = listing.dir_fd.as_ref().map(AsFd::as_fd);
    let pre_meta = meta::probe_entry_meta(&dir, dir_borrowed, OsStr::new("script.sh")).unwrap();
    let pre_mtime = pre_meta.mtime_ns();
    let pre_fp = pre_meta.fingerprint();

    // Replace the file with same-length content, executable mode, and a new mtime
    // after stat/probe_entry_meta but before open.
    fs::remove_file(&target).unwrap();
    fs::write(&target, b"abcdefgh").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    set_unix_mtime_secs(&target, 1_700_000_200);

    let post_meta = fs::symlink_metadata(&target).unwrap();
    let expected_mtime = mtime_ns(&post_meta);
    let expected_fp = fingerprint_of_metadata(&post_meta);
    assert_ne!(expected_mtime, pre_mtime);
    assert_ne!(expected_fp, pre_fp);

    // 1. Sequential path (Scan::file) records post-open mtime, Executable kind, and fingerprint.
    let old_entries = FlatEntries::default();
    let old_state = WcState::default();
    let include = Vec::new();
    let input = make_test_scan_input(&old_entries, &old_state, &include);
    let mut scan = make_test_scan(&f, &input);
    let anchor = dir_fd::DirAnchor::new(dir_borrowed, OsStr::new("script.sh"));
    let lookup = scan.input.lookup_entry(b"script.sh");
    scan.file(
        meta::LazyPath::Full(&target),
        anchor,
        b"script.sh",
        &pre_meta,
        lookup,
    )
    .unwrap();
    scan.flush_small_batch().unwrap();
    let rec = scan.upserts.get(b"script.sh".as_slice()).unwrap();
    assert_eq!(rec.mtime_ns, expected_mtime);
    assert_eq!(rec.fingerprint, expected_fp);
    assert!(matches!(
        &rec.state,
        PathState::Normal(e) if e.kind == EntryKind::Executable
    ));

    // 2. Parallel worker path (classify_file) records post-open mtime, Executable kind, and fingerprint.
    let queue = WorkQueue::new_with_budget(64 << 20);
    let mut events = Vec::new();
    let mut file_opens = 0usize;
    let mut dir_slot = dir_fd::DirFdSlot::new(listing.dir_fd);
    classify_file(
        &dir,
        &mut dir_slot,
        OsStr::new("script.sh"),
        b"script.sh",
        pre_meta,
        scan.input.lookup_entry(b"script.sh"),
        scan.input,
        &queue,
        &mut events,
        &mut file_opens,
    );
    assert_eq!(events.len(), 1);
    match &events[0] {
        WalkEvent::PreReadFile { blob, path, .. } => {
            assert_eq!(path, b"script.sh");
            assert_eq!(blob.size, 8);
            assert_eq!(blob.mtime, expected_mtime);
            assert_eq!(blob.kind, EntryKind::Executable);
            assert_eq!(blob.fingerprint, expected_fp);
        }
        _ => panic!("expected WalkEvent::PreReadFile"),
    }
}

#[cfg(unix)]
#[test]
fn mid_read_mutation_omits_fingerprint_in_serial_and_parallel() {
    use std::ffi::OsStr;
    use std::os::fd::AsFd;
    use std::os::unix::fs::PermissionsExt;

    use crate::wc::scan::parallel::{WalkEvent, WorkQueue};
    use crate::wc::scan::parallel_worker::classify_file;

    let f = setup();
    let dir = root(&f);
    let target = dir.join("mutated.txt");
    fs::write(&target, b"12345678").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();

    let listing = meta::list_dir_with_handle(&dir, dir_fd::DirAnchor::none()).unwrap();
    let dir_borrowed = listing.dir_fd.as_ref().map(AsFd::as_fd);
    let pre_meta = meta::probe_entry_meta(&dir, dir_borrowed, OsStr::new("mutated.txt")).unwrap();

    let old_entries = FlatEntries::default();
    let old_state = WcState::default();
    let include = Vec::new();

    // 1. Sequential path (Scan::file): mode/ctime change during read omits fingerprint.
    let _hook_guard = PostReadHookGuard;
    let target_clone = target.clone();
    meta::set_before_post_read_fstat_hook(Some(Box::new(move || {
        fs::set_permissions(&target_clone, fs::Permissions::from_mode(0o755)).unwrap();
    })));
    let input = make_test_scan_input(&old_entries, &old_state, &include);
    let mut scan = make_test_scan(&f, &input);
    let anchor = dir_fd::DirAnchor::new(dir_borrowed, OsStr::new("mutated.txt"));
    let lookup = scan.input.lookup_entry(b"mutated.txt");
    scan.file(
        meta::LazyPath::Full(&target),
        anchor,
        b"mutated.txt",
        &pre_meta,
        lookup,
    )
    .unwrap();
    scan.flush_small_batch().unwrap();
    let rec = scan.upserts.get(b"mutated.txt".as_slice()).unwrap();
    assert_eq!(
        rec.fingerprint, None,
        "mid-read mutation must omit WcFingerprint in sequential Scan::file"
    );

    // 2. Parallel path (classify_file): mtime change during read omits fingerprint.
    let target_clone = target.clone();
    meta::set_before_post_read_fstat_hook(Some(Box::new(move || {
        set_unix_mtime_secs(&target_clone, 1_700_000_999);
    })));
    let queue = WorkQueue::new_with_budget(64 << 20);
    let mut events = Vec::new();
    let mut file_opens = 0usize;
    let mut dir_slot = dir_fd::DirFdSlot::new(listing.dir_fd);
    classify_file(
        &dir,
        &mut dir_slot,
        OsStr::new("mutated.txt"),
        b"mutated.txt",
        pre_meta,
        scan.input.lookup_entry(b"mutated.txt"),
        scan.input,
        &queue,
        &mut events,
        &mut file_opens,
    );
    assert_eq!(events.len(), 1);
    match &events[0] {
        WalkEvent::PreReadFile { blob, .. } => {
            assert_eq!(
                blob.fingerprint, None,
                "mid-read mutation must omit WcFingerprint in parallel classify_file"
            );
        }
        _ => panic!("expected WalkEvent::PreReadFile"),
    }
}

#[cfg(unix)]
#[test]
fn unix_scans_anchor_dirs_files_and_symlinks_under_bounded_fd_budget() {
    let mut f = setup();
    for d in 0..8usize {
        for i in 0..4usize {
            write(
                &f,
                &format!("dir_{d:02}/f_{i}.txt"),
                format!("orig-{d}-{i}").as_bytes(),
            );
        }
        std::os::unix::fs::symlink("f_0.txt", root(&f).join(format!("dir_{d:02}/link_{d:02}")))
            .unwrap();
    }
    let large_orig = vec![b'X'; usize::try_from(CHUNK_THRESHOLD).unwrap() + 512];
    write(&f, "dir_00/large.bin", &large_orig);
    let _ = snap_with(&mut f, &["dir_00/large.bin"]);

    // Dirty files, large file, and symlinks across all subdirectories.
    for d in 0..8usize {
        write(
            &f,
            &format!("dir_{d:02}/f_0.txt"),
            format!("dirty-{d}").as_bytes(),
        );
        let link = root(&f).join(format!("dir_{d:02}/link_{d:02}"));
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("f_1.txt", &link).unwrap();
    }
    let large_dirty = vec![b'Y'; usize::try_from(CHUNK_THRESHOLD).unwrap() + 1024];
    write(&f, "dir_00/large.bin", &large_dirty);

    // 1. Sequential scan anchors child directories, dirty files, and dirty symlinks.
    meta::reset_at_op_counts();
    let serial = run_scan(&f, 1, 0, None);
    let (s_dirs, s_files, s_links) = meta::at_op_counts();
    assert!(s_dirs >= 8, "expected child dir openat calls, got {s_dirs}");
    assert!(s_files >= 9, "expected file openat calls, got {s_files}");
    assert!(
        s_links >= 8,
        "expected symlink readlinkat calls, got {s_links}"
    );

    // 2. Parallel scan with default budget anchors dirs, files, and symlinks.
    meta::reset_at_op_counts();
    let par = run_scan(&f, 4, 0, None);
    let (p_dirs, p_files, p_links) = meta::at_op_counts();
    assert!(
        p_dirs >= 8,
        "expected parallel dir openat calls, got {p_dirs}"
    );
    assert!(
        p_files >= 9,
        "expected parallel file openat calls, got {p_files}"
    );
    assert!(
        p_links >= 8,
        "expected parallel symlink readlinkat calls, got {p_links}"
    );
    assert_eq!(par.changed, serial.changed);
    assert_eq!(par.report.warnings, serial.report.warnings);
    assert_eq!(par.state.records, serial.state.records);

    // 3. Parallel scan with tight retained FD budget (limit = 2) and forced deferred
    // DirtyFile/DirtySymlink replay caps retained FDs cleanly without error or drift.
    let _fd_guard = RetainedFdBudgetGuard::set(2);
    let _preread_guard = PrereadBudgetGuard::set(0);
    meta::reset_at_op_counts();
    let bounded = run_scan(&f, 4, 0, None);
    let peak = dir_fd::last_scan_peak_retained_fds();
    let (b_dirs, b_files, b_links) = meta::at_op_counts();
    assert!(
        peak > 0 && peak <= 2,
        "expected retained FD peak in 1..=2, got {peak}"
    );
    assert!(
        b_dirs > 0,
        "expected some dir openat calls under tight budget"
    );
    assert!(
        b_files > 0,
        "expected some file openat calls under tight budget"
    );
    assert!(
        b_links > 0,
        "expected some symlink readlinkat calls under tight budget"
    );
    assert_eq!(bounded.changed, serial.changed);
    assert_eq!(bounded.report.warnings, serial.report.warnings);
    assert_eq!(bounded.state.records, serial.state.records);
}
