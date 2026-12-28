use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::parallel::{last_scan_bg_threads, last_scan_lookup_searches};

use super::*;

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
        None,
        &[],
        &[],
        &[],
        &overlay,
        Some(FIXED_CHANGE_TIME),
        GitWcRules::default(),
        None,
        true,
        true,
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
    let normal_listing = meta::list_dir_with_handle(&root(&f)).unwrap();
    assert!(normal_listing.dir_fd.is_some());

    // Injected EMFILE/ENFILE falls back cleanly to fs::read_dir with dir_fd == None.
    for errno in [Errno::MFILE, Errno::NFILE] {
        meta::inject_next_dir_open_errno(Some(errno));
        let fallback_listing = meta::list_dir_with_handle(&root(&f)).unwrap();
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
    let err = meta::list_dir_with_handle(&link_dir)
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
    let entries = &serial.snapshot_tree.as_ref().unwrap().entries;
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
    let can_list = meta::list_dir_with_handle(&nested_dir).is_ok();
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
            .get(b"nested/tracked.txt".as_slice())
            .is_some(),
        "tracked file inside execute-only nested repo must be preserved"
    );
}
