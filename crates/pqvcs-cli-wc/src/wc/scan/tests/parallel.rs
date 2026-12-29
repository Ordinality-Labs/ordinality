use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::parallel::{
    default_worker_budget, last_scan_bg_threads, last_scan_lookup_searches,
    last_scan_preread_fallbacks, last_scan_preread_files, last_scan_queue_notifies,
    reset_worker_budget_probe_count, run_panic_shutdown_probe, set_preread_budget_override,
    worker_budget_probe_count, WalkEvent, WorkQueue, PARALLEL_MIN_ENTRIES,
};
use crate::wc::scan::parallel_worker::classify_file;
#[cfg(unix)]
use crate::wc::scan::parallel_worker::classify_symlink;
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

fn scan_with_config(
    f: &Fixture,
    path_scope: &[Vec<u8>],
    workers: usize,
    min_entries: usize,
) -> (RevisionScan, usize) {
    let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let scan = scan_revision_with_store_and_rules_configured(
        &f.repo,
        &f.idx,
        None,
        &[],
        path_scope,
        &[],
        &overlay,
        Some(FIXED_CHANGE_TIME),
        GitWcRules::default(),
        None,
        true,
        true,
        None,
        Some(workers),
        min_entries,
    )
    .unwrap();
    let bg = last_scan_bg_threads();
    (scan, bg)
}

fn assert_scans_equivalent(serial: &RevisionScan, par: &RevisionScan) {
    assert_eq!(
        serial.changed, par.changed,
        "changed view/revision mismatch"
    );
    assert_eq!(
        serial.report.warnings, par.report.warnings,
        "warning order/content mismatch"
    );
    assert_eq!(
        serial.report.too_large, par.report.too_large,
        "too_large mismatch"
    );
    assert_eq!(
        serial.state.records, par.state.records,
        "WcState records mismatch"
    );
    assert_eq!(
        serial.snapshot_tree.as_ref().map(|s| &s.entries),
        par.snapshot_tree.as_ref().map(|s| &s.entries),
        "flattened snapshot tree mismatch"
    );
}

#[test]
fn parallel_matches_serial_across_gitignore_symlinks_submodules_conflicts_and_warnings() {
    let mut f = setup();

    // Seed baseline tracked files, a conflict, a submodule, and an unmaterialized record.
    let submod_id = blob(&f, b"submod-commit-1");
    let conflict_id = blob(&f, b"conflict-obj-1");
    let conflict_written_id = blob(&f, b"<<<<<<< ours\na\n=======\nb\n>>>>>>> theirs\n");
    let unmat_id = blob(&f, b"unmat-content");

    let a1_id = blob(&f, b"a1");
    let kept_id = blob(&f, b"kept");
    let nested_id = blob(&f, b"nested");
    set_tree(
        &mut f,
        &[
            (
                "a/tracked.txt",
                Entry {
                    kind: EntryKind::File,
                    target: a1_id,
                },
            ),
            (
                "a/ignored_dir/kept.txt",
                Entry {
                    kind: EntryKind::File,
                    target: kept_id,
                },
            ),
            (
                "c_conflict.txt",
                Entry {
                    kind: EntryKind::Conflict,
                    target: conflict_id.clone(),
                },
            ),
            (
                "m_submod",
                Entry {
                    kind: EntryKind::Submodule,
                    target: submod_id,
                },
            ),
            (
                "u_unmat.txt",
                Entry {
                    kind: EntryKind::File,
                    target: unmat_id.clone(),
                },
            ),
            (
                "z_nested/tracked.txt",
                Entry {
                    kind: EntryKind::File,
                    target: nested_id,
                },
            ),
        ],
    );

    // Write nested `.gitignore` rules with negation and directory-only rules.
    write(&f, ".gitignore", b"*.tmp\nignored_root/\n");
    write(&f, "a/.gitignore", b"*.ign\n!important.ign\nignored_dir/\n");
    write(&f, "b/.gitignore", b"*.log\n");

    // Regular files (tracked, modified, untracked, ignored, negated).
    write(&f, "a/tracked.txt", b"a1-modified");
    write(&f, "a/drop.ign", b"ignored");
    write(&f, "a/important.ign", b"re-included");
    write(&f, "a/ignored_dir/kept.txt", b"kept");
    write(&f, "a/ignored_dir/untracked.txt", b"should-ignore");
    write(&f, "b/app.log", b"ignored-log");
    write(&f, "b/src/main.rs", b"fn main() {}\n");
    write(&f, "b/src/lib.rs", b"pub fn x() {}\n");
    write(&f, "ignored_root/secret.txt", b"ignored");
    write(&f, "scratch.tmp", b"ignored-tmp");

    // Conflict file with unresolved markers, plus unmaterialized path on disk.
    write(
        &f,
        "c_conflict.txt",
        b"<<<<<<< ours\na\n=======\nb\n>>>>>>> theirs\n",
    );
    write(&f, "u_unmat.txt", b"disk-override");

    // Submodule dir and nested repository.
    fs::create_dir_all(root(&f).join("m_submod/.git")).unwrap();
    write(&f, "z_nested/tracked.txt", b"nested");
    fs::create_dir_all(root(&f).join("z_nested/.git")).unwrap();

    // Too-large untracked file.
    let big = vec![b'x'; usize::try_from(DEFAULT_CAP.saturating_add(1)).unwrap()];
    write(&f, "d_big/large.bin", &big);

    // Symlink (regular and symlink-to-dir).
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink("src/main.rs", root(&f).join("b/link_main"));
        let _ = std::os::unix::fs::symlink(root(&f).join("b/src"), root(&f).join("b/link_dir"));
    }

    // Set up WcState records for ConflictWritten and Unmaterialized.
    let mut s = WcState::new(0);
    s.records.insert(
        b"c_conflict.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: conflict_id,
                written: Some(conflict_written_id),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    s.records.insert(
        b"u_unmat.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: Entry {
                    kind: EntryKind::File,
                    target: unmat_id,
                },
                reason: reason::UNSUPPORTED_KIND.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    s.save(&f.repo).unwrap();

    // Unreadable directory (unix non-root).
    #[cfg(unix)]
    let unreadable_dir = {
        use std::os::unix::fs::PermissionsExt;
        let dir = root(&f).join("e_unreadable");
        fs::create_dir_all(&dir).unwrap();
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o000));
        dir
    };

    let (serial, serial_bg) = scan_with_config(&f, &[], 1, 0);
    let (par, par_bg) = scan_with_config(&f, &[], 4, 0);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&unreadable_dir, fs::Permissions::from_mode(0o755));
    }

    assert_eq!(serial_bg, 0);
    assert!(
        par_bg > 0,
        "expected parallel scan to spawn background workers"
    );
    assert_scans_equivalent(&serial, &par);
    assert!(!par.report.too_large.is_empty());
    assert!(!par.report.warnings.is_empty());
}

#[test]
fn broad_deeply_nested_and_flat_layouts_run_in_parallel_and_match_serial() {
    // 1. Broad layout: 12 top-level directories x 25 files = 300 files.
    let mut f_broad = setup();
    for d in 0..12usize {
        for i in 0..25usize {
            write(
                &f_broad,
                &format!("dir_{d:02}/file_{i:02}.txt"),
                format!("broad-{d}-{i}").as_bytes(),
            );
        }
    }
    let _ = snap(&mut f_broad);
    // Modify two files so both fresh fast-path and dirty coordinator path run.
    write(&f_broad, "dir_03/file_10.txt", b"edited-broad-1");
    write(&f_broad, "dir_09/new_file.txt", b"new-broad-2");

    let (serial_broad, serial_bg) = scan_with_config(&f_broad, &[], 1, PARALLEL_MIN_ENTRIES);
    let (par_broad, par_bg) = scan_with_config(&f_broad, &[], 4, PARALLEL_MIN_ENTRIES);
    assert_eq!(serial_bg, 0);
    assert!(par_bg > 0, "expected broad 300-file repo to spawn workers");
    assert_scans_equivalent(&serial_broad, &par_broad);

    // 2. Deeply nested layout: single top-level directory `root_only/l1/l2/l3/{m00..m11}` x 25 files = 300 files.
    let mut f_deep = setup();
    for d in 0..12usize {
        for i in 0..25usize {
            write(
                &f_deep,
                &format!("root_only/l1/l2/l3/m_{d:02}/file_{i:02}.txt"),
                format!("deep-{d}-{i}").as_bytes(),
            );
        }
    }
    let _ = snap(&mut f_deep);
    write(
        &f_deep,
        "root_only/l1/l2/l3/m_07/file_05.txt",
        b"edited-deep",
    );

    let (serial_deep, _) = scan_with_config(&f_deep, &[], 1, PARALLEL_MIN_ENTRIES);
    let (par_deep, par_deep_bg) = scan_with_config(&f_deep, &[], 4, PARALLEL_MIN_ENTRIES);
    assert!(
        par_deep_bg > 0,
        "expected deeply nested 300-file repo to spawn workers"
    );
    assert_scans_equivalent(&serial_deep, &par_deep);

    // 3. Flat directory layout: 300 files in a single directory.
    let mut f_flat = setup();
    for i in 0..300usize {
        write(
            &f_flat,
            &format!("flat_{i:03}.txt"),
            format!("flat-{i}").as_bytes(),
        );
    }
    let _ = snap(&mut f_flat);
    write(&f_flat, "flat_150.txt", b"edited-flat");

    let (serial_flat, _) = scan_with_config(&f_flat, &[], 1, PARALLEL_MIN_ENTRIES);
    let (par_flat, par_flat_bg) = scan_with_config(&f_flat, &[], 4, PARALLEL_MIN_ENTRIES);
    assert!(
        par_flat_bg > 0,
        "expected flat 300-file repo to chunk and spawn workers"
    );
    assert_scans_equivalent(&serial_flat, &par_flat);
}

#[test]
fn small_repo_and_narrow_path_scope_spawn_zero_background_threads() {
    // 100-file repository stays strictly inline with zero background threads.
    let mut f_small = setup();
    for d in 0..10usize {
        for i in 0..10usize {
            write(
                &f_small,
                &format!("pkg_{d}/f_{i}.txt"),
                format!("small-{d}-{i}").as_bytes(),
            );
        }
    }
    let _ = snap(&mut f_small);
    let (serial_small, _) = scan_with_config(&f_small, &[], 1, PARALLEL_MIN_ENTRIES);
    let (gated_small, bg_small) = scan_with_config(&f_small, &[], 4, PARALLEL_MIN_ENTRIES);
    assert_eq!(
        bg_small, 0,
        "100-file repo must spawn zero background worker threads"
    );
    assert_scans_equivalent(&serial_small, &gated_small);

    // Large 300-file repo with narrow path_scope stays strictly inline.
    let mut f_large = setup();
    for d in 0..12usize {
        for i in 0..25usize {
            write(
                &f_large,
                &format!("dir_{d:02}/file_{i:02}.txt"),
                format!("large-{d}-{i}").as_bytes(),
            );
        }
    }
    let _ = snap(&mut f_large);
    let scope = vec![b"dir_02".to_vec()];
    let (serial_scoped, _) = scan_with_config(&f_large, &scope, 1, PARALLEL_MIN_ENTRIES);
    let (gated_scoped, bg_scoped) = scan_with_config(&f_large, &scope, 4, PARALLEL_MIN_ENTRIES);
    assert_eq!(
        bg_scoped, 0,
        "narrow path_scope walk must spawn zero background worker threads"
    );
    assert_scans_equivalent(&serial_scoped, &gated_scoped);
}

#[test]
fn parallel_walk_preserves_symlink_metadata_log_and_file_open_count() {
    let mut f = setup();
    write(&f, ".gitignore", b"*.ign\n");
    write(&f, "d2/.gitignore", b"*.tmp\n");
    for d in 0..4usize {
        write(&f, &format!("d{d}/keep.txt"), b"keep");
        write(&f, &format!("d{d}/skip.ign"), b"skip");
    }
    let _ = snap(&mut f);
    write(&f, "d2/keep.txt", b"modified");

    helpers::set_symlink_metadata_log_state(Some(Vec::new()));
    reset_file_open_count();
    let (_, bg) = scan_with_config(&f, &[], 4, 0);
    let opened = file_open_count();
    let logged = helpers::take_symlink_metadata_log_state().unwrap_or_default();

    assert!(bg > 0);
    assert!(
        opened >= 1,
        "expected modified file open to be recorded on coordinator thread"
    );
    assert!(
        logged.contains(&root(&f).join("d2").join(".gitignore")),
        "expected symlink_metadata_log to include worker-statted .gitignore"
    );
    #[cfg(not(windows))]
    assert!(
        logged.contains(&root(&f).join("d2").join("keep.txt")),
        "expected symlink_metadata_log to include worker-statted paths"
    );
    assert!(
        !logged.contains(&root(&f).join("d2").join("skip.ign")),
        "ignored untracked files must still skip symlink_metadata in parallel mode"
    );
}

#[test]
fn small_repos_narrow_scope_and_small_empty_repo_skip_default_worker_budget_probe() {
    let scan_with_default_budget =
        |f: &Fixture, path_scope: &[Vec<u8>]| -> (RevisionScan, usize, usize) {
            let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
            reset_worker_budget_probe_count();
            let scan = scan_revision_with_store_and_rules_configured(
                &f.repo,
                &f.idx,
                None,
                &[],
                path_scope,
                &[],
                &overlay,
                Some(FIXED_CHANGE_TIME),
                GitWcRules::default(),
                None,
                true,
                true,
                None,
                None,
                PARALLEL_MIN_ENTRIES,
            )
            .unwrap();
            (scan, last_scan_bg_threads(), worker_budget_probe_count())
        };

    // 1. Small tracked repo (< 256 entries) skips default_worker_budget().
    let mut f_small = setup();
    for d in 0..5usize {
        for i in 0..10usize {
            write(
                &f_small,
                &format!("pkg_{d}/f_{i}.txt"),
                format!("small-{d}-{i}").as_bytes(),
            );
        }
    }
    let _ = snap(&mut f_small);
    let (_, bg_small, probes_small) = scan_with_default_budget(&f_small, &[]);
    assert_eq!(bg_small, 0);
    assert_eq!(
        probes_small, 0,
        "small tracked repo must not invoke default_worker_budget()"
    );

    // 2. Narrow scoped scan on a large 300-file repo skips default_worker_budget().
    let mut f_large = setup();
    for d in 0..12usize {
        for i in 0..25usize {
            write(
                &f_large,
                &format!("dir_{d:02}/file_{i:02}.txt"),
                format!("large-{d}-{i}").as_bytes(),
            );
        }
    }
    let _ = snap(&mut f_large);
    let scope = vec![b"dir_02".to_vec()];
    let (_, bg_scoped, probes_scoped) = scan_with_default_budget(&f_large, &scope);
    assert_eq!(bg_scoped, 0);
    assert_eq!(
        probes_scoped, 0,
        "narrow path_scope scan must not invoke default_worker_budget()"
    );

    // 3. Small empty (untracked) repo with few subdirectories skips default_worker_budget().
    let f_empty = setup();
    for d in 0..2usize {
        for i in 0..5usize {
            write(
                &f_empty,
                &format!("sub_{d}/f_{i}.txt"),
                format!("empty-{d}-{i}").as_bytes(),
            );
        }
    }
    let (_, bg_empty, probes_empty) = scan_with_default_budget(&f_empty, &[]);
    assert_eq!(bg_empty, 0);
    assert_eq!(
        probes_empty, 0,
        "small empty repo must not invoke default_worker_budget()"
    );

    // 4. Large tracked repo (>= 256 entries) invokes default_worker_budget() lazily
    // and spawns workers when the budget permits.
    let (_, bg_large, probes_large) = scan_with_default_budget(&f_large, &[]);
    assert_eq!(
        probes_large, 1,
        "large tracked repo must probe default_worker_budget() once"
    );
    assert_eq!(bg_large, default_worker_budget().saturating_sub(1));
}

#[test]
fn parallel_worker_panic_shuts_down_and_joins_cleanly() {
    let err = run_panic_shutdown_probe(3)
        .expect_err("worker panic probe must return an error without hanging");
    assert!(
        err.to_string().contains("panicked"),
        "unexpected error: {err}"
    );
}

/// Builds a per-record freshness report so a failing
/// [`verify_wc_matches_state`] assertion names the offending path and every
/// input that decided it instead of only reporting an opaque `false`.
fn verify_freshness_failures(f: &Fixture, state: &WcState) -> Vec<String> {
    use crate::wc::state::{fingerprint_of_path, mtime_ns};

    let mut failures = Vec::new();
    for (path, rec) in state.records.iter() {
        let Ok(rel) = std::str::from_utf8(path) else {
            failures.push(format!("{path:?}: non-UTF-8 record path"));
            continue;
        };
        let abs = root(f).join(rel);
        let Ok(meta) = fs::symlink_metadata(&abs) else {
            failures.push(format!("{rel}: recorded but missing on disk"));
            continue;
        };
        if state.is_fresh_regular_file(rec, &abs, &meta) {
            continue;
        }
        let size = meta.len();
        let mtime = mtime_ns(&meta);
        failures.push(format!(
            "{rel}: on_disk(kind={:?} size={size} mtime_ns={mtime}) \
             recorded(size={} mtime_ns={}) written_ms={} may_be_fresh={} \
             recorded_fingerprint={:?} current_fingerprint={:?}",
            pqvcs_cli_core::helpers::classify_metadata_at(&abs, &meta),
            rec.size,
            rec.mtime_ns,
            state.written_ms,
            state.may_be_fresh(rec, size, mtime),
            rec.fingerprint,
            fingerprint_of_path(&abs),
        ));
    }
    failures
}

#[test]
fn same_size_same_mtime_replacement_detected_by_serial_parallel_and_verify() {
    use std::io::Write as _;

    use crate::wc::state::{fingerprint_of_path, mtime_ns, WcFingerprint, FAST_PATH_MARGIN_NS};

    let mut f = setup();
    write(&f, "a/sibling.txt", b"sibling-a");
    write(&f, "b/sibling.txt", b"sibling-b");
    write(&f, "dir/target.txt", b"original-1234567");
    let abs = root(&f).join("dir").join("target.txt");
    let orig_meta = fs::symlink_metadata(&abs).unwrap();
    let orig_mtime = orig_meta.modified().unwrap();
    let orig_mtime_ns = mtime_ns(&orig_meta);

    // First snapshot records dir/target.txt with its platform fingerprint.
    let report = snap(&mut f);
    assert!(report.op.is_some());
    let mut saved = state(&f);
    let orig_rec = saved.records.get(&b"dir/target.txt"[..]).unwrap().clone();
    let orig_fp = orig_rec
        .fingerprint
        .expect("regular file record must have a platform fingerprint");
    #[cfg(windows)]
    assert!(matches!(orig_fp, WcFingerprint::Windows { .. }));
    #[cfg(unix)]
    assert!(matches!(orig_fp, WcFingerprint::Unix { .. }));
    let PathState::Normal(orig_entry) = &orig_rec.state else {
        panic!("expected normal record for dir/target.txt");
    };
    let orig_id = orig_entry.target.clone();

    // Advance written_ms past FAST_PATH_MARGIN_NS so the cached records are fresh
    // before replacement.
    let max_mtime_ns = saved
        .records
        .values()
        .map(|r| r.mtime_ns)
        .max()
        .unwrap_or(orig_mtime_ns);
    let settled_ms = max_mtime_ns.saturating_add(FAST_PATH_MARGIN_NS) / 1_000_000 + 5_000;
    saved.written_ms = saved.written_ms.max(settled_ms);
    assert!(saved.is_fresh(&orig_rec, orig_rec.size, orig_rec.mtime_ns, Some(orig_fp)));
    saved.save(&f.repo).unwrap();
    let fresh = verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap();
    assert!(
        fresh,
        "unchanged settled working copy must verify as fresh; per-record failures: {:#?}",
        verify_freshness_failures(&f, &saved)
    );

    // Replace dir/target.txt with different bytes of the exact same size and mtime
    // via a fresh file + atomic rename so the platform file identity changes.
    let replacement = b"REPLACED-7654321";
    assert_eq!(replacement.len() as u64, orig_rec.size);
    let tmp = root(&f).join("dir").join(".target-replacement.tmp");
    let mut tmp_file = fs::File::create(&tmp).unwrap();
    tmp_file.write_all(replacement).unwrap();
    tmp_file.set_modified(orig_mtime).unwrap();
    drop(tmp_file);
    pqvcs_kernel::atomic_rename::rename_with_retry(&tmp, &abs).unwrap();

    let new_meta = fs::symlink_metadata(&abs).unwrap();
    assert_eq!(new_meta.len(), orig_rec.size);
    assert_eq!(mtime_ns(&new_meta), orig_mtime_ns);
    let new_fp = fingerprint_of_path(&abs);
    assert_ne!(
        new_fp,
        Some(orig_fp),
        "atomic replacement must change platform file identity"
    );

    // 1. Fast stat verifier must detect the replacement and return false.
    assert!(
        !verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap(),
        "verify_wc_matches_state must reject same-size, same-mtime replacement"
    );

    let expected_id = blob(&f, replacement);
    assert_ne!(expected_id, orig_id);

    // 2. Sequential scan must rehash the file and produce the new ObjectId.
    let (serial, serial_bg) = scan_with_config(&f, &[], 1, PARALLEL_MIN_ENTRIES);
    assert_eq!(serial_bg, 0);
    assert!(
        serial.changed.is_some(),
        "sequential scan must detect same-size, same-mtime replacement"
    );
    let serial_rec = serial.state.records.get(&b"dir/target.txt"[..]).unwrap();
    assert_eq!(
        serial_rec.state.entry_ref(),
        Some((EntryKind::File, &expected_id))
    );
    assert_eq!(serial_rec.fingerprint, new_fp);

    // 3. Parallel scan must also rehash the file and produce the new ObjectId.
    let (parallel, par_bg) = scan_with_config(&f, &[], 2, 1);
    assert!(
        par_bg >= 1,
        "expected parallel scan to spawn worker threads"
    );
    assert!(
        parallel.changed.is_some(),
        "parallel scan must detect same-size, same-mtime replacement"
    );
    let parallel_rec = parallel.state.records.get(&b"dir/target.txt"[..]).unwrap();
    assert_eq!(
        parallel_rec.state.entry_ref(),
        Some((EntryKind::File, &expected_id))
    );
    assert_eq!(parallel_rec.fingerprint, new_fp);
    assert_scans_equivalent(&serial, &parallel);
}

#[test]
fn work_queue_gates_notifications_when_single_threaded_and_batches_deep_trees() {
    // 1. Empty (untracked) repo with nested subdirectories that enters
    // `walk_parallel` with `bg_workers == 0` must emit zero condvar notifies.
    let f_inline = setup();
    for a in 0..2usize {
        for b in 0..6usize {
            for c in 0..4usize {
                write(
                    &f_inline,
                    &format!("pkg_{a}/sub_{b}/leaf_{c}/file.txt"),
                    format!("inline-{a}-{b}-{c}").as_bytes(),
                );
            }
        }
    }
    let (serial_inline, _) = scan_with_config(&f_inline, &[], 1, PARALLEL_MIN_ENTRIES);
    let (par_inline, bg_inline) = scan_with_config(&f_inline, &[], 4, PARALLEL_MIN_ENTRIES);
    let notifies_inline = last_scan_queue_notifies();
    assert_eq!(
        bg_inline, 0,
        "small untracked nested repo should run inline inside walk_parallel"
    );
    assert_eq!(
        notifies_inline, 0,
        "expected zero condvar notifications when bg_workers == 0"
    );
    assert_scans_equivalent(&serial_inline, &par_inline);

    // 2. Deeply nested tracked tree with > 200 directories and multiple workers:
    // waiter-gated notifications plus local continuation must emit far fewer
    // condvar notifications than directories while matching serial output.
    let mut f_deep = setup();
    let mut dir_count: usize = 0;
    for a in 0..8usize {
        dir_count = dir_count.saturating_add(1);
        for b in 0..6usize {
            dir_count = dir_count.saturating_add(1);
            for c in 0..4usize {
                dir_count = dir_count.saturating_add(1);
                write(
                    &f_deep,
                    &format!("t_{a:02}/m_{b:02}/l_{c:02}/a.txt"),
                    format!("deep-{a}-{b}-{c}-a").as_bytes(),
                );
                write(
                    &f_deep,
                    &format!("t_{a:02}/m_{b:02}/l_{c:02}/b.txt"),
                    format!("deep-{a}-{b}-{c}-b").as_bytes(),
                );
            }
        }
    }
    let _ = snap(&mut f_deep);

    let (serial_deep, _) = scan_with_config(&f_deep, &[], 1, PARALLEL_MIN_ENTRIES);
    let (par_deep, bg_deep) = scan_with_config(&f_deep, &[], 4, PARALLEL_MIN_ENTRIES);
    let notifies_deep = last_scan_queue_notifies();
    assert!(
        bg_deep > 0,
        "expected deeply nested tracked repo to spawn background workers"
    );
    assert!(
        notifies_deep < dir_count / 4,
        "expected waiter-gated notifications ({notifies_deep}) to be far fewer than directories ({dir_count})"
    );
    assert_scans_equivalent(&serial_deep, &par_deep);
}

#[test]
fn parallel_preread_matches_serial_for_small_large_symlinks_symlink_as_file_and_unreadable() {
    let mut f = setup();
    for d in 0..4usize {
        write(
            &f,
            &format!("d{d}/small.txt"),
            format!("initial-small-{d}").as_bytes(),
        );
    }
    write(&f, "d0/empty.txt", b"initial-nonempty");
    let large_init = vec![b'x'; usize::try_from(CHUNK_THRESHOLD).unwrap() + 4096];
    write(&f, "d1/large.bin", &large_init);
    write(&f, "d2/link_as_file", b"old/target/path");
    write(&f, "d3/unreadable.txt", b"secret-before");
    #[cfg(unix)]
    std::os::unix::fs::symlink("small.txt", root(&f).join("d0/sym_tracked")).unwrap();

    let r = snap_with(&mut f, &["d1/large.bin"]);
    assert!(r.too_large.is_empty(), "{:?}", r.too_large);

    // Record d2/link_as_file as PathState::SymlinkAsFile in WcState.
    let old_link_target = blob(&f, b"old/target/path");
    let mut s = state(&f);
    s.records.insert(
        b"d2/link_as_file".to_vec(),
        WcRecord {
            state: PathState::SymlinkAsFile {
                target: old_link_target,
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    s.save(&f.repo).unwrap();

    // Dirty small files, empty file, large file, SymlinkAsFile, symlinks, and new untracked file.
    for d in 0..4usize {
        write(
            &f,
            &format!("d{d}/small.txt"),
            format!("edited-small-{d}-payload").as_bytes(),
        );
    }
    write(&f, "d0/empty.txt", b"");
    let large_edited = vec![b'y'; usize::try_from(CHUNK_THRESHOLD).unwrap() + 8192];
    write(&f, "d1/large.bin", &large_edited);
    write(&f, "d2/link_as_file", b"new/target/path");
    write(&f, "d3/new_untracked.txt", b"hello-untracked");
    #[cfg(unix)]
    {
        let sym = root(&f).join("d0/sym_tracked");
        fs::remove_file(&sym).unwrap();
        std::os::unix::fs::symlink("empty.txt", &sym).unwrap();
        std::os::unix::fs::symlink("d3/new_untracked.txt", root(&f).join("d3/sym_new")).unwrap();
    }

    #[cfg(unix)]
    let unreadable_file = {
        use std::os::unix::fs::PermissionsExt;
        let path = root(&f).join("d3/unreadable.txt");
        write(&f, "d3/unreadable.txt", b"secret-dirty-unreadable");
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o000));
        path
    };

    reset_file_open_count();
    let (serial, serial_bg) = scan_with_config(&f, &[], 1, 0);
    let serial_opens = file_open_count();

    reset_file_open_count();
    let (par, par_bg) = scan_with_config(&f, &[], 4, 0);
    let par_opens = file_open_count();
    let preread_files = last_scan_preread_files();
    let preread_fallbacks = last_scan_preread_fallbacks();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o644));
    }

    assert_eq!(serial_bg, 0);
    assert!(par_bg > 0);
    assert!(
        preread_files >= 7,
        "expected small dirty files and SymlinkAsFile to be pre-read on workers, got {preread_files}"
    );
    assert_eq!(
        preread_fallbacks, 1,
        "expected large file >= CHUNK_THRESHOLD to fall back to DirtyFile"
    );
    assert_eq!(
        par_opens, serial_opens,
        "worker file_opens aggregation must match serial file_open_count"
    );
    assert_scans_equivalent(&serial, &par);
    let entries = &par.snapshot_tree.as_ref().unwrap().entries;
    assert_eq!(
        entries.get(b"d2/link_as_file".as_slice()).map(|e| e.kind),
        Some(EntryKind::Symlink)
    );
}

#[test]
fn parallel_preread_budget_overflow_falls_back_cleanly_with_identical_results() {
    let mut f = setup();
    let mut total_entries = 0usize;
    for d in 0..4usize {
        for i in 0..5usize {
            write(
                &f,
                &format!("b{d}/item_{i}.txt"),
                format!("base-{d}-{i}").as_bytes(),
            );
            total_entries = total_entries.saturating_add(1);
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("item_0.txt", root(&f).join(format!("b{d}/link_{d}")))
                .unwrap();
            total_entries = total_entries.saturating_add(1);
        }
    }
    let _ = snap(&mut f);

    // Modify every file to ~512 bytes and update symlinks.
    for d in 0..4usize {
        for i in 0..5usize {
            let body = vec![b'a' + u8::try_from((d + i) % 26).unwrap(); 512];
            write(&f, &format!("b{d}/item_{i}.txt"), &body);
        }
        #[cfg(unix)]
        {
            let link = root(&f).join(format!("b{d}/link_{d}"));
            fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink("item_1.txt", &link).unwrap();
        }
    }

    reset_file_open_count();
    let (serial, _) = scan_with_config(&f, &[], 1, 0);
    let serial_opens = file_open_count();

    // Partial budget: enough for a few files, forcing the rest to fall back to DirtyFile.
    {
        let _guard = PrereadBudgetGuard::set(2048);
        reset_file_open_count();
        let (par, par_bg) = scan_with_config(&f, &[], 4, 0);
        let par_opens = file_open_count();
        let preread = last_scan_preread_files();
        let fallbacks = last_scan_preread_fallbacks();
        let searches = last_scan_lookup_searches();

        assert!(par_bg > 0);
        assert!(
            preread > 0,
            "expected some small files to pre-read within partial budget"
        );
        assert!(
            fallbacks > 0,
            "expected remaining small files to fall back once budget is full"
        );
        assert_eq!(preread.saturating_add(fallbacks), 20);
        assert_eq!(par_opens, serial_opens);
        assert_eq!(searches, total_entries);
        assert_scans_equivalent(&serial, &par);
    }

    // Zero budget: all 20 files fall back to DirtyFile with zero pre-reads.
    {
        let _guard = PrereadBudgetGuard::set(0);
        reset_file_open_count();
        let (par_zero, par_zero_bg) = scan_with_config(&f, &[], 4, 0);
        let par_zero_opens = file_open_count();
        assert!(par_zero_bg > 0);
        assert_eq!(last_scan_preread_files(), 0);
        assert_eq!(last_scan_preread_fallbacks(), 20);
        assert_eq!(par_zero_opens, serial_opens);
        assert_eq!(last_scan_lookup_searches(), total_entries);
        assert_scans_equivalent(&serial, &par_zero);
    }
}

#[test]
fn worker_preread_vanished_file_and_symlink_emit_unmark_seen_and_release_budget() {
    use std::collections::{BTreeSet, HashSet};
    use std::ffi::OsStr;
    use std::sync::atomic::AtomicUsize;

    let f = setup();
    let dir = root(&f);
    write(&f, "vanished.txt", b"temporary-content");
    let file_meta = meta::EntryMeta::Std(fs::symlink_metadata(dir.join("vanished.txt")).unwrap());
    fs::remove_file(dir.join("vanished.txt")).unwrap();

    let old_state = WcState::new(0);
    let input = ScanInput {
        max_new: 0,
        include: &[],
        path_scope: Vec::new(),
        scope_folded: Vec::new(),
        old: OldTree::State(&old_state.records),
        old_state: &old_state,
        started: 0,
        symlinks_as_files: false,
        folding: NameFolding {
            case: false,
            normalization: crate::wc::portable::Normalization::None,
        },
        skip_paths: BTreeSet::new(),
        skip_folded: BTreeSet::new(),
        watch_seen: HashSet::new(),
        lookup_binary_searches: AtomicUsize::new(0),
    };

    let queue = WorkQueue::new_with_budget(64 << 20);
    let mut file_events = Vec::new();
    let mut file_opens = 0usize;
    let file_lookup = input.lookup_entry(b"vanished.txt");
    classify_file(
        &dir,
        OsStr::new("vanished.txt"),
        b"vanished.txt",
        file_meta,
        file_lookup,
        &input,
        &queue,
        &mut file_events,
        &mut file_opens,
    );
    assert_eq!(
        queue.preread_bytes_used(),
        0,
        "vanished file must release budget"
    );
    assert_eq!(file_opens, 1);
    assert!(matches!(
        file_events.as_slice(),
        [WalkEvent::UnmarkSeen(p)] if p == b"vanished.txt"
    ));

    #[cfg(unix)]
    {
        let link_path = dir.join("vanished_link");
        std::os::unix::fs::symlink("target.txt", &link_path).unwrap();
        let link_meta = meta::EntryMeta::Std(fs::symlink_metadata(&link_path).unwrap());
        fs::remove_file(&link_path).unwrap();

        let mut link_events = Vec::new();
        let link_lookup = input.lookup_entry(b"vanished_link");
        classify_symlink(
            &dir,
            OsStr::new("vanished_link"),
            b"vanished_link",
            link_meta,
            link_lookup,
            &input,
            &queue,
            &mut link_events,
        );
        assert_eq!(
            queue.preread_bytes_used(),
            0,
            "vanished symlink must release budget"
        );
        assert!(matches!(
            link_events.as_slice(),
            [WalkEvent::UnmarkSeen(p)] if p == b"vanished_link"
        ));
    }
}
