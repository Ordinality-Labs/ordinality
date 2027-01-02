use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::history::EntryKind;

use super::parallel::{last_verify_bg_threads, run_verify_panic_shutdown_probe};
use super::{verify_wc_matches_state, verify_wc_matches_state_configured};
#[cfg(unix)]
use crate::wc::scan::dir_fd::{last_scan_peak_retained_fds, set_retained_fd_budget_override};
use crate::wc::scan::helpers::{file_open_count, reset_file_open_count, SYMLINK_METADATA_LOG};
use crate::wc::scan::parallel::{FILE_CHUNK_MIN_ENTRIES, PARALLEL_MIN_ENTRIES};
use crate::wc::scan::{snapshot_with_rules, WcState};
use crate::wc::state::{reason, Entry, PathState, WcRecord};
use crate::wc::test_support::{blob, root, setup, snap_report as snap, write};

struct MetadataLogGuard;

impl MetadataLogGuard {
    fn start() -> Self {
        SYMLINK_METADATA_LOG.with(|log| {
            *log.borrow_mut() = Some(Vec::new());
        });
        Self
    }

    fn take(&self) -> Vec<PathBuf> {
        SYMLINK_METADATA_LOG.with(|log| log.borrow_mut().take().unwrap_or_default())
    }
}

impl Drop for MetadataLogGuard {
    fn drop(&mut self) {
        SYMLINK_METADATA_LOG.with(|log| {
            *log.borrow_mut() = None;
        });
    }
}

#[cfg(unix)]
struct RetainedFdBudgetGuard;

#[cfg(unix)]
impl RetainedFdBudgetGuard {
    fn set(limit: usize) -> Self {
        set_retained_fd_budget_override(Some(limit));
        Self
    }
}

#[cfg(unix)]
impl Drop for RetainedFdBudgetGuard {
    fn drop(&mut self) {
        set_retained_fd_budget_override(None);
    }
}

fn fresh_state(repo: &pqvcs_cli_core::repo::Repo) -> WcState {
    let mut s = WcState::load(repo).unwrap();
    s.written_ms = s.written_ms.saturating_add(10_000);
    s
}

#[test]
fn constant_time_summary_flags_and_missing_extended_summary_exit_without_walking() {
    let mut f = setup();
    write(&f, "a.txt", b"alpha");
    write(&f, "sub/b.txt", b"beta");
    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    let base = fresh_state(&f.repo);
    let base_tree = base.base_tree.clone().expect("snap must bind base_tree");
    assert!(verify_wc_matches_state(&f.repo, &base, &GitWcRules::default()).unwrap());

    let cases = [
        (
            "submodules",
            WcState::FLAG_EXTENDED_SUMMARY | WcState::FLAG_HAS_SUBMODULES,
        ),
        (
            "conflicts",
            WcState::FLAG_EXTENDED_SUMMARY | WcState::FLAG_HAS_CONFLICTS,
        ),
        (
            "unmaterialized",
            WcState::FLAG_EXTENDED_SUMMARY | WcState::FLAG_HAS_UNMATERIALIZED,
        ),
        (
            "pending",
            WcState::FLAG_EXTENDED_SUMMARY | WcState::FLAG_HAS_PENDING,
        ),
        ("missing_extended_summary", 0u64),
    ];

    for (label, flags) in cases {
        let mut s = base.clone();
        s.set_base_tree(Some(base_tree.clone()), flags);
        let guard = MetadataLogGuard::start();
        let matched = verify_wc_matches_state(&f.repo, &s, &GitWcRules::default()).unwrap();
        let stats = guard.take();
        assert!(!matched, "expected Ok(false) for {label}");
        assert!(
            stats.is_empty(),
            "expected constant-time exit without filesystem probing for {label}, got {stats:?}"
        );
    }

    // Also verify conservative exits for symlinks_as_files and sparse rules.
    let guard = MetadataLogGuard::start();
    assert!(!verify_wc_matches_state(
        &f.repo,
        &base,
        &GitWcRules {
            symlinks_as_files: true,
            ..GitWcRules::default()
        }
    )
    .unwrap());
    assert!(!verify_wc_matches_state(
        &f.repo,
        &base,
        &GitWcRules {
            sparse: vec![b"a.txt".to_vec()],
            ..GitWcRules::default()
        }
    )
    .unwrap());
    assert!(guard.take().is_empty());
}

#[test]
fn symlink_as_file_and_submodule_defense_in_depth_reject_present_and_missing_paths() {
    let mut f = setup();
    write(&f, "link_as_file", b"target/path");
    write(&f, "keep.txt", b"ok");
    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    let base = fresh_state(&f.repo);
    let base_tree = base.base_tree.clone().expect("snap must bind base_tree");
    let fake_target = blob(&f, b"target/path");

    // 1. PathState::SymlinkAsFile present on disk -> Ok(false) in both inline and parallel modes.
    let mut s_link = base.clone();
    let orig_rec = s_link.records.get(&b"link_as_file"[..]).unwrap().clone();
    s_link.records.insert(
        b"link_as_file".to_vec(),
        WcRecord {
            state: PathState::SymlinkAsFile {
                target: fake_target.clone(),
            },
            ..orig_rec
        },
    );
    // Explicitly mark extended summary clean so the O(1) pre-check passes and per-entry
    // defense in depth is exercised.
    s_link.set_base_tree(Some(base_tree.clone()), WcState::FLAG_EXTENDED_SUMMARY);

    assert!(
        !verify_wc_matches_state_configured(&f.repo, &s_link, &GitWcRules::default(), Some(1), 0)
            .unwrap(),
        "inline verify must reject PathState::SymlinkAsFile when present"
    );
    assert!(
        !verify_wc_matches_state_configured(&f.repo, &s_link, &GitWcRules::default(), Some(4), 0)
            .unwrap(),
        "parallel verify must reject PathState::SymlinkAsFile when present"
    );

    // 2. EntryKind::Submodule defense in depth (when summary flag bit is absent).
    let mut s_sub = base.clone();
    let orig_rec = s_sub.records.get(&b"link_as_file"[..]).unwrap().clone();
    s_sub.records.insert(
        b"link_as_file".to_vec(),
        WcRecord {
            state: PathState::Normal(Entry {
                kind: EntryKind::Submodule,
                target: fake_target,
            }),
            ..orig_rec
        },
    );
    s_sub.set_base_tree(Some(base_tree), WcState::FLAG_EXTENDED_SUMMARY);
    assert!(!verify_wc_matches_state_configured(
        &f.repo,
        &s_sub,
        &GitWcRules::default(),
        Some(1),
        0
    )
    .unwrap());
    assert!(!verify_wc_matches_state_configured(
        &f.repo,
        &s_sub,
        &GitWcRules::default(),
        Some(4),
        0
    )
    .unwrap());

    // 3. PathState::SymlinkAsFile missing on disk -> Ok(false) in both modes.
    fs::remove_file(root(&f).join("link_as_file")).unwrap();
    assert!(
        !verify_wc_matches_state_configured(&f.repo, &s_link, &GitWcRules::default(), Some(1), 0)
            .unwrap(),
        "inline verify must reject PathState::SymlinkAsFile when missing"
    );
    assert!(
        !verify_wc_matches_state_configured(&f.repo, &s_link, &GitWcRules::default(), Some(4), 0)
            .unwrap(),
        "parallel verify must reject PathState::SymlinkAsFile when missing"
    );
}

#[test]
fn ignored_entries_issue_zero_metadata_syscalls_and_zero_file_opens() {
    let mut f = setup();
    write(
        &f,
        ".gitignore",
        b"*.ign\nignored_dir/\nignored_link\nlink_to_dir/\n",
    );
    write(&f, "tracked.txt", b"hello");
    write(&f, "sub/tracked2.txt", b"world");
    write(&f, "skip1.ign", b"ignored-1");
    write(&f, "sub/skip2.ign", b"ignored-2");
    write(&f, "ignored_dir/inside.txt", b"ignored-dir-file");
    write(&f, "real_dir/child.txt", b"child");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("tracked.txt", root(&f).join("ignored_link")).unwrap();
    }

    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let saved = fresh_state(&f.repo);

    let mut forbidden = vec![
        root(&f).join("skip1.ign"),
        root(&f).join("sub/skip2.ign"),
        root(&f).join("ignored_dir"),
        root(&f).join("ignored_dir/inside.txt"),
    ];
    #[cfg(unix)]
    forbidden.push(root(&f).join("ignored_link"));

    for (label, workers, min_entries) in
        [("inline", 1usize, PARALLEL_MIN_ENTRIES), ("parallel", 4, 0)]
    {
        reset_file_open_count();
        let guard = MetadataLogGuard::start();
        let ok = verify_wc_matches_state_configured(
            &f.repo,
            &saved,
            &GitWcRules::default(),
            Some(workers),
            min_entries,
        )
        .unwrap();
        let stat_paths = guard.take();
        assert!(ok, "expected verify Ok(true) in {label} mode");
        assert_eq!(file_open_count(), 0, "verify must open zero regular files");

        for path in &forbidden {
            assert!(
                !stat_paths.contains(path),
                "{label} verify must issue zero metadata syscalls for ignored path {}, got {stat_paths:?}",
                path.display()
            );
        }
    }

    // Directory-only rule `link_to_dir/` must NOT ignore a symlink pointing to a directory.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root(&f).join("real_dir"), root(&f).join("link_to_dir"))
            .unwrap();
        assert!(!verify_wc_matches_state_configured(
            &f.repo,
            &saved,
            &GitWcRules::default(),
            Some(1),
            0
        )
        .unwrap());
        assert!(!verify_wc_matches_state_configured(
            &f.repo,
            &saved,
            &GitWcRules::default(),
            Some(4),
            0
        )
        .unwrap());
    }
}

#[test]
fn parallel_above_threshold_inline_below_threshold_and_flat_chunking() {
    // 1. Small repository (< PARALLEL_MIN_ENTRIES): stays inline with 0 background threads.
    let mut small = setup();
    for d in 0..4usize {
        for i in 0..4usize {
            write(
                &small,
                &format!("d{d}/f{i}.txt"),
                format!("small-{d}-{i}").as_bytes(),
            );
        }
    }
    let r = snap(&mut small);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let small_state = fresh_state(&small.repo);
    assert!(small_state.records.len() < PARALLEL_MIN_ENTRIES);

    assert!(verify_wc_matches_state_configured(
        &small.repo,
        &small_state,
        &GitWcRules::default(),
        Some(4),
        PARALLEL_MIN_ENTRIES,
    )
    .unwrap());
    assert_eq!(
        last_verify_bg_threads(),
        0,
        "repositories below PARALLEL_MIN_ENTRIES must stay inline"
    );

    // 2. Large repository (>= PARALLEL_MIN_ENTRIES) with both subdirectories and a flat
    //    root >= FILE_CHUNK_MIN_ENTRIES: dispatches across multiple workers.
    let mut large = setup();
    for d in 0..8usize {
        for i in 0..20usize {
            write(
                &large,
                &format!("sub_{d:02}/f_{i:02}.txt"),
                format!("sub-{d}-{i}").as_bytes(),
            );
        }
    }
    let flat_count = FILE_CHUNK_MIN_ENTRIES.saturating_add(12);
    for i in 0..flat_count {
        write(
            &large,
            &format!("flat_{i:03}.txt"),
            format!("flat-{i}").as_bytes(),
        );
    }
    let r = snap(&mut large);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let large_state = fresh_state(&large.repo);
    assert!(large_state.records.len() >= PARALLEL_MIN_ENTRIES);

    assert!(verify_wc_matches_state_configured(
        &large.repo,
        &large_state,
        &GitWcRules::default(),
        Some(4),
        PARALLEL_MIN_ENTRIES,
    )
    .unwrap());
    assert!(
        last_verify_bg_threads() > 0,
        "repositories at or above PARALLEL_MIN_ENTRIES must spawn background workers"
    );
    assert!(verify_wc_matches_state(&large.repo, &large_state, &GitWcRules::default()).unwrap());

    // Early cancellation on mismatch in a subdirectory.
    write(&large, "sub_03/f_07.txt", b"modified-in-subdir-longer");
    assert!(!verify_wc_matches_state_configured(
        &large.repo,
        &large_state,
        &GitWcRules::default(),
        Some(4),
        PARALLEL_MIN_ENTRIES,
    )
    .unwrap());
    // Restore and test mismatch in a flat chunk.
    write(&large, "sub_03/f_07.txt", b"sub-3-7");
    let large_state = {
        let _ = snap(&mut large);
        fresh_state(&large.repo)
    };
    write(&large, "flat_050.txt", b"modified-flat-entry");
    assert!(!verify_wc_matches_state_configured(
        &large.repo,
        &large_state,
        &GitWcRules::default(),
        Some(4),
        PARALLEL_MIN_ENTRIES,
    )
    .unwrap());
}

#[cfg(unix)]
#[test]
fn parallel_verify_bounds_retained_fds_under_dir_fd_budget() {
    let mut f = setup();
    for d in 0..16usize {
        for i in 0..4usize {
            write(
                &f,
                &format!("dir_{d:02}/child_{i}.txt"),
                format!("payload-{d}-{i}").as_bytes(),
            );
        }
    }
    for i in 0..FILE_CHUNK_MIN_ENTRIES {
        write(&f, &format!("root_{i:03}.txt"), b"x");
    }
    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let saved = fresh_state(&f.repo);

    let _guard = RetainedFdBudgetGuard::set(2);
    assert!(verify_wc_matches_state_configured(
        &f.repo,
        &saved,
        &GitWcRules::default(),
        Some(4),
        0
    )
    .unwrap());
    let peak = last_scan_peak_retained_fds();
    assert!(
        peak > 0 && peak <= 2,
        "expected retained FD peak in 1..=2, got {peak}"
    );
}

#[test]
fn parallel_verify_catches_worker_panic_cleanly() {
    let err = run_verify_panic_shutdown_probe(3)
        .expect_err("panicking verify worker must surface an error");
    assert!(
        err.to_string().contains("panicked"),
        "unexpected error message: {err}"
    );
}

#[test]
fn nested_gitignore_tracked_in_ignored_dir_and_case_insensitive_rules() {
    let mut f = setup();
    write(&f, ".gitignore", b"ignored_dir/\n");
    write(&f, "sub/.gitignore", b"*.local\n!keep.local\n");
    write(&f, "sub/keep.local", b"kept");
    write(&f, "sub/drop.local", b"dropped");
    write(&f, "ignored_dir/tracked.txt", b"v1");
    // First snapshot without `ignored_dir/` in .gitignore so tracked.txt is tracked.
    write(&f, ".gitignore", b"");
    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    write(&f, ".gitignore", b"ignored_dir/\n");
    write(&f, "ignored_dir/untracked.txt", b"ignored-sibling");
    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let saved = fresh_state(&f.repo);

    for (workers, min_entries) in [(1usize, PARALLEL_MIN_ENTRIES), (4, 0)] {
        let guard = MetadataLogGuard::start();
        assert!(verify_wc_matches_state_configured(
            &f.repo,
            &saved,
            &GitWcRules::default(),
            Some(workers),
            min_entries,
        )
        .unwrap());
        let stats = guard.take();
        assert!(!stats.contains(&root(&f).join("sub/drop.local")));
        assert!(!stats.contains(&root(&f).join("ignored_dir/untracked.txt")));
    }

    // Adding an untracked file matching `!keep.local` or not ignored in `sub/` -> Ok(false).
    write(&f, "sub/new.txt", b"unignored");
    assert!(!verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());
    fs::remove_file(root(&f).join("sub/new.txt")).unwrap();

    // Modifying the tracked file inside the ignored directory -> Ok(false).
    write(&f, "ignored_dir/tracked.txt", b"v2-modified");
    assert!(!verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());
    write(&f, "ignored_dir/tracked.txt", b"v1");

    // Case-insensitive ignore rules (`ignore_case: true`).
    let mut f_ci = setup();
    write(&f_ci, ".gitignore", b"build/\n*.log\n");
    write(&f_ci, "Build/out.txt", b"artifact");
    write(&f_ci, "app.LOG", b"log");
    write(&f_ci, "src/lib.rs", b"code");
    let rules_ci = GitWcRules {
        ignore_case: true,
        ..GitWcRules::default()
    };
    let (report, _) = snapshot_with_rules(
        &f_ci.repo,
        &mut f_ci.idx,
        &f_ci.device,
        &[],
        &[],
        rules_ci.clone(),
        None,
    )
    .unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let saved_ci = fresh_state(&f_ci.repo);
    assert!(verify_wc_matches_state(&f_ci.repo, &saved_ci, &rules_ci).unwrap());
    // With case-sensitive rules, `Build/out.txt` and `app.LOG` are unignored -> Ok(false).
    assert!(!verify_wc_matches_state(&f_ci.repo, &saved_ci, &GitWcRules::default()).unwrap());
}

#[test]
fn detects_mtime_size_delete_add_and_nested_repository_changes() {
    let mut f = setup();
    write(&f, "a.txt", b"hello");
    write(&f, "sub/b.txt", b"world");
    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let saved = fresh_state(&f.repo);

    // Baseline matches in inline and parallel modes.
    assert!(verify_wc_matches_state_configured(
        &f.repo,
        &saved,
        &GitWcRules::default(),
        Some(1),
        0
    )
    .unwrap());
    assert!(verify_wc_matches_state_configured(
        &f.repo,
        &saved,
        &GitWcRules::default(),
        Some(4),
        0
    )
    .unwrap());

    // 1. Modified mtime with same size and content.
    let older = SystemTime::now() - Duration::from_secs(60);
    fs::OpenOptions::new()
        .write(true)
        .open(root(&f).join("a.txt"))
        .unwrap()
        .set_modified(older)
        .unwrap();
    assert!(!verify_wc_matches_state_configured(
        &f.repo,
        &saved,
        &GitWcRules::default(),
        Some(1),
        0
    )
    .unwrap());
    assert!(!verify_wc_matches_state_configured(
        &f.repo,
        &saved,
        &GitWcRules::default(),
        Some(4),
        0
    )
    .unwrap());

    // Re-snapshot and test size change.
    let _ = snap(&mut f);
    let saved = fresh_state(&f.repo);
    write(&f, "a.txt", b"hello-longer");
    assert!(!verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());

    // Re-snapshot and test deleted file.
    let _ = snap(&mut f);
    let saved = fresh_state(&f.repo);
    fs::remove_file(root(&f).join("sub/b.txt")).unwrap();
    assert!(!verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());

    // Restore, re-snapshot, and test added untracked file.
    write(&f, "sub/b.txt", b"world");
    let _ = snap(&mut f);
    let saved = fresh_state(&f.repo);
    write(&f, "sub/untracked.txt", b"new");
    assert!(!verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());
    fs::remove_file(root(&f).join("sub/untracked.txt")).unwrap();

    // Nested repository inside `sub/` -> Ok(false).
    fs::create_dir(root(&f).join("sub/.git")).unwrap();
    assert!(!verify_wc_matches_state_configured(
        &f.repo,
        &saved,
        &GitWcRules::default(),
        Some(1),
        0
    )
    .unwrap());
    assert!(!verify_wc_matches_state_configured(
        &f.repo,
        &saved,
        &GitWcRules::default(),
        Some(4),
        0
    )
    .unwrap());
}

#[cfg(unix)]
#[test]
fn unix_symlink_replacement_races_return_false() {
    let mut f = setup();
    write(&f, "sub/a.txt", b"alpha");
    write(&f, "file.txt", b"content");
    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let saved = fresh_state(&f.repo);
    assert!(verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());

    // 1. Replace tracked directory `sub/` with a symlink to a twin directory outside the repo.
    let external = setup();
    let external_dir = root(&external).join("twin");
    fs::create_dir(&external_dir).unwrap();
    fs::write(external_dir.join("a.txt"), b"alpha").unwrap();
    fs::remove_dir_all(root(&f).join("sub")).unwrap();
    std::os::unix::fs::symlink(&external_dir, root(&f).join("sub")).unwrap();

    assert!(
        !verify_wc_matches_state_configured(&f.repo, &saved, &GitWcRules::default(), Some(1), 0)
            .unwrap(),
        "inline verify must reject directory replaced by symlink"
    );
    assert!(
        !verify_wc_matches_state_configured(&f.repo, &saved, &GitWcRules::default(), Some(4), 0)
            .unwrap(),
        "parallel verify must reject directory replaced by symlink"
    );

    // Restore `sub/`, re-snapshot, then replace `file.txt` with a symlink.
    fs::remove_file(root(&f).join("sub")).unwrap();
    write(&f, "sub/a.txt", b"alpha");
    let _ = snap(&mut f);
    let saved = fresh_state(&f.repo);
    fs::write(external_dir.join("target.txt"), b"content").unwrap();
    fs::remove_file(root(&f).join("file.txt")).unwrap();
    std::os::unix::fs::symlink(external_dir.join("target.txt"), root(&f).join("file.txt")).unwrap();

    assert!(
        !verify_wc_matches_state_configured(&f.repo, &saved, &GitWcRules::default(), Some(1), 0)
            .unwrap(),
        "inline verify must reject file replaced by symlink"
    );
    assert!(
        !verify_wc_matches_state_configured(&f.repo, &saved, &GitWcRules::default(), Some(4), 0)
            .unwrap(),
        "parallel verify must reject file replaced by symlink"
    );
}

#[test]
fn non_normal_record_states_in_summary_return_false() {
    let mut f = setup();
    write(&f, "a.txt", b"hello");
    let _ = snap(&mut f);
    let base = fresh_state(&f.repo);
    let id = blob(&f, b"hello");

    let mut s = base;
    s.records.insert(
        b"unmat.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: Entry {
                    kind: EntryKind::File,
                    target: id,
                },
                reason: reason::UNSUPPORTED_KIND.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    // Out-of-band `insert` marks summary dirty -> O(1) conservative exit.
    assert!(!verify_wc_matches_state(&f.repo, &s, &GitWcRules::default()).unwrap());
}
