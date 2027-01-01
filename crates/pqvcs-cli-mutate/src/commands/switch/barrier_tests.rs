use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_cli_git::git::atomic_write::TestRenameHookGuard;
use pqvcs_cli_git::git::refs::barriers::{barrier_event_log, file_sync_log, BarrierEvent};
use pqvcs_cli_git::git::sync::marker_path as git_marker_path;
use pqvcs_cli_runtime::OutputBuffer;
use pqvcs_cli_wc::wc::checkout::checkout_syncfs_hook;

use super::{switch, SwitchArgs};
use crate::commands::init::{self, InitArgs};
use crate::commands::RunContext;
use crate::repo::{LockMode, Repo};
use crate::term::Presentation;

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

struct ColocatedRepo {
    root: PathBuf,
    repo_dir: PathBuf,
    key_store_dir: PathBuf,
}

impl ColocatedRepo {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ord-switch-barrier-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let repo_dir = root.join("repo");
        let key_store_dir = root.join("keys");
        fs::create_dir_all(&repo_dir).unwrap();

        run_git(&repo_dir, &["init", "-q", "-b", "main"]);
        run_git(&repo_dir, &["config", "user.name", "Switch Barrier Test"]);
        run_git(&repo_dir, &["config", "user.email", "switch@example.test"]);
        run_git(&repo_dir, &["config", "core.autocrlf", "false"]);
        run_git(&repo_dir, &["config", "maintenance.auto", "false"]);
        run_git(&repo_dir, &["config", "gc.auto", "0"]);

        fs::write(repo_dir.join("a.txt"), b"main-v1\n").unwrap();
        run_git(&repo_dir, &["add", "."]);
        run_git(&repo_dir, &["commit", "-q", "-m", "main initial"]);

        run_git(&repo_dir, &["checkout", "-q", "-b", "feat"]);
        fs::write(repo_dir.join("a.txt"), b"feat-v2\n").unwrap();
        run_git(&repo_dir, &["add", "."]);
        run_git(&repo_dir, &["commit", "-q", "-m", "feat change"]);
        run_git(&repo_dir, &["checkout", "-q", "main"]);

        let tmp = Self {
            root,
            repo_dir,
            key_store_dir,
        };
        let ctx = tmp.ctx();
        init::init(
            &InitArgs {
                git: true,
                no_git: false,
                strict: false,
                sha512: false,
                directory: None,
            },
            &ctx,
        )
        .expect("ord init colocated repo");
        tmp
    }

    fn ctx(&self) -> RunContext {
        let stdout = OutputBuffer::default();
        let stderr = OutputBuffer::default();
        RunContext::resolve_from(&self.repo_dir, &[], None)
            .unwrap()
            .with_key_store_dir(&self.key_store_dir)
            .with_presentation(Presentation::plain())
            .with_output_buffers(stdout, stderr)
    }

    fn repo(&self) -> Repo {
        Repo::open(&self.repo_dir, LockMode::Read).unwrap()
    }
}

impl Drop for ColocatedRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn switch_args(target: &str, create: bool) -> SwitchArgs {
    SwitchArgs {
        target: Some(target.to_owned()),
        create,
        detach: false,
        revision: None,
        track: None,
        carry: false,
        discard: false,
        dry_run: false,
        force: false,
    }
}

fn list_export_marker_temps(ord_git_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(ord_git_dir) else {
        return Vec::new();
    };
    entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("export-pending.tmp-"))
        })
        .collect()
}

fn count_loose_objects(objects_dir: &Path) -> usize {
    fn walk(dir: &Path) -> usize {
        let Ok(entries) = fs::read_dir(dir) else {
            return 0;
        };
        let mut count = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            let fname = entry.file_name();
            let Some(fname) = fname.to_str() else {
                continue;
            };
            if path.is_dir() {
                if fname != "pack" && fname != "info" {
                    count += walk(&path);
                }
            } else if !fname.contains(".tmp") && !fname.starts_with("tmp_obj_") {
                count += 1;
            }
        }
        count
    }
    walk(objects_dir)
}

#[test]
fn colocated_switch_enforces_two_phase_barrier1_for_checkout_and_equal_tree() {
    // 1. File-changing colocated `ord switch feat` (`skip_checkout == false`).
    {
        let tmp = ColocatedRepo::new("two-phase-checkout");
        let (ord_objects, checkout_marker, export_marker, ord_git_dir) = {
            let repo = tmp.repo();
            (
                repo.dir().join("objects"),
                repo.workspace_dir().join("checkout-pending"),
                git_marker_path(&repo),
                repo.workspace_dir().join("git"),
            )
        };
        let initial_ord_objects = count_loose_objects(&ord_objects);

        let events = Rc::new(RefCell::new(Vec::<&'static str>::new()));
        let events_syncfs = Rc::clone(&events);
        let events_rename = Rc::clone(&events);
        let ord_objects_cb = ord_objects.clone();
        let checkout_marker_cb = checkout_marker.clone();
        let export_marker_cb = export_marker.clone();

        pqvcs_kernel_store::fs::syncfs_hook::reset();
        checkout_syncfs_hook::reset();
        pqvcs_kernel_store::fs::syncfs_hook::set_on_call(move |call_idx| match call_idx {
            0 => {
                assert_eq!(
                    count_loose_objects(&ord_objects_cb),
                    initial_ord_objects,
                    "Phase 1 syncfs must run before .ord/objects renames"
                );
                assert!(
                    !checkout_marker_cb.exists(),
                    "Phase 1 syncfs must run before .ord/checkout-pending rename"
                );
                assert!(
                    !export_marker_cb.exists(),
                    "Phase 1 syncfs must run before .ord/git/export-pending rename"
                );
                events_syncfs.borrow_mut().push("phase1_syncfs");
            }
            1 => {
                assert!(
                    count_loose_objects(&ord_objects_cb) > initial_ord_objects,
                    ".ord/objects must be renamed before Phase 2 syncfs"
                );
                assert!(
                    !checkout_marker_cb.exists(),
                    "Phase 2 syncfs must run before .ord/checkout-pending rename"
                );
                assert!(
                    !export_marker_cb.exists(),
                    "Phase 2 syncfs must run before .ord/git/export-pending rename"
                );
                events_syncfs.borrow_mut().push("phase2_syncfs");
            }
            other => panic!("unexpected Barrier 1 syncfs call {other}"),
        });

        let checkout_marker_for_rename = checkout_marker.clone();
        let export_marker_for_rename = export_marker.clone();
        let rename_guard = TestRenameHookGuard::install(move |from, to| {
            if to == export_marker_for_rename {
                assert_eq!(
                    *events_rename.borrow(),
                    vec!["phase1_syncfs", "phase2_syncfs"],
                    ".ord/git/export-pending rename must happen after Phase 1 and Phase 2 syncfs"
                );
                assert!(
                    checkout_marker_for_rename.is_file(),
                    ".ord/checkout-pending must be published before .ord/git/export-pending"
                );
                events_rename.borrow_mut().push("export_marker_rename");
            }
            pqvcs_kernel::atomic_rename::rename_with_retry(from, to)
        });

        let ctx = tmp.ctx();
        switch(&switch_args("feat", false), &ctx).unwrap();
        drop(rename_guard);

        assert_eq!(pqvcs_kernel_store::fs::syncfs_hook::take_count(), 2);
        assert_eq!(checkout_syncfs_hook::take_count(), 1);
        assert_eq!(
            *events.borrow(),
            vec!["phase1_syncfs", "phase2_syncfs", "export_marker_rename"]
        );
        assert_eq!(fs::read(tmp.repo_dir.join("a.txt")).unwrap(), b"feat-v2\n");
        assert_eq!(
            run_git(&tmp.repo_dir, &["symbolic-ref", "--short", "HEAD"]),
            "feat"
        );
        assert_eq!(run_git(&tmp.repo_dir, &["status", "--porcelain"]), "");
        assert!(!checkout_marker.exists());
        assert!(!export_marker.exists());
        assert!(list_export_marker_temps(&ord_git_dir).is_empty());
    }

    // 2. Equal-tree colocated `ord switch -c equal-branch` (`skip_checkout == true`).
    {
        let tmp = ColocatedRepo::new("two-phase-equal-tree");
        let (ord_objects, export_marker, ord_git_dir) = {
            let repo = tmp.repo();
            (
                repo.dir().join("objects"),
                git_marker_path(&repo),
                repo.workspace_dir().join("git"),
            )
        };
        let initial_ord_objects = count_loose_objects(&ord_objects);

        let events = Rc::new(RefCell::new(Vec::<&'static str>::new()));
        let events_syncfs = Rc::clone(&events);
        let events_rename = Rc::clone(&events);
        let ord_objects_cb = ord_objects.clone();
        let export_marker_cb = export_marker.clone();

        pqvcs_kernel_store::fs::syncfs_hook::reset();
        checkout_syncfs_hook::reset();
        pqvcs_kernel_store::fs::syncfs_hook::set_on_call(move |call_idx| match call_idx {
            0 => {
                assert_eq!(
                    count_loose_objects(&ord_objects_cb),
                    initial_ord_objects,
                    "Phase 1 syncfs must run before .ord/objects renames"
                );
                assert!(
                    !export_marker_cb.exists(),
                    "Phase 1 syncfs must run before .ord/git/export-pending rename"
                );
                events_syncfs.borrow_mut().push("phase1_syncfs");
            }
            1 => {
                assert!(
                    count_loose_objects(&ord_objects_cb) > initial_ord_objects,
                    ".ord/objects must be renamed before Phase 2 syncfs"
                );
                assert!(
                    !export_marker_cb.exists(),
                    "Phase 2 syncfs must run before .ord/git/export-pending rename"
                );
                events_syncfs.borrow_mut().push("phase2_syncfs");
            }
            other => panic!("unexpected Barrier 1 syncfs call {other}"),
        });

        let export_marker_for_rename = export_marker.clone();
        let rename_guard = TestRenameHookGuard::install(move |from, to| {
            if to == export_marker_for_rename {
                assert_eq!(
                    *events_rename.borrow(),
                    vec!["phase1_syncfs", "phase2_syncfs"],
                    ".ord/git/export-pending rename must happen after Phase 1 and Phase 2 syncfs"
                );
                events_rename.borrow_mut().push("export_marker_rename");
            }
            pqvcs_kernel::atomic_rename::rename_with_retry(from, to)
        });

        let ctx = tmp.ctx();
        switch(&switch_args("equal-branch", true), &ctx).unwrap();
        drop(rename_guard);

        assert_eq!(pqvcs_kernel_store::fs::syncfs_hook::take_count(), 2);
        assert_eq!(checkout_syncfs_hook::take_count(), 0);
        assert_eq!(
            *events.borrow(),
            vec!["phase1_syncfs", "phase2_syncfs", "export_marker_rename"]
        );
        assert_eq!(
            run_git(&tmp.repo_dir, &["symbolic-ref", "--short", "HEAD"]),
            "equal-branch"
        );
        assert_eq!(run_git(&tmp.repo_dir, &["status", "--porcelain"]), "");
        assert!(!export_marker.exists());
        assert!(list_export_marker_temps(&ord_git_dir).is_empty());
    }
}

#[test]
fn colocated_switch_phase2_checkout_marker_rename_error_cleans_up_export_marker() {
    let tmp = ColocatedRepo::new("phase2-rename-err");
    let (checkout_marker, export_marker, ord_git_dir) = {
        let repo = tmp.repo();
        (
            repo.workspace_dir().join("checkout-pending"),
            git_marker_path(&repo),
            repo.workspace_dir().join("git"),
        )
    };
    let checkout_marker_cb = checkout_marker.clone();

    pqvcs_kernel_store::fs::syncfs_hook::reset();
    pqvcs_kernel_store::fs::syncfs_hook::set_on_call(move |call_idx| {
        if call_idx == 1 {
            // Force `.ord/checkout-pending` rename to fail with EISDIR right
            // before Phase 2 marker publication.
            fs::create_dir(&checkout_marker_cb).unwrap();
        }
    });

    let ctx = tmp.ctx();
    let err = switch(&switch_args("feat", false), &ctx).unwrap_err();
    let _ = pqvcs_kernel_store::fs::syncfs_hook::take_count();
    let _ = fs::remove_dir(&checkout_marker);

    assert!(matches!(err, crate::error::CliError::Io { .. }));
    assert!(
        !export_marker.exists(),
        ".ord/git/export-pending must not be stranded when .ord/checkout-pending rename fails"
    );
    assert!(
        list_export_marker_temps(&ord_git_dir).is_empty(),
        "staged .ord/git/export-pending temp file must be cleaned up on rename error"
    );
}

#[test]
fn colocated_switch_handles_enosys_and_eperm_at_barrier1_phases_and_barrier3() {
    let errnos = [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ];

    for errno in errnos {
        // 1. Barrier 1 Phase 1 & Phase 2 ENOSYS/EPERM on file-changing switch.
        for (label, fail_call) in [("b1-p1", 0usize), ("b1-p2", 1usize)] {
            let tmp = ColocatedRepo::new(&format!("{label}-{errno}"));
            let (export_marker, ord_git_dir) = {
                let repo = tmp.repo();
                (git_marker_path(&repo), repo.workspace_dir().join("git"))
            };

            pqvcs_kernel_store::fs::syncfs_hook::reset();
            pqvcs_kernel_store::fs::syncfs_hook::fail_on_call_errno(fail_call, errno);
            checkout_syncfs_hook::reset();

            let ctx = tmp.ctx();
            switch(&switch_args("feat", false), &ctx).unwrap();

            let _ = pqvcs_kernel_store::fs::syncfs_hook::take_count();
            let _ = checkout_syncfs_hook::take_count();

            assert_eq!(fs::read(tmp.repo_dir.join("a.txt")).unwrap(), b"feat-v2\n");
            assert_eq!(
                run_git(&tmp.repo_dir, &["symbolic-ref", "--short", "HEAD"]),
                "feat"
            );
            assert_eq!(run_git(&tmp.repo_dir, &["status", "--porcelain"]), "");
            assert!(!export_marker.exists());
            assert!(list_export_marker_temps(&ord_git_dir).is_empty());
        }

        // 2. Barrier 3 `syncfs_dir(&ws_dir)` ENOSYS/EPERM flushes deferred Git
        //    refs, HEAD, .git/index, and parent dirs before removing export-pending
        //    with `.ord/git` dir sync.
        {
            let tmp = ColocatedRepo::new(&format!("b3-{errno}"));
            let (export_marker, ord_git_dir) = {
                let repo = tmp.repo();
                (git_marker_path(&repo), repo.workspace_dir().join("git"))
            };
            let git_dir = tmp.repo_dir.join(".git");
            let head_path = git_dir.join("HEAD");
            let index_path = git_dir.join("index");
            let new_ref_path = git_dir.join("refs").join("heads").join("feat-copy");

            pqvcs_kernel_store::fs::syncfs_hook::reset();
            checkout_syncfs_hook::reset();
            checkout_syncfs_hook::fail_on_call_errno(0, errno);
            let _ = file_sync_log::take();
            let _ = barrier_event_log::take();
            let _ = pqvcs_cli_core::repo::dir_flush_log::take();

            // Create a new branch `feat-copy` at `feat` (file-changing switch
            // that also creates a new Git ref, updates HEAD, and resets .git/index).
            let ctx = tmp.ctx();
            switch(
                &SwitchArgs {
                    target: Some("feat-copy".to_owned()),
                    create: true,
                    detach: false,
                    revision: Some("feat".to_owned()),
                    track: None,
                    carry: false,
                    discard: false,
                    dry_run: false,
                    force: false,
                },
                &ctx,
            )
            .unwrap();

            assert_eq!(pqvcs_kernel_store::fs::syncfs_hook::take_count(), 2);
            assert_eq!(checkout_syncfs_hook::take_count(), 1);

            let synced_files = file_sync_log::take();
            let flushed_dirs = pqvcs_cli_core::repo::dir_flush_log::take();
            let events = barrier_event_log::take();

            assert!(
                synced_files.contains(&new_ref_path),
                "deferred Git ref must be synced on Barrier 3 fallback (errno={errno}): {synced_files:?}"
            );
            assert!(
                synced_files.contains(&head_path),
                "deferred Git HEAD must be synced on Barrier 3 fallback (errno={errno}): {synced_files:?}"
            );
            assert!(
                synced_files.contains(&index_path),
                "deferred .git/index must be synced on Barrier 3 fallback (errno={errno}): {synced_files:?}"
            );
            assert!(
                flushed_dirs.contains(&git_dir),
                ".git dir must be flushed on Barrier 3 fallback (errno={errno}): {flushed_dirs:?}"
            );
            assert!(
                flushed_dirs.contains(&git_dir.join("refs").join("heads")),
                ".git/refs/heads must be flushed on Barrier 3 fallback (errno={errno}): {flushed_dirs:?}"
            );
            assert!(
                flushed_dirs.contains(&ord_git_dir),
                ".ord/git must be flushed when removing export-pending after Barrier 3 fallback (errno={errno}): {flushed_dirs:?}"
            );
            let last_file_sync = events
                .iter()
                .rposition(|e| matches!(e, BarrierEvent::FileSync(_)))
                .expect("expected FileSync events");
            let first_dir_flush = events
                .iter()
                .position(|e| matches!(e, BarrierEvent::DirFlush(_)))
                .expect("expected DirFlush events");
            assert!(
                last_file_sync < first_dir_flush,
                "file syncs must complete before directory flushes: {events:?}"
            );

            assert_eq!(fs::read(tmp.repo_dir.join("a.txt")).unwrap(), b"feat-v2\n");
            assert_eq!(
                run_git(&tmp.repo_dir, &["symbolic-ref", "--short", "HEAD"]),
                "feat-copy"
            );
            assert_eq!(run_git(&tmp.repo_dir, &["status", "--porcelain"]), "");
            assert!(!export_marker.exists());
            assert!(list_export_marker_temps(&ord_git_dir).is_empty());
        }
    }
}
