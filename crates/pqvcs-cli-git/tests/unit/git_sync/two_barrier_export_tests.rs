use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::Scratch;
use pqvcs_cli_core::ops::test_support::view;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_cli_core::CliError;
use pqvcs_cli_git::bridge_context::BridgeContext;
use pqvcs_cli_git::git::atomic_write::{file_sync_log, TestRenameHookGuard};
use pqvcs_cli_git::git::mapping;
use pqvcs_cli_git::git::objects::loose::sync_data_hook as git_sync_data_hook;
use pqvcs_cli_git::git::sync::{
    export, load, marker_path, parse_marker, try_stage_save_export, StagedSaveExportOutcome,
};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::store::ObjectStore;

fn run_export(scratch: &mut Scratch) -> Result<(), CliError> {
    let m = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx)?;
    export(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &m,
    )?;
    Ok(())
}

fn list_marker_temps(repo: &Repo) -> Vec<PathBuf> {
    let dir = repo.workspace_dir().join("git");
    let Ok(entries) = fs::read_dir(dir) else {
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
#[allow(clippy::disallowed_methods)]
fn export_once_enforces_two_barrier_syncfs_and_flushes_git_dir() {
    let mut scratch = Scratch::new();
    scratch.save_file(1, b"hello.txt", b"hello two-barrier\n");

    let ord_objects = scratch.fixture.repo.dir().join("objects");
    let git_objects = scratch.fixture.repo.root().join(".git").join("objects");
    let marker = marker_path(&scratch.fixture.repo);
    let git_meta_dir = scratch.fixture.repo.workspace_dir().join("git");
    let initial_ord_objects = count_loose_objects(&ord_objects);
    let initial_git_objects = count_loose_objects(&git_objects);

    let events = Rc::new(RefCell::new(Vec::<&'static str>::new()));
    let events_syncfs = Rc::clone(&events);
    let events_rename = Rc::clone(&events);
    let ord_objects_cb = ord_objects.clone();
    let git_objects_cb = git_objects.clone();
    let marker_cb = marker.clone();
    let git_meta_cb = git_meta_dir.clone();

    pqvcs_kernel_store::fs::syncfs_hook::reset();
    pqvcs_kernel_store::fs::sync_data_hook::reset();
    git_sync_data_hook::reset();
    pqvcs_cli_core::repo::dir_flush_log::take();

    pqvcs_kernel_store::fs::syncfs_hook::set_on_call(move |call_idx| match call_idx {
        0 => {
            assert_eq!(
                count_loose_objects(&ord_objects_cb),
                initial_ord_objects,
                "Phase 1 syncfs must run before Ordinality loose object renames"
            );
            assert_eq!(
                count_loose_objects(&git_objects_cb),
                initial_git_objects,
                "Phase 1 syncfs must run before Git loose object renames"
            );
            assert!(
                !marker_cb.exists(),
                "Phase 1 syncfs must run before .ord/git/export-pending rename"
            );
            let temps: Vec<_> = fs::read_dir(&git_meta_cb)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("export-pending.tmp-"))
                })
                .collect();
            assert_eq!(
                temps.len(),
                1,
                "staged .ord/git/export-pending temp file must exist before Phase 1 syncfs"
            );
            assert!(
                !fs::read(&temps[0]).unwrap().is_empty(),
                "staged export marker temp file must have full payload before Phase 1 syncfs"
            );
            events_syncfs.borrow_mut().push("phase1_syncfs");
        }
        1 => {
            assert!(
                count_loose_objects(&ord_objects_cb) > initial_ord_objects,
                "Ordinality loose objects must be renamed before Phase 2 syncfs"
            );
            assert!(
                count_loose_objects(&git_objects_cb) > initial_git_objects,
                "Git loose objects must be renamed before Phase 2 syncfs"
            );
            assert!(
                !marker_cb.exists(),
                "Phase 2 syncfs must run before .ord/git/export-pending rename"
            );
            events_syncfs.borrow_mut().push("phase2_syncfs");
        }
        other => panic!("unexpected extra syncfs call {other} during export_once"),
    });

    let marker_for_rename = marker.clone();
    let git_meta_for_rename = git_meta_dir.clone();
    let rename_guard = TestRenameHookGuard::install(move |from, to| {
        if to == marker_for_rename {
            assert_eq!(
                *events_rename.borrow(),
                vec!["phase1_syncfs", "phase2_syncfs"],
                ".ord/git/export-pending rename must happen after Phase 1 and Phase 2 syncfs"
            );
            let flushed_so_far = pqvcs_cli_core::repo::dir_flush_log::take();
            assert!(
                !flushed_so_far.contains(&git_meta_for_rename),
                ".ord/git flush_dir must happen after .ord/git/export-pending rename"
            );
            events_rename.borrow_mut().push("marker_rename");
        }
        fs::rename(from, to)
    });

    run_export(&mut scratch).unwrap();
    drop(rename_guard);

    assert_eq!(pqvcs_kernel_store::fs::syncfs_hook::take_count(), 2);
    assert_eq!(
        pqvcs_kernel_store::fs::sync_data_hook::take_count(),
        0,
        "same-mount export must not regress to per-object sync_data"
    );
    assert_eq!(
        git_sync_data_hook::take_count(),
        0,
        "same-mount export must not regress to per-Git-object sync_data"
    );
    assert_eq!(
        *events.borrow(),
        vec!["phase1_syncfs", "phase2_syncfs", "marker_rename"]
    );
    let flushed_after_rename = pqvcs_cli_core::repo::dir_flush_log::take();
    assert!(
        flushed_after_rename.contains(&git_meta_dir),
        ".ord/git must be flushed via flush_dir after marker rename: {flushed_after_rename:?}"
    );
    assert!(list_marker_temps(&scratch.fixture.repo).is_empty());
}

fn prepare_staged_save_export(
    scratch: &Scratch,
    batch: &pqvcs_kernel_store::FsStoreBatch<'_>,
    tag: u8,
    file_name: &[u8],
    data: &[u8],
) -> Box<pqvcs_cli_git::git::sync::StagedSaveExport> {
    let blob = store_file(
        batch,
        scratch.fixture.repo.config().hash,
        data,
        &ChunkerParams::default(),
    )
    .unwrap();
    let tree = Tree::new(vec![TreeEntry {
        name: file_name.to_vec(),
        kind: EntryKind::File,
        target: blob,
    }])
    .unwrap();
    let tree_id = batch.put(&tree.encode().unwrap()).unwrap();
    let view_id = scratch.fixture.idx.current_view().unwrap().clone();
    let cur_view: View = load(&scratch.fixture.repo, &view_id).unwrap();
    let prev_tip = cur_view
        .branches()
        .iter()
        .find(|(b, _)| b.as_slice() == b"main")
        .map(|(_, id)| id.clone());
    let tip = batch
        .put(
            &Change {
                id: ChangeId([tag; 16]),
                parents: prev_tip.into_iter().collect(),
                predecessors: Vec::new(),
                tree: tree_id.clone(),
                description: format!("staged {tag}\n").into_bytes(),
                time: 1_700_000_000_000,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let wc = batch
        .put(
            &Change {
                id: ChangeId([tag.wrapping_add(100); 16]),
                parents: vec![tip.clone()],
                predecessors: Vec::new(),
                tree: tree_id,
                description: b"working copy\n".to_vec(),
                time: 1_700_000_000_000,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let next_view = view(&wc, Some(&tip));
    batch.put(&next_view.encode().unwrap()).unwrap();

    let wc_state = WcState::load(&scratch.fixture.repo).unwrap();
    let mut bridge = BridgeContext::default();
    let outcome = try_stage_save_export(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &scratch.fixture.device,
        batch,
        &next_view,
        &wc_state,
        &mut bridge,
    )
    .unwrap();
    let StagedSaveExportOutcome::Staged(staged) = outcome else {
        panic!("expected StagedSaveExportOutcome::Staged, got {outcome:?}");
    };
    staged
}

#[test]
#[allow(clippy::disallowed_methods)]
fn staged_save_flush_with_batch_and_marker_enforces_two_barrier_syncfs() {
    let mut scratch = Scratch::new();
    scratch.save_file(1, b"a.txt", b"v1\n");
    run_export(&mut scratch).unwrap();

    let ord_objects = scratch.fixture.repo.dir().join("objects");
    let git_objects = scratch.fixture.repo.root().join(".git").join("objects");
    let marker = marker_path(&scratch.fixture.repo);
    let git_meta_dir = scratch.fixture.repo.workspace_dir().join("git");
    let initial_ord_objects = count_loose_objects(&ord_objects);
    let initial_git_objects = count_loose_objects(&git_objects);
    let cursor = scratch.fixture.idx.ops().len();

    let batch = scratch.fixture.repo.store().batch();
    let mut staged = prepare_staged_save_export(&scratch, &batch, 2, b"b.txt", b"v2\n");

    let events = Rc::new(RefCell::new(Vec::<&'static str>::new()));
    let events_syncfs = Rc::clone(&events);
    let events_rename = Rc::clone(&events);
    let ord_objects_cb = ord_objects.clone();
    let git_objects_cb = git_objects.clone();
    let marker_cb = marker.clone();
    let git_meta_cb = git_meta_dir.clone();

    pqvcs_kernel_store::fs::syncfs_hook::reset();
    pqvcs_kernel_store::fs::sync_data_hook::reset();
    git_sync_data_hook::reset();
    pqvcs_cli_core::repo::dir_flush_log::take();

    pqvcs_kernel_store::fs::syncfs_hook::set_on_call(move |call_idx| match call_idx {
        0 => {
            assert_eq!(
                count_loose_objects(&ord_objects_cb),
                initial_ord_objects,
                "Phase 1 syncfs must run before Ordinality loose object renames"
            );
            assert_eq!(
                count_loose_objects(&git_objects_cb),
                initial_git_objects,
                "Phase 1 syncfs must run before Git loose object renames"
            );
            assert!(!marker_cb.exists());
            let temps: Vec<_> = fs::read_dir(&git_meta_cb)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("export-pending.tmp-"))
                })
                .collect();
            assert_eq!(temps.len(), 1);
            events_syncfs.borrow_mut().push("phase1_syncfs");
        }
        1 => {
            assert!(count_loose_objects(&ord_objects_cb) > initial_ord_objects);
            assert!(count_loose_objects(&git_objects_cb) > initial_git_objects);
            assert!(!marker_cb.exists());
            events_syncfs.borrow_mut().push("phase2_syncfs");
        }
        other => panic!("unexpected extra syncfs call {other} during flush_with_batch_and_marker"),
    });

    let marker_for_rename = marker.clone();
    let git_meta_for_rename = git_meta_dir.clone();
    let rename_guard = TestRenameHookGuard::install(move |from, to| {
        if to == marker_for_rename {
            assert_eq!(
                *events_rename.borrow(),
                vec!["phase1_syncfs", "phase2_syncfs"]
            );
            let flushed_so_far = pqvcs_cli_core::repo::dir_flush_log::take();
            assert!(!flushed_so_far.contains(&git_meta_for_rename));
            events_rename.borrow_mut().push("marker_rename");
        }
        fs::rename(from, to)
    });

    staged
        .flush_with_batch_and_marker(&scratch.fixture.repo, batch, cursor)
        .unwrap();
    drop(rename_guard);

    assert_eq!(pqvcs_kernel_store::fs::syncfs_hook::take_count(), 2);
    assert_eq!(pqvcs_kernel_store::fs::sync_data_hook::take_count(), 0);
    assert_eq!(git_sync_data_hook::take_count(), 0);
    assert_eq!(
        *events.borrow(),
        vec!["phase1_syncfs", "phase2_syncfs", "marker_rename"]
    );
    let flushed_after_rename = pqvcs_cli_core::repo::dir_flush_log::take();
    assert!(flushed_after_rename.contains(&git_meta_dir));
    assert!(marker.is_file());
    assert!(parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).is_ok());
    assert!(list_marker_temps(&scratch.fixture.repo).is_empty());
}

#[test]
fn staged_export_marker_cleans_up_temp_on_barrier1_failure_and_fallback() {
    // 1. Hard failure on Barrier 1 during export_once cleans up temp file.
    {
        let mut scratch = Scratch::new();
        scratch.save_file(1, b"a.txt", b"v1\n");

        pqvcs_kernel_store::fs::syncfs_hook::reset();
        pqvcs_kernel_store::fs::syncfs_hook::fail_on_call(0);
        let err = run_export(&mut scratch);
        assert!(
            err.is_err(),
            "expected Barrier 1 syncfs failure to propagate"
        );
        assert_eq!(pqvcs_kernel_store::fs::syncfs_hook::take_count(), 1);
        assert!(!marker_path(&scratch.fixture.repo).exists());
        assert!(
            list_marker_temps(&scratch.fixture.repo).is_empty(),
            "staged export marker temp file must be removed on Barrier 1 failure"
        );
    }

    // 2. Hard failure on Barrier 1 during StagedSaveExport::flush_with_batch_and_marker.
    {
        let mut scratch = Scratch::new();
        scratch.save_file(1, b"a.txt", b"v1\n");
        run_export(&mut scratch).unwrap();
        let cursor = scratch.fixture.idx.ops().len();
        let batch = scratch.fixture.repo.store().batch();
        let mut staged = prepare_staged_save_export(&scratch, &batch, 2, b"b.txt", b"v2\n");

        pqvcs_kernel_store::fs::syncfs_hook::reset();
        pqvcs_kernel_store::fs::syncfs_hook::fail_on_call(0);
        let err = staged.flush_with_batch_and_marker(&scratch.fixture.repo, batch, cursor);
        assert!(err.is_err());
        assert_eq!(pqvcs_kernel_store::fs::syncfs_hook::take_count(), 1);
        assert!(!marker_path(&scratch.fixture.repo).exists());
        assert!(list_marker_temps(&scratch.fixture.repo).is_empty());
    }

    // 3. ENOSYS and EPERM fallback on Barrier 1 cleans up staged temp file and
    //    writes .ord/git/export-pending with full durability.
    for errno in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ] {
        // 3a. StagedSaveExport::flush_with_batch_and_marker
        {
            let mut scratch = Scratch::new();
            scratch.save_file(1, b"a.txt", b"v1\n");
            run_export(&mut scratch).unwrap();
            let cursor = scratch.fixture.idx.ops().len();
            let batch = scratch.fixture.repo.store().batch();
            let mut staged = prepare_staged_save_export(&scratch, &batch, 2, b"b.txt", b"v2\n");
            let marker = marker_path(&scratch.fixture.repo);

            pqvcs_kernel_store::fs::syncfs_hook::reset();
            pqvcs_kernel_store::fs::syncfs_hook::fail_on_call_errno(0, errno);
            file_sync_log::take();

            staged
                .flush_with_batch_and_marker(&scratch.fixture.repo, batch, cursor)
                .unwrap();

            assert_eq!(pqvcs_kernel_store::fs::syncfs_hook::take_count(), 1);
            assert!(marker.is_file());
            assert!(parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).is_ok());
            assert!(
                list_marker_temps(&scratch.fixture.repo).is_empty(),
                "errno {errno}: staged export marker temp file must be cleaned up on fallback"
            );
            let synced_files = file_sync_log::take();
            assert!(
                synced_files.contains(&marker),
                "errno {errno}: fallback must write marker with full file sync: {synced_files:?}"
            );
        }

        // 3b. export_once
        {
            let mut scratch = Scratch::new();
            scratch.save_file(1, b"a.txt", b"v1\n");
            let marker = marker_path(&scratch.fixture.repo);

            pqvcs_kernel_store::fs::syncfs_hook::reset();
            pqvcs_kernel_store::fs::syncfs_hook::fail_on_call_errno(0, errno);
            file_sync_log::take();

            run_export(&mut scratch).unwrap();

            assert_eq!(pqvcs_kernel_store::fs::syncfs_hook::take_count(), 1);
            assert!(list_marker_temps(&scratch.fixture.repo).is_empty());
            let synced_files = file_sync_log::take();
            assert!(
                synced_files.contains(&marker),
                "errno {errno}: export_once fallback must write marker with full file sync: {synced_files:?}"
            );
        }
    }
}

#[test]
fn staged_save_barrier1_hooks_fallback_distinguishes_phase1_and_phase2_enosys_eperm() {
    let errnos = [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ];

    for errno in errnos {
        for (phase_label, fail_call) in [("phase1", 0usize), ("phase2", 1usize)] {
            let mut scratch = Scratch::new();
            scratch.save_file(1, b"a.txt", b"v1\n");
            run_export(&mut scratch).unwrap();

            let cursor = scratch.fixture.idx.ops().len();
            let batch = scratch.fixture.repo.store().batch();
            let mut staged = prepare_staged_save_export(&scratch, &batch, 2, b"b.txt", b"v2\n");
            staged.set_operation_cursor(cursor);
            let marker = marker_path(&scratch.fixture.repo);
            let git_objects = scratch.fixture.repo.root().join(".git").join("objects");
            let initial_git_objects = count_loose_objects(&git_objects);

            pqvcs_kernel_store::fs::syncfs_hook::reset();
            pqvcs_kernel_store::fs::syncfs_hook::fail_on_call_errno(fail_call, errno);
            pqvcs_cli_git::git::objects::loose::syncfs_hook::reset();
            pqvcs_cli_git::git::objects::loose::syncfs_hook::fail_with_errno(errno);
            git_sync_data_hook::reset();
            file_sync_log::take();

            staged
                .stage_barrier1_marker_linux(&scratch.fixture.repo)
                .unwrap();
            assert!(staged.has_barrier1_objects_linux());
            assert!(staged.has_barrier1_marker_linux());

            let used_syncfs = {
                let staged_cell = RefCell::new(&mut staged);
                batch
                    .finish_two_phase_with_same_mount_publish::<CliError, _, _>(
                        true,
                        || staged_cell.borrow_mut().publish_barrier1_objects_linux(),
                        true,
                        || staged_cell.borrow_mut().publish_barrier1_marker_linux(),
                    )
                    .unwrap()
            };
            assert!(!used_syncfs, "{phase_label} errno={errno}");

            staged
                .after_barrier1_linux(&scratch.fixture.repo, used_syncfs)
                .unwrap();

            assert_eq!(
                pqvcs_kernel_store::fs::syncfs_hook::take_count(),
                fail_call + 1,
                "{phase_label} errno={errno}"
            );
            let loose_syncfs_calls = pqvcs_cli_git::git::objects::loose::syncfs_hook::take_count();
            if fail_call == 0 {
                assert_eq!(
                    loose_syncfs_calls, 1,
                    "{phase_label} errno={errno}: Phase 1 fallback must call writer.flush()"
                );
            } else {
                assert_eq!(
                    loose_syncfs_calls, 0,
                    "{phase_label} errno={errno}: Phase 2 fallback must call writer.sync_published_fallback()"
                );
            }
            assert!(
                count_loose_objects(&git_objects) > initial_git_objects,
                "{phase_label} errno={errno}: Git loose objects must be published and durable"
            );
            assert!(
                git_sync_data_hook::take_count() > 0,
                "{phase_label} errno={errno}: Git loose objects must be synced via targeted fallback"
            );
            assert!(marker.is_file());
            assert!(parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).is_ok());
            assert!(list_marker_temps(&scratch.fixture.repo).is_empty());
            let synced_files = file_sync_log::take();
            assert!(
                synced_files.contains(&marker),
                "{phase_label} errno={errno}: export marker must be synced on fallback: {synced_files:?}"
            );
        }
    }
}
