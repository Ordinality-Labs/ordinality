use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::*;
use crate::wc::test_support::{setup, write};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::wc::GitWcRules;

#[cfg(target_os = "linux")]
#[test]
fn dirty_auto_snapshot_coalesces_objects_and_oplog_into_one_syncfs() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    use crate::wc::state::WcState;
    use pqvcs_cli_core::oplog_syncfs_hook;
    use pqvcs_kernel_store::fs::{sync_data_hook, syncfs_hook};

    let mut f = setup();
    write(&f, "hello.txt", b"initial");
    snap(&mut f);

    write(&f, "hello.txt", b"edited-once");
    oplog_syncfs_hook::reset();
    syncfs_hook::reset();
    sync_data_hook::reset();

    let (report, _, _) = snapshot_with_rules_and_options(
        &f.repo,
        &mut f.idx,
        &f.device,
        &[],
        &[],
        GitWcRules::default(),
        None,
        false,
        SnapshotRetention::FOR_STATUS,
    )
    .unwrap();

    assert!(report.op.is_some());
    assert_eq!(oplog_syncfs_hook::take_count(), 1);
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);

    let (reopened, open_report) = OpIndex::open(&f.repo).unwrap();
    assert_eq!(open_report.discarded_tail_bytes, 0);
    assert_eq!(reopened.ops().len(), f.idx.ops().len());
    assert_eq!(reopened.current_view(), f.idx.current_view());

    let view_id = reopened.current_view().unwrap();
    let view = View::decode(&f.repo.store().get(view_id).unwrap()).unwrap();
    assert_eq!(
        f.repo.read_wc_rev().unwrap(),
        Some(view.working_copy.clone())
    );
    let state = WcState::load(&f.repo).unwrap();
    assert!(state.records.contains_key(b"hello.txt".as_slice()));
}

#[cfg(target_os = "linux")]
#[test]
fn dirty_auto_snapshot_promoted_pack_coalesces_into_two_syncfs() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    use pqvcs_cli_core::oplog_syncfs_hook;
    use pqvcs_kernel_store::fs::{sync_data_hook, syncfs_hook};

    let mut f = setup();
    write(&f, "seed.txt", b"seed");
    snap(&mut f);

    for i in 0..270usize {
        write(
            &f,
            &format!("bulk-{i:04}.txt"),
            format!("promoted-pack-payload-{i:04}").as_bytes(),
        );
    }

    oplog_syncfs_hook::reset();
    syncfs_hook::reset();
    sync_data_hook::reset();

    let (report, _, _) = snapshot_with_rules_and_options(
        &f.repo,
        &mut f.idx,
        &f.device,
        &[],
        &[],
        GitWcRules::default(),
        None,
        false,
        SnapshotRetention::FOR_STATUS,
    )
    .unwrap();

    assert!(report.op.is_some());
    assert_eq!(
        syncfs_hook::take_count(),
        1,
        "promoted batch should issue exactly 1 Phase 1 syncfs"
    );
    assert_eq!(
        oplog_syncfs_hook::take_count(),
        1,
        "oplog commit should issue 1 Phase 2 syncfs"
    );
    assert_eq!(sync_data_hook::take_count(), 0);

    let (reopened, open_report) = OpIndex::open(&f.repo).unwrap();
    assert_eq!(open_report.discarded_tail_bytes, 0);
    let view_id = reopened.current_view().unwrap();
    let view = View::decode(&f.repo.store().get(view_id).unwrap()).unwrap();
    let change = Change::decode(&f.repo.store().get(&view.working_copy).unwrap()).unwrap();
    let tree = Tree::decode(&f.repo.store().get(&change.tree).unwrap()).unwrap();
    assert!(tree.entries().len() >= 270);
}

#[cfg(target_os = "linux")]
#[test]
fn dirty_auto_snapshot_falls_back_to_targeted_sync_on_enosys_and_eperm() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    use pqvcs_cli_core::oplog_syncfs_hook;
    use pqvcs_kernel_store::fs::{sync_data_hook, syncfs_hook};

    let mut f = setup();
    write(&f, "base.txt", b"base");
    snap(&mut f);

    for (idx, errno) in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ]
    .into_iter()
    .enumerate()
    {
        let content = format!("fallback-content-{idx}");
        write(&f, "dirty.txt", content.as_bytes());

        oplog_syncfs_hook::fail_with_errno(errno);
        syncfs_hook::reset();
        sync_data_hook::reset();

        let (report, _, _) = snapshot_with_rules_and_options(
            &f.repo,
            &mut f.idx,
            &f.device,
            &[],
            &[],
            GitWcRules::default(),
            None,
            false,
            SnapshotRetention::FOR_STATUS,
        )
        .unwrap();

        assert!(report.op.is_some(), "errno={errno}");
        assert_eq!(oplog_syncfs_hook::take_count(), 1, "errno={errno}");
        assert_eq!(syncfs_hook::take_count(), 0, "errno={errno}");
        // Blob + Tree + Revision + View are all flushed via targeted sync_data.
        assert!(
            sync_data_hook::take_count() >= 4,
            "expected targeted sync_data fallback for all published loose objects, errno={errno}"
        );

        let (mut reopened, open_report) = OpIndex::open(&f.repo).unwrap();
        assert_eq!(open_report.discarded_tail_bytes, 0, "errno={errno}");
        let view_id = reopened.current_view().unwrap();
        let view = View::decode(&f.repo.store().get(view_id).unwrap()).unwrap();
        assert_eq!(
            f.repo.read_wc_rev().unwrap(),
            Some(view.working_copy.clone()),
            "errno={errno}"
        );

        // Follow-up snapshot sees a clean working copy.
        let (clean, _, _) = snapshot_with_rules_and_options(
            &f.repo,
            &mut reopened,
            &f.device,
            &[],
            &[],
            GitWcRules::default(),
            None,
            false,
            SnapshotRetention::FOR_STATUS,
        )
        .unwrap();
        assert!(clean.op.is_none(), "errno={errno}");
    }
}

#[derive(Clone, Copy, Debug)]
enum CorruptTarget {
    View,
    Revision,
    Tree,
    Blob,
}

#[derive(Clone, Copy, Debug)]
enum DamageKind {
    Missing,
    ZeroLength,
}

#[test]
fn crash_recovery_discards_incomplete_uncheckpointed_trailing_snapshot() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    let targets = [
        CorruptTarget::View,
        CorruptTarget::Revision,
        CorruptTarget::Tree,
        CorruptTarget::Blob,
    ];
    let damages = [DamageKind::Missing, DamageKind::ZeroLength];

    for target in targets {
        for damage in damages {
            let mut f = setup();
            write(&f, "base.txt", b"base-content");
            snap(&mut f);

            let prev_op_count = f.idx.ops().len();
            let prev_view_id = f.idx.current_view().unwrap().clone();
            let prev_view = View::decode(&f.repo.store().get(&prev_view_id).unwrap()).unwrap();
            let prev_rev = prev_view.working_copy.clone();

            // Capture `.ord/opindex.cache` before the next snapshot to simulate
            // power loss after the oplog frame reached disk but before the
            // checkpoint updated.
            let cache_path = f.repo.dir().join("opindex.cache");
            let prev_cache = fs::read(&cache_path).unwrap();

            write(&f, "dirty.txt", b"new-dirty-content");
            let (snap_report, _, _) = snapshot_with_rules_and_options(
                &f.repo,
                &mut f.idx,
                &f.device,
                &[],
                &[],
                GitWcRules::default(),
                None,
                false,
                SnapshotRetention::FOR_STATUS,
            )
            .unwrap();
            assert!(snap_report.op.is_some());
            assert_eq!(f.idx.ops().len(), prev_op_count + 1);

            let bad_view_id = f.idx.current_view().unwrap().clone();
            let bad_view = View::decode(&f.repo.store().get(&bad_view_id).unwrap()).unwrap();
            let bad_rev_id = bad_view.working_copy.clone();
            let bad_change = Change::decode(&f.repo.store().get(&bad_rev_id).unwrap()).unwrap();
            let bad_tree_id = bad_change.tree.clone();
            let bad_tree = Tree::decode(&f.repo.store().get(&bad_tree_id).unwrap()).unwrap();
            let bad_blob_id: ObjectId = bad_tree
                .entries()
                .iter()
                .find(|e| e.name == b"dirty.txt")
                .unwrap()
                .target
                .clone();

            let damaged_id = match target {
                CorruptTarget::View => bad_view_id,
                CorruptTarget::Revision => bad_rev_id,
                CorruptTarget::Tree => bad_tree_id,
                CorruptTarget::Blob => bad_blob_id,
            };
            let obj_path = f.repo.store().object_path(&damaged_id);
            match damage {
                DamageKind::Missing => fs::remove_file(&obj_path).unwrap(),
                DamageKind::ZeroLength => fs::write(&obj_path, b"").unwrap(),
            }
            // Restore pre-snapshot checkpoint so the trailing SNAPSHOT is uncheckpointed.
            fs::write(&cache_path, &prev_cache).unwrap();

            let (mut recovered_idx, open_report) = OpIndex::open(&f.repo).unwrap();
            assert!(
                open_report.discarded_tail_bytes > 0,
                "target={target:?} damage={damage:?}"
            );
            let sidecar = open_report
                .sidecar
                .as_ref()
                .expect("sidecar path must be reported");
            assert!(sidecar.exists(), "sidecar must exist on disk");
            assert_eq!(
                recovered_idx.ops().len(),
                prev_op_count,
                "target={target:?} damage={damage:?}"
            );
            assert_eq!(
                recovered_idx.current_view(),
                Some(&prev_view_id),
                "target={target:?} damage={damage:?}"
            );
            assert_eq!(
                f.repo.read_wc_rev().unwrap(),
                Some(prev_rev),
                "wc-rev must be repaired after recovery, target={target:?} damage={damage:?}"
            );

            // Re-snapshotting the intact working copy succeeds and overwrites
            // any zero-length loose file safely.
            let (resnap, _, _) = snapshot_with_rules_and_options(
                &f.repo,
                &mut recovered_idx,
                &f.device,
                &[],
                &[],
                GitWcRules::default(),
                None,
                false,
                SnapshotRetention::FOR_STATUS,
            )
            .unwrap();
            assert!(
                resnap.op.is_some(),
                "re-snapshot must succeed, target={target:?} damage={damage:?}"
            );
            assert_eq!(recovered_idx.ops().len(), prev_op_count + 1);
            let final_view_id = recovered_idx.current_view().unwrap();
            let final_view = View::decode(&f.repo.store().get(final_view_id).unwrap()).unwrap();
            let final_change =
                Change::decode(&f.repo.store().get(&final_view.working_copy).unwrap()).unwrap();
            let final_tree =
                Tree::decode(&f.repo.store().get(&final_change.tree).unwrap()).unwrap();
            let blob_entry = final_tree
                .entries()
                .iter()
                .find(|e| e.name == b"dirty.txt")
                .unwrap();
            let content =
                pqvcs_kernel::chunk::read_file(f.repo.store(), &blob_entry.target).unwrap();
            assert_eq!(content, b"new-dirty-content");
        }
    }
}

#[test]
fn crash_recovery_never_truncates_checkpointed_snapshot_or_non_snapshot_op() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    let mut f = setup();
    write(&f, "a.txt", b"one");
    snap(&mut f);

    // 1. Checkpointed SNAPSHOT: deleting a blob after checkpointing must NOT
    // cause OpIndex::open to truncate the checkpointed frame (clean-run fast
    // path performs zero object checks).
    let snap_op_count = f.idx.ops().len();
    let snap_view =
        View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let snap_change =
        Change::decode(&f.repo.store().get(&snap_view.working_copy).unwrap()).unwrap();
    let snap_tree = Tree::decode(&f.repo.store().get(&snap_change.tree).unwrap()).unwrap();
    let blob_id = snap_tree
        .entries()
        .iter()
        .find(|e| e.name == b"a.txt")
        .unwrap()
        .target
        .clone();
    let blob_path = f.repo.store().object_path(&blob_id);
    let saved_blob = fs::read(&blob_path).unwrap();
    fs::remove_file(&blob_path).unwrap();

    let (idx_after_clean_open, report) = OpIndex::open(&f.repo).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    assert_eq!(idx_after_clean_open.ops().len(), snap_op_count);
    fs::write(&blob_path, &saved_blob).unwrap();

    // 2. Uncheckpointed trailing SAVE: even if its object is missing,
    // OpIndex::open must not truncate non-SNAPSHOT operations.
    let cache_path = f.repo.dir().join("opindex.cache");
    let prev_cache = fs::read(&cache_path).unwrap();

    let saved_rev = pqvcs_cli_core::ops::test_support::revision(
        &f.repo,
        ChangeId::random().unwrap(),
        Some(&snap_view.working_copy),
        b"saved",
    );
    let next_rev = pqvcs_cli_core::ops::test_support::revision(
        &f.repo,
        ChangeId::random().unwrap(),
        Some(&saved_rev),
        b"",
    );
    let save_view = View::new(
        next_rev.clone(),
        vec![(b"main".to_vec(), saved_rev.clone())],
    )
    .unwrap();
    let save_created = [saved_rev.clone(), next_rev.clone()];
    pqvcs_cli_core::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &save_view,
        &save_created,
        None,
    )
    .unwrap();
    let save_op_count = f.idx.ops().len();

    fs::remove_file(f.repo.store().object_path(&next_rev)).unwrap();
    fs::write(&cache_path, &prev_cache).unwrap();

    let (idx_after_save_open, save_report) = OpIndex::open(&f.repo).unwrap();
    assert_eq!(save_report.discarded_tail_bytes, 0);
    assert_eq!(idx_after_save_open.ops().len(), save_op_count);
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn deferred_checkpoint_skips_write_on_targeted_sync_failure_and_recovers_missing_object() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    use pqvcs_cli_core::oplog_syncfs_hook;
    use pqvcs_kernel_store::fs::{sync_data_hook, syncfs_hook};

    for errno in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ] {
        let mut f = setup();
        write(&f, "base.txt", b"base-content");
        snap(&mut f);

        let prev_op_count = f.idx.ops().len();
        let prev_view_id = f.idx.current_view().unwrap().clone();
        let prev_view = View::decode(&f.repo.store().get(&prev_view_id).unwrap()).unwrap();
        let prev_rev = prev_view.working_copy.clone();
        let cache_path = f.repo.dir().join("opindex.cache");
        let prev_cache = fs::read(&cache_path).unwrap();

        write(&f, "dirty.txt", b"unsynced-content");
        oplog_syncfs_hook::fail_with_errno(errno);
        syncfs_hook::reset();
        sync_data_hook::fail_on_call(0);

        let err = snapshot_with_rules_and_options(
            &f.repo,
            &mut f.idx,
            &f.device,
            &[],
            &[],
            GitWcRules::default(),
            None,
            false,
            SnapshotRetention::FOR_STATUS,
        )
        .unwrap_err();
        let _ = err;

        assert_eq!(oplog_syncfs_hook::take_count(), 1, "errno={errno}");
        assert_eq!(syncfs_hook::take_count(), 0, "errno={errno}");
        assert!(sync_data_hook::take_count() >= 1, "errno={errno}");

        // `.ord/opindex.cache` must remain untouched at the prior offset when
        // `published.sync_targeted()` fails.
        assert_eq!(
            fs::read(&cache_path).unwrap(),
            prev_cache,
            "opindex.cache must not advance before targeted sync succeeds, errno={errno}"
        );

        // Remove the new snapshot's blob without modifying `.ord/opindex.cache`
        // to simulate power loss before targeted syncing completed.
        let bad_view_id = f.idx.current_view().unwrap().clone();
        let bad_view = View::decode(&f.repo.store().get(&bad_view_id).unwrap()).unwrap();
        let bad_change =
            Change::decode(&f.repo.store().get(&bad_view.working_copy).unwrap()).unwrap();
        let bad_tree = Tree::decode(&f.repo.store().get(&bad_change.tree).unwrap()).unwrap();
        let bad_blob_id = bad_tree
            .entries()
            .iter()
            .find(|e| e.name == b"dirty.txt")
            .unwrap()
            .target
            .clone();
        fs::remove_file(f.repo.store().object_path(&bad_blob_id)).unwrap();

        // Reopening must detect the uncheckpointed trailing SNAPSHOT and recover it.
        let (mut recovered_idx, open_report) = OpIndex::open(&f.repo).unwrap();
        assert!(
            open_report.discarded_tail_bytes > 0,
            "expected incomplete trailing SNAPSHOT recovery, errno={errno}"
        );
        let sidecar = open_report
            .sidecar
            .as_ref()
            .expect("sidecar path must be reported");
        assert!(
            sidecar.exists(),
            "sidecar must exist on disk, errno={errno}"
        );
        assert_eq!(recovered_idx.ops().len(), prev_op_count, "errno={errno}");
        assert_eq!(
            recovered_idx.current_view(),
            Some(&prev_view_id),
            "errno={errno}"
        );
        assert_eq!(
            f.repo.read_wc_rev().unwrap(),
            Some(prev_rev),
            "wc-rev must be repaired after recovery, errno={errno}"
        );

        // Re-snapshot under ENOSYS/EPERM with targeted syncing succeeding:
        // `.ord/opindex.cache` must now update to include the new SNAPSHOT.
        let cache_before_resnap = fs::read(&cache_path).unwrap();
        oplog_syncfs_hook::fail_with_errno(errno);
        syncfs_hook::reset();
        sync_data_hook::reset();

        let (resnap, _, _) = snapshot_with_rules_and_options(
            &f.repo,
            &mut recovered_idx,
            &f.device,
            &[],
            &[],
            GitWcRules::default(),
            None,
            false,
            SnapshotRetention::FOR_STATUS,
        )
        .unwrap();
        assert!(resnap.op.is_some(), "errno={errno}");
        assert_eq!(oplog_syncfs_hook::take_count(), 1, "errno={errno}");
        assert_eq!(syncfs_hook::take_count(), 0, "errno={errno}");
        assert!(
            sync_data_hook::take_count() >= 1,
            "expected targeted sync_data fallback on retry, errno={errno}"
        );

        let cache_after_resnap = fs::read(&cache_path).unwrap();
        assert_ne!(
            cache_after_resnap, cache_before_resnap,
            "opindex.cache must update after published.sync_targeted() succeeds, errno={errno}"
        );

        // Verify the new SNAPSHOT is now checkpointed (fast-path open does not
        // inspect or truncate checkpointed frames).
        let final_view_id = recovered_idx.current_view().unwrap().clone();
        let final_view = View::decode(&f.repo.store().get(&final_view_id).unwrap()).unwrap();
        let final_change =
            Change::decode(&f.repo.store().get(&final_view.working_copy).unwrap()).unwrap();
        let final_tree = Tree::decode(&f.repo.store().get(&final_change.tree).unwrap()).unwrap();
        let final_blob_id = final_tree
            .entries()
            .iter()
            .find(|e| e.name == b"dirty.txt")
            .unwrap()
            .target
            .clone();
        let final_blob_path = f.repo.store().object_path(&final_blob_id);
        let saved_blob = fs::read(&final_blob_path).unwrap();
        fs::remove_file(&final_blob_path).unwrap();

        let (reopened, reopen_report) = OpIndex::open(&f.repo).unwrap();
        assert_eq!(reopen_report.discarded_tail_bytes, 0, "errno={errno}");
        assert_eq!(reopened.ops().len(), prev_op_count + 1, "errno={errno}");
        assert_eq!(
            reopened.current_view(),
            Some(&final_view_id),
            "errno={errno}"
        );
        fs::write(&final_blob_path, &saved_blob).unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn failed_coalesced_snapshot_cleans_up_staged_wc_state_without_mutating_state_or_journal() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    use crate::wc::state::{self, WcState};
    use pqvcs_cli_core::oplog_syncfs_hook;

    let has_wc_state_temps = |ws_dir: &std::path::Path| -> bool {
        fs::read_dir(ws_dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name.starts_with("wc-state.tmp-") || name.starts_with("wc-state.journal.tmp-")
            })
    };

    let mut f = setup();
    for i in 0..60usize {
        write(&f, &format!("f{i:03}.txt"), format!("seed-{i}").as_bytes());
    }
    snap(&mut f);
    // Start from a clean base `.ord/wc-state` with no journal.
    WcState::load(&f.repo).unwrap().save(&f.repo).unwrap();

    let base_path = state::path(&f.repo);
    let jpath = state::journal_path(&f.repo);
    let prior_base = fs::read(&base_path).unwrap();
    assert!(!jpath.exists());

    // 1. Staged new-journal write: failing record_batch_coalesced_with_op_ids
    //    must clean up the staged temp file and leave base & journal untouched.
    write(&f, "f000.txt", b"edit-1");
    oplog_syncfs_hook::fail_with_errno(rustix::io::Errno::IO.raw_os_error());
    let err = snapshot_with_rules_and_options(
        &f.repo,
        &mut f.idx,
        &f.device,
        &[],
        &[],
        GitWcRules::default(),
        None,
        false,
        SnapshotRetention::FOR_STATUS,
    )
    .unwrap_err();
    let _ = err;
    oplog_syncfs_hook::reset();
    assert!(
        !has_wc_state_temps(f.repo.workspace_dir()),
        "staged wc-state temp file must be removed when oplog commit fails"
    );
    assert_eq!(fs::read(&base_path).unwrap(), prior_base);
    assert!(!jpath.exists());

    // 2. Successful snapshot creates `.ord/wc-state.journal`, then a failed
    //    in-place journal append must leave both base and journal untouched.
    let mut f2 = setup();
    for i in 0..60usize {
        write(&f2, &format!("f{i:03}.txt"), format!("seed-{i}").as_bytes());
    }
    snap(&mut f2);
    WcState::load(&f2.repo).unwrap().save(&f2.repo).unwrap();

    let base_path2 = state::path(&f2.repo);
    let jpath2 = state::journal_path(&f2.repo);
    let prior_base2 = fs::read(&base_path2).unwrap();

    write(&f2, "f000.txt", b"edit-1");
    let (ok_report, _, _) = snapshot_with_rules_and_options(
        &f2.repo,
        &mut f2.idx,
        &f2.device,
        &[],
        &[],
        GitWcRules::default(),
        None,
        false,
        SnapshotRetention::FOR_STATUS,
    )
    .unwrap();
    assert!(ok_report.op.is_some());
    assert!(jpath2.exists());
    let prior_journal = fs::read(&jpath2).unwrap();

    write(&f2, "f001.txt", b"edit-2");
    oplog_syncfs_hook::fail_with_errno(rustix::io::Errno::IO.raw_os_error());
    let err = snapshot_with_rules_and_options(
        &f2.repo,
        &mut f2.idx,
        &f2.device,
        &[],
        &[],
        GitWcRules::default(),
        None,
        false,
        SnapshotRetention::FOR_STATUS,
    )
    .unwrap_err();
    let _ = err;
    oplog_syncfs_hook::reset();
    assert!(!has_wc_state_temps(f2.repo.workspace_dir()));
    assert_eq!(fs::read(&base_path2).unwrap(), prior_base2);
    assert_eq!(
        fs::read(&jpath2).unwrap(),
        prior_journal,
        "failed oplog append must never mutate active .ord/wc-state.journal"
    );
}
