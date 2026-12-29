//! Public-API `ops` unit tests relocated from `src/ops.rs`.

mod git_tests {
    use pqvcs_kernel::git::{HeadState, ObjectFormat};
    use pqvcs_kernel::history::ChangeId;

    use pqvcs_cli::error::CliError;
    use pqvcs_cli::ops::{record, OpIndex};
    use pqvcs_cli::revset;
    use pqvcs_cli_test_support::lib_fixture::{
        fixture, init, revision, snapshot, undo, view, Fixture,
    };
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::GitSyncRecord;
    use pqvcs_kernel::hash::ObjectId;
    use pqvcs_kernel::history::View;
    use pqvcs_kernel::record::{op_type, LocalOperationRecord};
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel::KernelError;

    fn sync_record(f: &Fixture, revisions: Vec<ObjectId>) -> ObjectId {
        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![],
            revisions,
        )
        .unwrap();
        f.repo.store().put(&sync.encode().unwrap()).unwrap()
    }

    #[test]
    fn replay_reports_a_missing_git_sync_object_at_the_operation_position() {
        let mut f = fixture();
        let wc = init(&mut f);
        let imported_revision = revision(&f.repo, ChangeId([6; 16]), None, b"import");
        let imported_view = view(&wc, Some(&imported_revision));
        let sync = sync_record(&f, vec![imported_revision]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &imported_view,
            std::slice::from_ref(&sync),
            None,
        )
        .unwrap();
        // Remove both the object and the derived checkpoint to exercise cold lazy replay.
        let _ = std::fs::remove_file(f.repo.dir().join("opindex.cache"));
        std::fs::remove_file(f.repo.store().object_path(&sync)).unwrap();
        let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        let error = replayed.ensure_git_syncs_hydrated().unwrap_err();
        assert!(
            matches!(error, CliError::Kernel(KernelError::Corrupt { index: 1 })),
            "{error}"
        );
    }

    #[test]
    fn replay_reports_a_damaged_git_sync_object_at_the_operation_position() {
        let mut f = fixture();
        let wc = init(&mut f);
        let imported_revision = revision(&f.repo, ChangeId([7; 16]), None, b"import");
        let imported_view = view(&wc, Some(&imported_revision));
        let sync = sync_record(&f, vec![imported_revision]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &imported_view,
            std::slice::from_ref(&sync),
            None,
        )
        .unwrap();
        // Remove the derived checkpoint so cold lazy replay must read the object on hydration.
        let _ = std::fs::remove_file(f.repo.dir().join("opindex.cache"));
        let path = f.repo.store().object_path(&sync);
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();
        let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        let error = replayed.ensure_git_syncs_hydrated().unwrap_err();
        assert!(
            matches!(error, CliError::Kernel(KernelError::Corrupt { index: 1 })),
            "{error}"
        );
    }

    #[test]
    fn git_export_refuses_a_changed_view() {
        let mut f = fixture();
        let wc = init(&mut f);
        let changed = view(&wc, Some(&wc));
        let changed_id = ObjectId::of(f.repo.config().hash, &changed).unwrap();
        let sync = sync_record(&f, vec![]);
        let before = f.idx.current_view().cloned();
        let error = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_EXPORT,
            &changed,
            &[sync],
            None,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CliError::Kernel(KernelError::InvalidParams(
                "this operation type keeps the view unchanged"
            ))
        ));
        assert_eq!(f.idx.ops().len(), 1);
        assert_eq!(f.idx.current_view(), before.as_ref());
        assert!(!f.repo.store().contains(&changed_id).unwrap());
    }

    #[test]
    fn git_import_registers_revisions_for_revset_and_creator() {
        let mut f = fixture();
        let wc = init(&mut f);
        let first_change = ChangeId([1; 16]);
        let second_change = ChangeId([2; 16]);
        let first = revision(&f.repo, first_change, None, b"first import");
        let second = revision(&f.repo, second_change, Some(&first), b"second import");
        let sync = sync_record(&f, vec![first.clone(), second.clone()]);
        let input = f.idx.current_view().unwrap().clone();
        let imported_view = view(&wc, Some(&second));
        let imported = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &imported_view,
            std::slice::from_ref(&sync),
            None,
        )
        .unwrap();
        let last_pos = f.idx.ops().len() - 1;
        let op = f
            .idx
            .record(last_pos)
            .unwrap()
            .to_signed::<LocalOperationRecord>()
            .unwrap()
            .decode_record()
            .unwrap();
        assert_eq!(op.inputs, [input]);
        let output = ObjectId::of(f.repo.config().hash, &imported_view).unwrap();
        assert_eq!(op.outputs, [output, sync]);

        let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        for idx in [&f.idx, &replayed] {
            assert_eq!(
                idx.revisions(),
                &[wc.clone(), first.clone(), second.clone()]
            );
            for (change, rev) in [(first_change, &first), (second_change, &second)] {
                assert_eq!(idx.creator(rev).unwrap().op_id, imported);
                assert_eq!(&revset::resolve(&f.repo, idx, &rev.render()).unwrap(), rev);
                assert_eq!(
                    &revset::resolve(&f.repo, idx, &change.render()).unwrap(),
                    rev
                );
            }
        }
    }

    #[test]
    fn plain_undo_takes_changed_imports_and_skips_exports_and_unchanged_imports() {
        let mut f = fixture();
        init(&mut f);
        let (snapshot_op, wc) = snapshot(&mut f, ChangeId([3; 16]), b"snapshot");
        let imported_revision = revision(&f.repo, ChangeId([4; 16]), None, b"import");
        let imported_view = view(&wc, Some(&imported_revision));
        let sync = sync_record(&f, vec![imported_revision]);
        let imported = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &imported_view,
            &[sync],
            None,
        )
        .unwrap();
        assert_eq!(f.idx.undo_target().unwrap().op_id, imported);

        let export_revision = revision(&f.repo, ChangeId([5; 16]), None, b"export");
        let sync = sync_record(&f, vec![export_revision.clone()]);
        let exported = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_EXPORT,
            &imported_view,
            &[sync],
            None,
        )
        .unwrap();
        assert_eq!(f.idx.undo_target().unwrap().op_id, imported);

        let sync = sync_record(&f, vec![]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &imported_view,
            &[sync],
            None,
        )
        .unwrap();
        let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(replayed.creator(&export_revision).unwrap().op_id, exported);
        assert_eq!(replayed.undo_target().unwrap().op_id, imported);
        let undo_op = undo(&mut f, &imported);
        assert_eq!(f.idx.undo_target().unwrap().op_id, snapshot_op);
        assert_eq!(f.idx.redo_target().unwrap().op_id, undo_op);

        // A colocated Git export after undo must not supersede redo.
        let post_undo_view =
            View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
        let post_sync = sync_record(&f, vec![]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_EXPORT,
            &post_undo_view,
            &[post_sync],
            None,
        )
        .unwrap();
        assert_eq!(f.idx.redo_target().unwrap().op_id, undo_op);
    }

    #[test]
    fn redo_target_tracks_undo_stack_and_stops_at_new_work() {
        let mut f = fixture();
        init(&mut f);
        assert!(f.idx.redo_target().is_none());

        let change = ChangeId([7; 16]);
        let (s1, _) = snapshot(&mut f, change, b"one");
        let (s2, _) = snapshot(&mut f, change, b"two");
        assert!(f.idx.redo_target().is_none());

        // Two consecutive undos build a redo stack: u2 then u1.
        let u1 = undo(&mut f, &s2);
        assert_eq!(f.idx.redo_target().unwrap().op_id, u1);
        let u2 = undo(&mut f, &s1);
        assert_eq!(f.idx.redo_target().unwrap().op_id, u2);

        // Redo u2 -> next redo target is u1.
        undo(&mut f, &u2);
        assert_eq!(f.idx.redo_target().unwrap().op_id, u1);

        // Redo u1 -> stack empty.
        undo(&mut f, &u1);
        assert!(f.idx.redo_target().is_none());

        // Undo again, then record new work -> redo is superseded.
        let u3 = undo(&mut f, &s2);
        assert_eq!(f.idx.redo_target().unwrap().op_id, u3);
        let _s3 = snapshot(&mut f, change, b"three");
        assert!(f.idx.redo_target().is_none());
    }

    #[test]
    fn open_rejects_read_lock_mode() {
        let f = fixture();
        let root = f.repo.root().to_path_buf();
        drop(f.idx);
        drop(f.repo);

        let read_repo =
            pqvcs_cli::repo::Repo::open(&root, pqvcs_cli::repo::LockMode::Read).unwrap();
        let err = OpIndex::open(&read_repo).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
            "expected InvalidParams when opening OpIndex under LockMode::Read, got {err:?}"
        );
    }

    #[test]
    fn on_demand_reads_match_across_open_read_only_and_post_append() {
        let mut f = fixture();
        init(&mut f);
        let change = ChangeId([9; 16]);
        let _ = snapshot(&mut f, change, b"s1");
        let _ = snapshot(&mut f, change, b"s2");

        let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(f.idx.ops().len(), 3);
        assert_eq!(ro.ops().len(), 3);

        // OpLogFile stores only frame offsets (no retained Vec<StoredRecord>),
        // so its stack size stays small and constant regardless of record size.
        assert!(std::mem::size_of::<pqvcs_kernel::log::OpLogFile>() < 256);

        for pos in 0..3 {
            let rw_stored = f.idx.record(pos).unwrap();
            let ro_stored = ro.record(pos).unwrap();
            assert_eq!(rw_stored, ro_stored);
            let rw_op = f.idx.operation(pos).unwrap();
            let ro_op = ro.operation(pos).unwrap();
            assert_eq!(rw_op, ro_op);
            assert_eq!(
                rw_op,
                rw_stored
                    .decode_signed_payload::<LocalOperationRecord>()
                    .unwrap()
                    .record
            );
            assert_eq!(f.idx.ops()[pos].client_time, rw_op.client_time);
        }
        assert!(matches!(
            f.idx.record(3),
            Err(KernelError::InvalidParams(_))
        ));
        assert!(matches!(ro.record(3), Err(KernelError::InvalidParams(_))));

        // Appending via record() makes the new frame immediately readable on demand.
        let _ = snapshot(&mut f, change, b"s3");
        assert_eq!(f.idx.ops().len(), 4);
        let appended_stored = f.idx.record(3).unwrap();
        let appended_op = f.idx.operation(3).unwrap();
        assert_eq!(
            appended_op,
            appended_stored
                .decode_signed_payload::<LocalOperationRecord>()
                .unwrap()
                .record
        );
        let (reopened_ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(reopened_ro.record(3).unwrap(), appended_stored);
        assert_eq!(reopened_ro.operation(3).unwrap(), appended_op);
        assert_eq!(
            reopened_ro.read_all_records().unwrap(),
            f.idx.read_all_records().unwrap()
        );
    }

    #[test]
    fn nested_undo_and_redo_marks_preserve_exact_undone_state() {
        let mut f = fixture();
        init(&mut f);
        let change = ChangeId([11; 16]);
        let (s1, _) = snapshot(&mut f, change, b"one");
        let (_s2, _) = snapshot(&mut f, change, b"two");
        let (s3, _) = snapshot(&mut f, change, b"three");
        let (s4, _) = snapshot(&mut f, change, b"four");

        // u1 undoes s3.. (marks s3, s4).
        let u1 = undo(&mut f, &s3);
        let undone_flags =
            |idx: &OpIndex| -> Vec<bool> { idx.ops().iter().map(|op| op.undone).collect() };
        assert_eq!(
            undone_flags(&f.idx),
            vec![false, false, false, true, true, false]
        );
        assert_eq!(f.idx.redo_target().unwrap().op_id, u1);

        // u2 undoes s1.. (marks s1, s2, s3, s4; overlaps u1's marks on s3, s4).
        let u2 = undo(&mut f, &s1);
        assert_eq!(
            undone_flags(&f.idx),
            vec![false, true, true, true, true, false, false]
        );
        assert_eq!(f.idx.redo_target().unwrap().op_id, u2);

        // Redoing u1 clears only u1's marks: s3 and s4 remain undone because u2 still marks them.
        undo(&mut f, &u1);
        assert_eq!(
            undone_flags(&f.idx),
            vec![false, true, true, true, true, false, false, false]
        );
        assert_eq!(f.idx.redo_target().unwrap().op_id, u2);

        // Redoing u2 clears u2's marks: all snapshots are restored to undone == false.
        undo(&mut f, &u2);
        assert_eq!(
            undone_flags(&f.idx),
            vec![false, false, false, false, false, false, false, false, false]
        );
        assert!(f.idx.redo_target().is_none());
        assert_eq!(f.idx.undo_target().unwrap().op_id, s4);

        // Replaying from disk produces identical undo/redo state.
        let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(undone_flags(&replayed), undone_flags(&f.idx));
        assert_eq!(replayed.redo_target(), f.idx.redo_target());
        assert_eq!(replayed.undo_target(), f.idx.undo_target());
    }

    #[test]
    fn checkpoint_deletion_truncation_and_corruption_fall_back_transparently() {
        let mut f = fixture();
        let wc = init(&mut f);
        let first = revision(&f.repo, ChangeId([21; 16]), None, b"import-1");
        let imported_view = view(&wc, Some(&first));
        let sync1 = sync_record(&f, vec![first.clone()]);
        let import1 = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &imported_view,
            std::slice::from_ref(&sync1),
            None,
        )
        .unwrap();
        let (_snap_op, snap_rev) = snapshot(&mut f, ChangeId([22; 16]), b"snap");
        let second = revision(&f.repo, ChangeId([23; 16]), Some(&first), b"import-2");
        let view2 = view(&snap_rev, Some(&second));
        let sync2 = sync_record(&f, vec![second.clone()]);
        let import2 = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &view2,
            std::slice::from_ref(&sync2),
            None,
        )
        .unwrap();

        let ckpt_path = f.repo.dir().join("opindex.cache");
        assert!(ckpt_path.is_file(), "writer must persist opindex.cache");
        let valid_ckpt = std::fs::read(&ckpt_path).unwrap();

        let assert_matches_live = |idx: &OpIndex| {
            assert_eq!(idx.ops().len(), f.idx.ops().len());
            assert_eq!(idx.current_view(), f.idx.current_view());
            assert_eq!(idx.git_syncs(), f.idx.git_syncs());
            assert_eq!(idx.git_sync_entries(), f.idx.git_sync_entries());
            assert_eq!(idx.revisions(), f.idx.revisions());
            assert_eq!(idx.creator(&first).unwrap().op_id, import1);
            assert_eq!(idx.creator(&second).unwrap().op_id, import2);
            assert_eq!(idx.created_revisions(1), std::slice::from_ref(&first));
            assert_eq!(idx.created_revisions(3), std::slice::from_ref(&second));
            assert_eq!(
                idx.read_all_records().unwrap(),
                f.idx.read_all_records().unwrap()
            );
        };

        // 1. Warm checkpoint.
        let (warm, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_matches_live(&warm);

        // 2. Deleted checkpoint: read-only must not recreate it.
        std::fs::remove_file(&ckpt_path).unwrap();
        let (deleted_ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert!(
            !ckpt_path.exists(),
            "open_read_only must not create opindex.cache"
        );
        assert_matches_live(&deleted_ro);

        // 3. Truncated checkpoint.
        std::fs::write(&ckpt_path, &valid_ckpt[..valid_ckpt.len() / 2]).unwrap();
        let (trunc_ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_matches_live(&trunc_ro);

        // 4. Bit-flipped checkpoint body and header.
        let mut flipped = valid_ckpt.clone();
        flipped[10] ^= 0xff;
        std::fs::write(&ckpt_path, &flipped).unwrap();
        let (corrupt_ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_matches_live(&corrupt_ro);

        // 5. Wrong schema version byte.
        let mut wrong_ver = valid_ckpt.clone();
        wrong_ver[7] = 99;
        std::fs::write(&ckpt_path, &wrong_ver).unwrap();
        let (ver_ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_matches_live(&ver_ro);

        // 6. Writer open rebuilds a valid checkpoint.
        let (rebuilt, _) = OpIndex::open(&f.repo).unwrap();
        assert_matches_live(&rebuilt);
        assert!(ckpt_path.is_file());
    }

    #[test]
    fn warm_checkpoint_preserves_torn_tail_reporting_and_recovery() {
        let mut f = fixture();
        let wc = init(&mut f);
        let imported_rev = revision(&f.repo, ChangeId([31; 16]), None, b"import");
        let imported_view = view(&wc, Some(&imported_rev));
        let sync = sync_record(&f, vec![imported_rev.clone()]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &imported_view,
            std::slice::from_ref(&sync),
            None,
        )
        .unwrap();

        let ckpt_path = f.repo.dir().join("opindex.cache");
        assert!(ckpt_path.is_file());
        let oplog_path = f.repo.dir().join("oplog");
        let clean_bytes = std::fs::read(&oplog_path).unwrap();
        let clean_len = clean_bytes.len() as u64;

        // Append a torn incomplete frame after the checkpointed offset.
        let mut torn_bytes = clean_bytes.clone();
        torn_bytes.extend_from_slice(&clean_bytes[..32]);
        std::fs::write(&oplog_path, &torn_bytes).unwrap();

        // Read-only open must report the torn tail and leave .ord/oplog untouched.
        let (ro, ro_report) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(ro_report.unrecovered_tail_bytes, 32);
        assert_eq!(ro_report.unrecovered_tail_offset, clean_len);
        assert_eq!(ro.revisions(), &[wc.clone(), imported_rev.clone()]);
        assert_eq!(std::fs::read(&oplog_path).unwrap(), torn_bytes);

        // Write open must recover the torn tail into a sidecar and truncate .ord/oplog.
        let (rw, rw_report) = OpIndex::open(&f.repo).unwrap();
        assert_eq!(rw_report.discarded_tail_bytes, 32);
        assert_eq!(rw_report.discarded_tail_offset, clean_len);
        assert!(rw_report.sidecar.is_some());
        assert_eq!(std::fs::read(&oplog_path).unwrap(), clean_bytes);
        assert_eq!(rw.revisions(), &[wc, imported_rev]);
    }

    #[test]
    fn stale_checkpoint_streams_only_tail_and_hydrates_tail_git_sync_on_demand() {
        let mut f = fixture();
        let wc = init(&mut f);
        let rev1 = revision(&f.repo, ChangeId([41; 16]), None, b"import-1");
        let view1 = view(&wc, Some(&rev1));
        let sync1 = sync_record(&f, vec![rev1.clone()]);
        let op1 = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &view1,
            std::slice::from_ref(&sync1),
            None,
        )
        .unwrap();

        // Snapshot the checkpoint after op 1.
        let ckpt_path = f.repo.dir().join("opindex.cache");
        let ckpt_after_op1 = std::fs::read(&ckpt_path).unwrap();

        // Append op 2 (a second GIT_IMPORT), then restore the older checkpoint so
        // open_read_only must resume at op 1's offset and stream op 2 from the tail.
        let rev2 = revision(&f.repo, ChangeId([42; 16]), Some(&rev1), b"import-2");
        let view2 = view(&wc, Some(&rev2));
        let sync2 = sync_record(&f, vec![rev2.clone()]);
        let op2 = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &view2,
            std::slice::from_ref(&sync2),
            None,
        )
        .unwrap();
        std::fs::write(&ckpt_path, &ckpt_after_op1).unwrap();

        // Delete sync1's object file: because op1 is already hydrated in the checkpoint,
        // even querying revisions()/creator() must NOT re-read sync1 from .ord/objects!
        std::fs::remove_file(f.repo.store().object_path(&sync1)).unwrap();

        let (resumed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(resumed.ops().len(), 3);
        assert_eq!(resumed.revisions(), &[wc, rev1.clone(), rev2.clone()]);
        assert_eq!(resumed.creator(&rev1).unwrap().op_id, op1);
        assert_eq!(resumed.creator(&rev2).unwrap().op_id, op2);
        assert_eq!(resumed.created_revisions(2), &[rev2]);
    }

    #[test]
    fn mid_file_oplog_corruption_fails_open_and_uncached_while_read_only_fast_path_skips_prefix() {
        let mut f = fixture();
        init(&mut f);
        let change = ChangeId([51; 16]);
        let _ = snapshot(&mut f, change, b"snap-1");
        let _ = snapshot(&mut f, change, b"snap-2");
        let _ = snapshot(&mut f, change, b"snap-3");

        let ckpt_path = f.repo.dir().join("opindex.cache");
        let oplog_path = f.repo.dir().join("oplog");
        let ckpt_before = std::fs::read(&ckpt_path).unwrap();
        assert!(
            ckpt_before.starts_with(b"ORDIDX\x00\x03"),
            "expected v3 opindex.cache magic"
        );

        // Corrupt bytes inside frame 1 while keeping the final frame intact.
        let (ro_log, _) = pqvcs_kernel::log::OpLogFile::open_read_only(&oplog_path).unwrap();
        let frame1_start = usize::try_from(ro_log.frames()[1].offset).unwrap();
        drop(ro_log);
        let mut oplog_bytes = std::fs::read(&oplog_path).unwrap();
        let corrupt_offset = frame1_start + 16;
        for byte in &mut oplog_bytes[corrupt_offset..corrupt_offset + 32] {
            *byte ^= 0xff;
        }
        std::fs::write(&oplog_path, &oplog_bytes).unwrap();

        // Write open must detect the prefix mismatch, fall back to byte 0, and
        // fail with KernelError::Corrupt at frame 1 without mutating the log or cache.
        let write_err = OpIndex::open(&f.repo).unwrap_err();
        assert!(
            matches!(
                write_err,
                CliError::Kernel(KernelError::Corrupt { index: 1 })
            ),
            "expected Corrupt at index 1 from OpIndex::open, got {write_err:?}"
        );
        assert_eq!(std::fs::read(&oplog_path).unwrap(), oplog_bytes);
        assert_eq!(std::fs::read(&ckpt_path).unwrap(), ckpt_before);

        // Diagnostic uncached read-only open must also detect frame 1 corruption
        // without mutating the log or cache.
        let uncached_err = OpIndex::open_read_only_uncached(&f.repo).unwrap_err();
        assert!(
            matches!(
                uncached_err,
                CliError::Kernel(KernelError::Corrupt { index: 1 })
            ),
            "expected Corrupt at index 1 from OpIndex::open_read_only_uncached, got {uncached_err:?}"
        );
        assert_eq!(std::fs::read(&oplog_path).unwrap(), oplog_bytes);
        assert_eq!(std::fs::read(&ckpt_path).unwrap(), ckpt_before);

        // Regular read-only open stays on the boundary-checked checkpoint fast path
        // without scanning bytes 0..ckpt.oplog_offset.
        let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(ro.ops().len(), 4);
    }

    #[test]
    fn legacy_v1_and_v2_checkpoints_fall_back_once_and_rewrite_v3_on_write_open() {
        let mut f = fixture();
        init(&mut f);
        let _ = snapshot(&mut f, ChangeId([52; 16]), b"snap-1");

        let ckpt_path = f.repo.dir().join("opindex.cache");
        for legacy_version in [1u8, 2u8] {
            let mut legacy_ckpt = std::fs::read(&ckpt_path).unwrap();
            assert!(
                legacy_ckpt.starts_with(b"ORDIDX\x00\x03"),
                "expected v3 opindex.cache before downgrading to v{legacy_version}"
            );
            legacy_ckpt[7] = legacy_version;
            std::fs::write(&ckpt_path, &legacy_ckpt).unwrap();

            // Read-only open falls back to byte 0 cleanly without rewriting the cache.
            let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
            assert_eq!(ro.ops().len(), 2);
            assert_eq!(
                std::fs::read(&ckpt_path).unwrap(),
                legacy_ckpt,
                "open_read_only must not rewrite legacy v{legacy_version} opindex.cache"
            );

            // Write open falls back to byte 0 once and rewrites the v3 cache format.
            let (rw, _) = OpIndex::open(&f.repo).unwrap();
            assert_eq!(rw.ops().len(), 2);
            let rewritten = std::fs::read(&ckpt_path).unwrap();
            assert!(
                rewritten.starts_with(b"ORDIDX\x00\x03"),
                "expected write open to rewrite v3 opindex.cache after v{legacy_version} fallback"
            );
        }
    }

    #[test]
    fn concurrent_append_refresh_under_lock_and_record_batch_match_byte_zero_chain_digest() {
        let mut f = fixture();
        init(&mut f);
        let change_a = ChangeId([53; 16]);
        let _ = snapshot(&mut f, change_a, b"snap-a1");

        // Open a second handle that lags behind subsequent appends on `f.idx`.
        let (mut lagging_idx, _) = OpIndex::open(&f.repo).unwrap();
        assert_eq!(lagging_idx.ops().len(), 2);

        // Append two operations via `f.idx` so `lagging_idx` must run
        // `refresh_under_lock` before appending its own batch.
        let _ = snapshot(&mut f, change_a, b"snap-a2");
        let _ = snapshot(&mut f, change_a, b"snap-a3");

        // Append through `lagging_idx` using `record_batch_coalesced` (triggers
        // `refresh_under_lock` + incremental chain advance + v3 checkpoint write).
        let base_view = lagging_idx.current_view().unwrap().clone();
        let wc_rev = revision(&f.repo, ChangeId([54; 16]), None, b"snap-b1");
        let next_view = view(&wc_rev, None);
        let pending = [pqvcs_cli_core::ops::PendingOp {
            op_type: op_type::SNAPSHOT,
            view: &next_view,
            created: std::slice::from_ref(&wc_rev),
            second_input: None,
        }];
        let ids = pqvcs_cli_core::ops::record_batch_coalesced(
            &f.repo,
            &mut lagging_idx,
            f.device,
            &pending,
            None,
            false,
            pqvcs_cli_core::ops::CheckpointPolicy::Write,
        )
        .unwrap();
        assert_eq!(ids.len(), 1);
        assert_ne!(lagging_idx.current_view().unwrap(), &base_view);
        assert_eq!(lagging_idx.ops().len(), 5);

        let ckpt_path = f.repo.dir().join("opindex.cache");
        let incremental_ckpt = std::fs::read(&ckpt_path).unwrap();
        assert!(incremental_ckpt.starts_with(b"ORDIDX\x00\x03"));
        let alg = f.repo.config().hash;
        let digest_start = 8 + 16 + 1 + 8;
        let digest_end = digest_start + alg.len();
        let incremental_offset = u64::from_le_bytes(incremental_ckpt[25..33].try_into().unwrap());
        let incremental_digest = incremental_ckpt[digest_start..digest_end].to_vec();

        // Remove the cache and force a fresh byte-0 replay to compare `chain_digest`.
        std::fs::remove_file(&ckpt_path).unwrap();
        let (replayed, _) = OpIndex::open(&f.repo).unwrap();
        assert_eq!(replayed.ops().len(), 5);
        let replayed_ckpt = std::fs::read(&ckpt_path).unwrap();
        assert!(replayed_ckpt.starts_with(b"ORDIDX\x00\x03"));
        let replayed_offset = u64::from_le_bytes(replayed_ckpt[25..33].try_into().unwrap());
        let replayed_digest = replayed_ckpt[digest_start..digest_end].to_vec();

        assert_eq!(incremental_offset, replayed_offset);
        assert_eq!(
            incremental_digest, replayed_digest,
            "refresh_under_lock + record_batch_coalesced must match fresh byte-0 chain_digest"
        );

        // Independently verify `chain_digest` matches H(chain_{n-1} || frame_n_bytes)
        // starting from `alg.zero()`.
        let oplog_path = f.repo.dir().join("oplog");
        let (ro_log, _) = pqvcs_kernel::log::OpLogFile::open_read_only(&oplog_path).unwrap();
        let oplog_bytes = std::fs::read(&oplog_path).unwrap();
        let mut expected_chain = alg.zero();
        for frame in ro_log.frames() {
            let start = usize::try_from(frame.offset).unwrap();
            let end =
                start + usize::try_from(pqvcs_kernel::log::frames::frame_size(frame.len)).unwrap();
            expected_chain = alg.digest_slices(&[&expected_chain, &oplog_bytes[start..end]]);
        }
        assert_eq!(incremental_digest, expected_chain);
    }

    #[test]
    fn racy_checkpoint_settle_is_deferred_from_open_until_explicit_settle() {
        let mut f = fixture();
        init(&mut f);
        let _ = snapshot(&mut f, ChangeId([55; 16]), b"snap-settle");

        let ckpt_path = f.repo.dir().join("opindex.cache");
        let before = std::fs::read(&ckpt_path).unwrap();
        assert!(before.starts_with(b"ORDIDX\x00\x03"));

        // Sleep past the sub-second Unix racy-stat margin (10 ms).
        std::thread::sleep(std::time::Duration::from_millis(25));

        // Opening the index in write mode must NOT rewrite `.ord/opindex.cache`
        // on its own, so commands that refuse before mutating leave `.ord/` untouched.
        let (mut idx, _) = OpIndex::open(&f.repo).unwrap();
        assert_eq!(
            std::fs::read(&ckpt_path).unwrap(),
            before,
            "OpIndex::open must not rewrite an up-to-date racy checkpoint before command completion"
        );

        // Explicitly settling after a command succeeds updates `written_ns` on
        // Unix sub-second filesystems while preserving `oplog_offset` and `chain_digest`.
        idx.settle_checkpoint_if_needed(&f.repo);
        let after = std::fs::read(&ckpt_path).unwrap();
        assert!(after.starts_with(b"ORDIDX\x00\x03"));
        let alg = f.repo.config().hash;
        let digest_end = 8 + 16 + 1 + 8 + alg.len();
        assert_eq!(after[..digest_end], before[..digest_end]);

        // A second settle call on the same handle must be a no-op.
        idx.settle_checkpoint_if_needed(&f.repo);
        assert_eq!(std::fs::read(&ckpt_path).unwrap(), after);
    }

    #[test]
    fn lazy_read_only_fast_path_defers_full_index_and_matches_uncached_after_hydration() {
        let mut f = fixture();
        let wc = init(&mut f);
        let change = ChangeId([61; 16]);
        let (snap1_op, snap1_rev) = snapshot(&mut f, change, b"snap-1");
        let imported_rev = revision(&f.repo, ChangeId([62; 16]), None, b"import-1");
        let import_view = view(&snap1_rev, Some(&imported_rev));
        let sync1 = sync_record(&f, vec![imported_rev.clone()]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &import_view,
            std::slice::from_ref(&sync1),
            None,
        )
        .unwrap();
        let (snap2_op, _) = snapshot(&mut f, change, b"snap-2");
        let _ = undo(&mut f, &snap2_op);
        for i in 3..=8u8 {
            let _ = snapshot(&mut f, change, &[b's', i]);
        }

        let (uncached, _) = OpIndex::open_read_only_uncached(&f.repo).unwrap();
        assert!(uncached.is_full_index_loaded());

        // Fast-path queries must not hydrate the full IndexData OnceLock.
        let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert!(!ro.is_full_index_loaded());
        assert_eq!(ro.current_view(), uncached.current_view());
        assert!(!ro.is_full_index_loaded());
        assert_eq!(ro.last_git_sync(), Some(&sync1));
        assert!(!ro.is_full_index_loaded());
        let expected_recent: Vec<_> = uncached.ops().iter().rev().take(5).cloned().collect();
        assert_eq!(ro.recent_ops(5), expected_recent);
        assert!(!ro.is_full_index_loaded());

        // Calling by_id() hydrates OnceLock once and matches uncached field-for-field.
        assert_eq!(ro.by_id(&snap1_op).map(|op| &op.op_id), Some(&snap1_op));
        assert!(ro.is_full_index_loaded());
        assert_eq!(ro.ops(), f.idx.ops());
        assert_eq!(ro.ops().len(), uncached.ops().len());
        for (a, b) in ro.ops().iter().zip(uncached.ops().iter()) {
            assert_eq!(a.position, b.position);
            assert_eq!(a.op_id, b.op_id);
            assert_eq!(a.signer, b.signer);
            assert_eq!(a.op_type, b.op_type);
            assert_eq!(a.run, b.run);
            assert_eq!(a.input_view, b.input_view);
            assert_eq!(a.second_input, b.second_input);
            assert_eq!(a.output_view, b.output_view);
            assert_eq!(a.client_time, b.client_time);
            assert_eq!(a.undone, b.undone);
            assert_eq!(
                ro.created_revisions(a.position),
                uncached.created_revisions(b.position)
            );
        }
        assert_eq!(ro.current_view(), uncached.current_view());
        assert_eq!(ro.last_git_sync(), uncached.last_git_sync());
        assert_eq!(ro.git_syncs(), uncached.git_syncs());
        assert_eq!(ro.git_sync_entries(), uncached.git_sync_entries());
        assert_eq!(ro.revisions(), uncached.revisions());
        assert_eq!(ro.undo_target(), uncached.undo_target());
        assert_eq!(ro.redo_target(), uncached.redo_target());
        assert_eq!(ro.creator(&wc), uncached.creator(&wc));
        assert_eq!(
            ro.read_all_records().unwrap(),
            uncached.read_all_records().unwrap()
        );

        // Calling ops() directly on a fresh lazy handle also hydrates once.
        let (ro2, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert!(!ro2.is_full_index_loaded());
        assert_eq!(ro2.ops(), f.idx.ops());
        assert!(ro2.is_full_index_loaded());
    }

    #[test]
    fn lazy_body_corruption_falls_back_to_held_oplog_handle_and_reports_double_corruption() {
        let mut f = fixture();
        init(&mut f);
        let change = ChangeId([63; 16]);
        for i in 1..=6u8 {
            let _ = snapshot(&mut f, change, &[b'b', i]);
        }
        let (uncached, _) = OpIndex::open_read_only_uncached(&f.repo).unwrap();
        let ckpt_path = f.repo.dir().join("opindex.cache");
        let valid_ckpt = std::fs::read(&ckpt_path).unwrap();

        // Corrupt the checkpoint body while keeping the fixed-size header intact.
        let mut corrupt_body = valid_ckpt.clone();
        let body_flip_idx = corrupt_body.len() - 64;
        corrupt_body[body_flip_idx] ^= 0xff;
        std::fs::write(&ckpt_path, &corrupt_body).unwrap();

        let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert!(!ro.is_full_index_loaded());
        assert_eq!(ro.current_view(), uncached.current_view());
        assert!(!ro.is_full_index_loaded());

        // Even if opindex.cache is deleted before hydration, fallback replays the
        // held .ord/oplog handle from byte 0 transparently.
        std::fs::remove_file(&ckpt_path).unwrap();
        ro.ensure_full_index_loaded().unwrap();
        assert!(ro.is_full_index_loaded());
        assert_eq!(ro.ops(), uncached.ops());

        // If BOTH checkpoint body and .ord/oplog frame 1 are corrupt,
        // ensure_full_index_loaded() and record() surface KernelError::Corrupt { index: 1 }.
        std::fs::write(&ckpt_path, &corrupt_body).unwrap();
        let oplog_path = f.repo.dir().join("oplog");
        let (ro_log, _) = pqvcs_kernel::log::OpLogFile::open_read_only(&oplog_path).unwrap();
        let frame1_start = usize::try_from(ro_log.frames()[1].offset).unwrap();
        drop(ro_log);
        let mut oplog_bytes = std::fs::read(&oplog_path).unwrap();
        for byte in &mut oplog_bytes[frame1_start + 16..frame1_start + 48] {
            *byte ^= 0xff;
        }
        std::fs::write(&oplog_path, &oplog_bytes).unwrap();

        let (ro_bad, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert!(!ro_bad.is_full_index_loaded());
        assert!(matches!(
            ro_bad.ensure_full_index_loaded(),
            Err(CliError::Kernel(KernelError::Corrupt { index: 1 }))
        ));
        assert!(matches!(
            ro_bad.record(0),
            Err(KernelError::Corrupt { index: 1 })
        ));
    }

    #[test]
    fn lazy_stale_checkpoint_tail_overlay_handles_normal_and_undo_tails() {
        let mut f = fixture();
        init(&mut f);
        let change = ChangeId([64; 16]);
        let (op1, _) = snapshot(&mut f, change, b"s1");
        let _ = snapshot(&mut f, change, b"s2");
        let _ = snapshot(&mut f, change, b"s3");

        let ckpt_path = f.repo.dir().join("opindex.cache");
        let stale_ckpt = std::fs::read(&ckpt_path).unwrap();

        // Append non-undo tail operations including a GIT_IMPORT, then restore stale cache.
        let (_, snap4_rev) = snapshot(&mut f, change, b"s4");
        let imported_rev = revision(&f.repo, ChangeId([65; 16]), None, b"tail-import");
        let import_view = view(&snap4_rev, Some(&imported_rev));
        let tail_sync = sync_record(&f, vec![imported_rev]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &import_view,
            std::slice::from_ref(&tail_sync),
            None,
        )
        .unwrap();
        std::fs::write(&ckpt_path, &stale_ckpt).unwrap();

        let (uncached, _) = OpIndex::open_read_only_uncached(&f.repo).unwrap();
        let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert!(!ro.is_full_index_loaded());
        assert_eq!(ro.current_view(), uncached.current_view());
        assert_eq!(ro.last_git_sync(), Some(&tail_sync));
        let expected_recent: Vec<_> = uncached.ops().iter().rev().take(4).cloned().collect();
        assert_eq!(ro.recent_ops(4), expected_recent);
        assert!(
            !ro.is_full_index_loaded(),
            "non-undo tail must keep recent_ops on the lazy fast path"
        );

        // Append an UNDO targeting a checkpointed operation; recent_ops must
        // hydrate full index so undone flags on checkpointed ops are exact.
        let _ = undo(&mut f, &op1);
        std::fs::write(&ckpt_path, &stale_ckpt).unwrap();
        let (uncached_undo, _) = OpIndex::open_read_only_uncached(&f.repo).unwrap();
        let (ro_undo, _) = OpIndex::open_read_only(&f.repo).unwrap();
        let expected_undo_recent: Vec<_> =
            uncached_undo.ops().iter().rev().take(6).cloned().collect();
        assert_eq!(ro_undo.recent_ops(6), expected_undo_recent);
        assert!(ro_undo.is_full_index_loaded());
    }
}
