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

    fn resign_v3_checkpoint(alg: pqvcs_kernel::hash::HashAlgorithm, ckpt: &mut [u8]) {
        let hdr_len = 154 + 5 * alg.len();
        let header_payload_len = hdr_len - alg.len();
        let header_digest = alg.digest(&ckpt[..header_payload_len]);
        ckpt[header_payload_len..hdr_len].copy_from_slice(&header_digest);

        let payload_len = ckpt.len() - alg.len();
        let digest = alg.digest(&ckpt[..payload_len]);
        ckpt[payload_len..].copy_from_slice(&digest);
    }

    fn force_settled_written_ns(alg: pqvcs_kernel::hash::HashAlgorithm, ckpt: &mut [u8]) {
        let stat_start = 8 + 16 + 1 + 8 + alg.len();
        let mtime_ns =
            u64::from_le_bytes(ckpt[stat_start + 24..stat_start + 32].try_into().unwrap());
        let ctime_ns =
            u64::from_le_bytes(ckpt[stat_start + 32..stat_start + 40].try_into().unwrap());
        let settled_written_ns = mtime_ns.max(ctime_ns).saturating_add(5_000_000_000);
        ckpt[stat_start + 40..stat_start + 48].copy_from_slice(&settled_written_ns.to_le_bytes());
        resign_v3_checkpoint(alg, ckpt);
    }

    #[test]
    fn warm_open_skips_byte_zero_hashing_and_write_checkpoint_chains_incrementally() {
        let mut f = fixture();
        init(&mut f);
        let change = ChangeId([56; 16]);
        let _ = snapshot(&mut f, change, b"snap-1");
        let _ = snapshot(&mut f, change, b"snap-2");
        let _ = snapshot(&mut f, change, b"snap-3");

        let alg = f.repo.config().hash;
        let ckpt_path = f.repo.dir().join("opindex.cache");
        let oplog_path = f.repo.dir().join("oplog");
        let mut ckpt = std::fs::read(&ckpt_path).unwrap();
        assert!(ckpt.starts_with(b"ORDIDX\x00\x03"));

        // Replace `chain_digest` with a sentinel and mark `written_ns` settled
        // while keeping the `.ord/oplog` provenance stamp intact.
        let digest_start = 8 + 16 + 1 + 8;
        let digest_end = digest_start + alg.len();
        let sentinel = vec![0xA5u8; alg.len()];
        assert_ne!(&ckpt[digest_start..digest_end], sentinel.as_slice());
        ckpt[digest_start..digest_end].copy_from_slice(&sentinel);
        force_settled_written_ns(alg, &mut ckpt);
        std::fs::write(&ckpt_path, &ckpt).unwrap();

        // Warm `OpIndex::open` must accept the settled provenance stamp in O(1)
        // without re-hashing `.ord/oplog` from byte 0 (so the sentinel stays).
        let (mut warm_idx, _) = OpIndex::open(&f.repo).unwrap();
        assert_eq!(warm_idx.ops().len(), 4);
        assert_eq!(
            std::fs::read(&ckpt_path).unwrap(),
            ckpt,
            "warm OpIndex::open must not re-hash or rewrite a settled checkpoint"
        );

        // Appending a new frame via `record_batch_coalesced` must extend the
        // in-memory chained digest (`H(sentinel || appended_frame_bytes)`)
        // without re-reading earlier frames from byte 0.
        let new_rev = revision(&f.repo, change, None, b"snap-4");
        let next_view = view(&new_rev, None);
        let pending = [pqvcs_cli_core::ops::PendingOp {
            op_type: op_type::SNAPSHOT,
            view: &next_view,
            created: std::slice::from_ref(&new_rev),
            second_input: None,
        }];
        pqvcs_cli_core::ops::record_batch_coalesced(
            &f.repo,
            &mut warm_idx,
            f.device,
            &pending,
            None,
            false,
            pqvcs_cli_core::ops::CheckpointPolicy::Write,
        )
        .unwrap();

        let after_append = std::fs::read(&ckpt_path).unwrap();
        let updated_digest = &after_append[digest_start..digest_end];
        let (ro_log, _) = pqvcs_kernel::log::OpLogFile::open_read_only(&oplog_path).unwrap();
        let last_frame = ro_log.frames().last().unwrap();
        let start = usize::try_from(last_frame.offset).unwrap();
        let end =
            start + usize::try_from(pqvcs_kernel::log::frames::frame_size(last_frame.len)).unwrap();
        let oplog_bytes = std::fs::read(&oplog_path).unwrap();
        let expected_incremental = alg.digest_slices(&[&sentinel, &oplog_bytes[start..end]]);
        assert_eq!(
            updated_digest,
            expected_incremental.as_slice(),
            "write_checkpoint must chain incrementally over only the appended frame bytes"
        );
    }

    #[test]
    fn settled_provenance_invalidation_forces_byte_zero_replay_without_mutation() {
        let mut f = fixture();
        init(&mut f);
        let change = ChangeId([57; 16]);
        let _ = snapshot(&mut f, change, b"snap-1");
        let _ = snapshot(&mut f, change, b"snap-2");
        let _ = snapshot(&mut f, change, b"snap-3");

        let alg = f.repo.config().hash;
        let ckpt_path = f.repo.dir().join("opindex.cache");
        let oplog_path = f.repo.dir().join("oplog");
        let orig_oplog = std::fs::read(&oplog_path).unwrap();
        let (ro_log, _) = pqvcs_kernel::log::OpLogFile::open_read_only(&oplog_path).unwrap();
        let frame1_start = usize::try_from(ro_log.frames()[1].offset).unwrap();
        drop(ro_log);

        let mut corrupt_oplog = orig_oplog.clone();
        for byte in &mut corrupt_oplog[frame1_start + 16..frame1_start + 48] {
            *byte ^= 0xff;
        }

        // 1. Unavailable file identity (`dev = 0, ino = 0`) in a settled
        // checkpoint must NOT take the O(1) fast path: force a byte-0 fallback.
        let digest_start = 8 + 16 + 1 + 8;
        let digest_end = digest_start + alg.len();
        let stat_start = digest_end;
        let mut no_id_ckpt = std::fs::read(&ckpt_path).unwrap();
        let real_digest = no_id_ckpt[digest_start..digest_end].to_vec();
        no_id_ckpt[digest_start..digest_end].fill(0x5A);
        no_id_ckpt[stat_start + 8..stat_start + 24].fill(0); // zero dev and ino
        force_settled_written_ns(alg, &mut no_id_ckpt);
        std::fs::write(&ckpt_path, &no_id_ckpt).unwrap();

        let (replayed, _) = OpIndex::open(&f.repo).unwrap();
        assert_eq!(replayed.ops().len(), 4);
        let repaired_ckpt = std::fs::read(&ckpt_path).unwrap();
        assert_eq!(
            &repaired_ckpt[digest_start..digest_end],
            real_digest.as_slice(),
            "unavailable file identity must force byte-0 verification and rewrite valid digest"
        );

        // 2. Settled checkpoint + external in-place overwrite (changing
        // mtime/ctime) must invalidate provenance, force byte-0 replay, return
        // `KernelError::Corrupt { index: 1 }`, and leave files unchanged.
        let mut settled_ckpt = std::fs::read(&ckpt_path).unwrap();
        force_settled_written_ns(alg, &mut settled_ckpt);
        std::fs::write(&ckpt_path, &settled_ckpt).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::write(&oplog_path, &corrupt_oplog).unwrap();

        let err = OpIndex::open(&f.repo).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::Corrupt { index: 1 })),
            "expected Corrupt at index 1 after external mtime/ctime change, got {err:?}"
        );
        assert_eq!(std::fs::read(&oplog_path).unwrap(), corrupt_oplog);
        assert_eq!(std::fs::read(&ckpt_path).unwrap(), settled_ckpt);

        // 3. Settled checkpoint + atomic rename (changing inode / file index)
        // must also invalidate provenance, force byte-0 replay, return
        // `KernelError::Corrupt { index: 1 }`, and leave files unchanged.
        std::fs::write(&oplog_path, &orig_oplog).unwrap();
        let _ = OpIndex::open(&f.repo).unwrap();
        let mut settled_ckpt_2 = std::fs::read(&ckpt_path).unwrap();
        force_settled_written_ns(alg, &mut settled_ckpt_2);
        std::fs::write(&ckpt_path, &settled_ckpt_2).unwrap();

        let replacement_path = f.repo.dir().join("oplog.replaced");
        std::fs::write(&replacement_path, &corrupt_oplog).unwrap();
        pqvcs_kernel::atomic_rename::rename_with_retry(&replacement_path, &oplog_path).unwrap();

        let err = OpIndex::open(&f.repo).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::Corrupt { index: 1 })),
            "expected Corrupt at index 1 after inode/file-index replacement, got {err:?}"
        );
        assert_eq!(std::fs::read(&oplog_path).unwrap(), corrupt_oplog);
        assert_eq!(std::fs::read(&ckpt_path).unwrap(), settled_ckpt_2);
    }
}
