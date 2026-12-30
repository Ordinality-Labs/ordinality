//! Lazy read-only `OpIndex` checkpoint loading unit tests.

use pqvcs_cli::error::CliError;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli_test_support::lib_fixture::{fixture, init, revision, snapshot, undo, view, Fixture};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::op_type;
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
    let expected_undo_recent: Vec<_> = uncached_undo.ops().iter().rev().take(6).cloned().collect();
    assert_eq!(ro_undo.recent_ops(6), expected_undo_recent);
    assert!(ro_undo.is_full_index_loaded());
}
