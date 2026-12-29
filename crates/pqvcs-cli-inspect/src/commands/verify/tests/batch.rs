use super::super::{diagnose_repo_with_len, RepairDiagnosis};
use super::{
    fs, init_test_repo, op_type, operation, verify_repo, CliError, GitCommitRecord, GitSyncRecord,
    KeyPair, ObjectId, OpLogFile, Profile, StoredRecord, Verify, View,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

#[test]
fn multi_root_check_objects_dispatches_parallel_batches_across_operations() {
    use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::object::Blob;

    let (_dir, repo) = init_test_repo("multi-root-batching");
    let store = repo.store();

    let mut ops = Vec::new();
    let mut prev_view = None;
    let mut prev_change = None;
    for i in 0u32..24 {
        let blob = store
            .put(
                &Blob {
                    content: format!("commit-payload-{i}").into_bytes(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        let tree = store
            .put(
                &Tree::new(vec![TreeEntry {
                    name: b"file.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob,
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        let change = store
            .put(
                &Change {
                    id: ChangeId::random().unwrap(),
                    parents: prev_change.into_iter().collect(),
                    predecessors: vec![],
                    tree,
                    description: format!("c{i}").into_bytes(),
                    time: u64::from(i),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        let view = store
            .put(&View::new(change.clone(), vec![]).unwrap().encode().unwrap())
            .unwrap();
        let op = if i == 0 {
            operation(
                op_type::INIT,
                vec![],
                vec![view.clone(), change.clone()],
                None,
                None,
            )
        } else {
            operation(
                op_type::SNAPSHOT,
                prev_view.into_iter().collect(),
                vec![view.clone(), change.clone()],
                None,
                None,
            )
        };
        ops.push(op);
        prev_view = Some(view);
        prev_change = Some(change);
    }

    let mut verify = Verify::new(&repo);
    let walk = verify.check_objects_with_workers(&ops, 4).unwrap();
    assert!(verify.first.is_none(), "{:?}", verify.first);
    assert!(
        walk.max_batch_size >= 4,
        "expected multi-root batching to exceed PARALLEL_OBJECT_THRESHOLD (4), got max_batch_size={}",
        walk.max_batch_size
    );
    assert!(
        walk.parallel_batches_dispatched > 0,
        "expected BatchWorkerPool to receive parallel batches"
    );
    assert_eq!(walk.seen.len(), 24 * 4);
}

#[test]
fn shared_bad_object_fails_at_earliest_reaching_operation_even_when_deeper() {
    use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::object::Blob;

    let (_dir, repo) = init_test_repo("shared-bad-object");
    let store = repo.store();

    let good_blob = store
        .put(
            &Blob {
                content: b"ok".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let bad_blob = store
        .put(
            &Blob {
                content: b"bad".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    // Wrap `bad_blob` in 4 nested trees so op 1 reaches it at depth 5, while
    // op 2 and op 3 reach `bad_blob` directly at depth 1.
    let mut deep_tree = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"target".to_vec(),
                kind: EntryKind::File,
                target: bad_blob.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    for depth in 0..4 {
        deep_tree = store
            .put(
                &Tree::new(vec![TreeEntry {
                    name: format!("d{depth}").into_bytes(),
                    kind: EntryKind::Directory,
                    target: deep_tree,
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
    }
    let shallow_tree = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"target".to_vec(),
                kind: EntryKind::File,
                target: bad_blob.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let clean_tree = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"good".to_vec(),
                kind: EntryKind::File,
                target: good_blob,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let make_op = |op_t: u64, prev: Option<ObjectId>, tree: ObjectId, desc: &[u8]| {
        let change = store
            .put(
                &Change {
                    id: ChangeId::random().unwrap(),
                    parents: vec![],
                    predecessors: vec![],
                    tree,
                    description: desc.to_vec(),
                    time: 0,
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        let view = store
            .put(&View::new(change.clone(), vec![]).unwrap().encode().unwrap())
            .unwrap();
        let op = operation(
            op_t,
            prev.into_iter().collect(),
            vec![view.clone(), change],
            None,
            None,
        );
        (view, op)
    };

    let (v0, op0) = make_op(op_type::INIT, None, clean_tree, b"op0");
    let (v1, op1) = make_op(op_type::SNAPSHOT, Some(v0), deep_tree, b"op1-deep");
    let (v2, op2) = make_op(
        op_type::SNAPSHOT,
        Some(v1),
        shallow_tree.clone(),
        b"op2-shallow",
    );
    let (_v3, op3) = make_op(op_type::SNAPSHOT, Some(v2), shallow_tree, b"op3-shallow");
    let ops = vec![op0, op1, op2, op3];

    // Remove the shared blob from the object store.
    fs::remove_file(store.object_path(&bad_blob)).unwrap();
    let expected = format!("missing object {}", bad_blob.render());

    for _ in 0..8 {
        let mut verify = Verify::new(&repo);
        let _walk = verify.check_objects_with_workers(&ops, 4).unwrap();
        assert_eq!(verify.first, Some((1, expected.clone())));
    }
}

#[test]
fn shared_git_commit_and_git_link_record_earliest_operation_for_check_bridge() {
    use pqvcs_kernel::git::{
        git_object_id, GitLink, GitObjectType, HeadState, ObjectFormat, Origin,
    };
    use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry};

    let (_dir, repo) = init_test_repo("shared-bridge-attribution");
    let store = repo.store();

    let link = GitLink {
        id: git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, b"submod"),
    };
    let link_id = store.put(&link.encode().unwrap()).unwrap();

    // Op 0 reaches `link_id` through 4 nested trees (deep); op 2 reaches `link_id` at depth 1.
    let mut deep_link_tree = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"submod".to_vec(),
                kind: EntryKind::File,
                target: link_id.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    for depth in 0..4 {
        deep_link_tree = store
            .put(
                &Tree::new(vec![TreeEntry {
                    name: format!("nest{depth}").into_bytes(),
                    kind: EntryKind::Directory,
                    target: deep_link_tree,
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
    }
    let shallow_link_tree = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"submod".to_vec(),
                kind: EntryKind::File,
                target: link_id.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let c0_id = store
        .put(
            &Change {
                id: ChangeId([1; 16]),
                parents: vec![],
                predecessors: vec![],
                tree: deep_link_tree,
                description: b"init".to_vec(),
                time: 1,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v0_id = store
        .put(&View::new(c0_id.clone(), vec![]).unwrap().encode().unwrap())
        .unwrap();

    let body = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author Test <test@example.invalid> 1 +0000\n\
committer Test <test@example.invalid> 1 +0000\n\
\n\
root\n"
        .to_vec();
    let git_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body);
    let commit =
        GitCommitRecord::new(git_id, body, c0_id.clone(), Origin::Observed, vec![]).unwrap();
    let commit_id = store.put(&commit.encode().unwrap()).unwrap();

    // Op 1 reaches `commit_id` via nested tree (deep), while op 2 reaches it via GitSync (shallow).
    let mut deep_commit_tree = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"c".to_vec(),
                kind: EntryKind::File,
                target: commit_id.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    for depth in 0..4 {
        deep_commit_tree = store
            .put(
                &Tree::new(vec![TreeEntry {
                    name: format!("c{depth}").into_bytes(),
                    kind: EntryKind::Directory,
                    target: deep_commit_tree,
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
    }
    let c1_id = store
        .put(
            &Change {
                id: ChangeId([2; 16]),
                parents: vec![c0_id.clone()],
                predecessors: vec![],
                tree: deep_commit_tree,
                description: b"op1".to_vec(),
                time: 2,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v1_id = store
        .put(&View::new(c1_id.clone(), vec![]).unwrap().encode().unwrap())
        .unwrap();

    let c2_id = store
        .put(
            &Change {
                id: ChangeId([3; 16]),
                parents: vec![c1_id.clone()],
                predecessors: vec![],
                tree: shallow_link_tree,
                description: b"op2".to_vec(),
                time: 3,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v2_id = store
        .put(&View::new(c2_id.clone(), vec![]).unwrap().encode().unwrap())
        .unwrap();
    let sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![commit_id.clone()],
        vec![c0_id.clone()],
    )
    .unwrap();
    let sync_id = store.put(&sync.encode().unwrap()).unwrap();

    let ops = vec![
        operation(
            op_type::INIT,
            vec![],
            vec![v0_id.clone(), c0_id],
            None,
            None,
        ),
        operation(
            op_type::SNAPSHOT,
            vec![v0_id],
            vec![v1_id.clone(), c1_id],
            None,
            None,
        ),
        operation(
            op_type::GIT_IMPORT,
            vec![v1_id],
            vec![v2_id, sync_id],
            None,
            None,
        ),
    ];

    let mut verify = Verify::new(&repo);
    let walk = verify.check_objects(&ops).unwrap();
    assert!(verify.first.is_none(), "{:?}", verify.first);
    assert_eq!(walk.git_links, vec![(0, link_id.clone())]);
    assert_eq!(walk.git_commits, vec![(1, commit_id.clone())]);

    verify.check_bridge(&ops, &walk, false).unwrap();
    assert!(verify.first.is_none(), "{:?}", verify.first);
}

#[test]
fn overlapped_phases_merge_earliest_failure_and_match_diagnose_repo() {
    use crate::keys::Signer;
    use crate::ops::{record, OpIndex};
    use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::object::Blob;

    let (_dir, repo) = init_test_repo("overlapped-merge");
    let signer = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    let (mut idx, _) = OpIndex::open(&repo).unwrap();

    let mut blobs = Vec::new();
    for i in 0u8..4 {
        let blob_bytes = Blob {
            content: vec![i + 10; 32],
        }
        .encode()
        .unwrap();
        let blob_id = repo.store().put(&blob_bytes).unwrap();
        blobs.push((blob_id.clone(), blob_bytes));
        let tree = repo
            .store()
            .put(
                &Tree::new(vec![TreeEntry {
                    name: format!("f{i}").into_bytes(),
                    kind: EntryKind::File,
                    target: blob_id,
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        let change = repo
            .store()
            .put(
                &Change {
                    id: ChangeId::random().unwrap(),
                    parents: vec![],
                    predecessors: vec![],
                    tree,
                    description: format!("op-{i}").into_bytes(),
                    time: u64::from(i),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        let view = View::new(change.clone(), vec![]).unwrap();
        let t = if i == 0 {
            op_type::INIT
        } else {
            op_type::SNAPSHOT
        };
        record(&repo, &mut idx, &signer, t, &view, &[change], None).unwrap();
    }

    let original_records = idx.read_all_records().unwrap();
    drop(idx);

    let oplog_path = repo.dir().join("oplog");
    let rewrite = |recs: &[StoredRecord]| {
        fs::remove_file(&oplog_path).unwrap();
        let (mut log, _) = OpLogFile::open(&oplog_path).unwrap();
        log.append_batch(recs).unwrap();
    };
    let corrupt_sig = |recs: &mut [StoredRecord], idx: usize| {
        let mut sig_bytes = recs[idx].signature.bytes().to_vec();
        sig_bytes[0] ^= 0xFF;
        recs[idx].signature =
            pqvcs_kernel::crypto::Signature::new(recs[idx].signature.alg(), sig_bytes);
    };

    // Case 1: Object missing at op 1 + bad signature at op 3 -> position 1 (object) wins.
    let mut recs = original_records.clone();
    corrupt_sig(&mut recs, 3);
    rewrite(&recs);
    let blob1_path = repo.store().object_path(&blobs[1].0);
    fs::remove_file(&blob1_path).unwrap();

    let err = verify_repo(&repo).unwrap_err();
    let expected_missing = format!("missing object {}", blobs[1].0.render());
    assert_eq!(
        err.to_string(),
        CliError::Verify {
            position: 1,
            reason: expected_missing.clone(),
        }
        .to_string()
    );
    let oplog_len = fs::metadata(&oplog_path).unwrap().len();
    match diagnose_repo_with_len(&repo, oplog_len, true).unwrap() {
        RepairDiagnosis::Unrepairable { position, reason } => {
            assert_eq!(position, 1);
            assert_eq!(reason, expected_missing);
        }
        _ => panic!("expected Unrepairable at position 1"),
    }
    fs::write(&blob1_path, &blobs[1].1).unwrap();

    // Case 2: Bad signature at op 1 + missing object at op 3 -> position 1 (signature) wins.
    let mut recs = original_records.clone();
    corrupt_sig(&mut recs, 1);
    rewrite(&recs);
    let blob3_path = repo.store().object_path(&blobs[3].0);
    fs::remove_file(&blob3_path).unwrap();

    match verify_repo(&repo).unwrap_err() {
        CliError::Verify { position, reason } => {
            assert_eq!(position, 1);
            assert!(reason.contains("signature doesn't verify"), "{reason}");
        }
        other => panic!("expected Verify at 1, got {other:?}"),
    }
    let oplog_len = fs::metadata(&oplog_path).unwrap().len();
    match diagnose_repo_with_len(&repo, oplog_len, true).unwrap() {
        RepairDiagnosis::Unrepairable { position, reason } => {
            assert_eq!(position, 1);
            assert!(reason.contains("signature doesn't verify"), "{reason}");
        }
        _ => panic!("expected Unrepairable at position 1"),
    }
    fs::write(&blob3_path, &blobs[3].1).unwrap();

    // Case 3: Tie on op 2 (bad signature AND missing object at op 2) -> signature reason wins.
    let mut recs = original_records;
    corrupt_sig(&mut recs, 2);
    rewrite(&recs);
    let blob2_path = repo.store().object_path(&blobs[2].0);
    fs::remove_file(&blob2_path).unwrap();

    match verify_repo(&repo).unwrap_err() {
        CliError::Verify { position, reason } => {
            assert_eq!(position, 2);
            assert!(reason.contains("signature doesn't verify"), "{reason}");
        }
        other => panic!("expected Verify at 2, got {other:?}"),
    }
    let oplog_len = fs::metadata(&oplog_path).unwrap().len();
    match diagnose_repo_with_len(&repo, oplog_len, true).unwrap() {
        RepairDiagnosis::Unrepairable { position, reason } => {
            assert_eq!(position, 2);
            assert!(reason.contains("signature doesn't verify"), "{reason}");
        }
        _ => panic!("expected Unrepairable at position 2"),
    }
}

#[test]
fn sequential_and_overlapped_checks_report_identical_failure_positions_and_reasons() {
    use crate::keys::Signer;
    use crate::ops::{record, OpIndex};
    use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::object::Blob;

    let (_dir, repo) = init_test_repo("seq-vs-overlapped");
    let signer = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    let (mut idx, _) = OpIndex::open(&repo).unwrap();

    let mut blobs = Vec::new();
    for i in 0u8..4 {
        let blob_bytes = Blob {
            content: vec![i + 20; 32],
        }
        .encode()
        .unwrap();
        let blob_id = repo.store().put(&blob_bytes).unwrap();
        blobs.push((blob_id.clone(), blob_bytes));
        let tree = repo
            .store()
            .put(
                &Tree::new(vec![TreeEntry {
                    name: format!("g{i}").into_bytes(),
                    kind: EntryKind::File,
                    target: blob_id,
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        let change = repo
            .store()
            .put(
                &Change {
                    id: ChangeId::random().unwrap(),
                    parents: vec![],
                    predecessors: vec![],
                    tree,
                    description: format!("op-{i}").into_bytes(),
                    time: u64::from(i),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        let view = View::new(change.clone(), vec![]).unwrap();
        let t = if i == 0 {
            op_type::INIT
        } else {
            op_type::SNAPSHOT
        };
        record(&repo, &mut idx, &signer, t, &view, &[change], None).unwrap();
    }

    let original_records = idx.read_all_records().unwrap();
    drop(idx);

    let oplog_path = repo.dir().join("oplog");
    let rewrite = |recs: &[StoredRecord]| {
        fs::remove_file(&oplog_path).unwrap();
        let (mut log, _) = OpLogFile::open(&oplog_path).unwrap();
        log.append_batch(recs).unwrap();
    };
    let corrupt_sig = |recs: &mut [StoredRecord], idx: usize| {
        let mut sig_bytes = recs[idx].signature.bytes().to_vec();
        sig_bytes[0] ^= 0xFF;
        recs[idx].signature =
            pqvcs_kernel::crypto::Signature::new(recs[idx].signature.alg(), sig_bytes);
    };
    let assert_paths_match = |expected_pos: Option<usize>| {
        let mut seq_v = Verify::new(&repo);
        let (ops, _, corrupted) = seq_v.open_log().unwrap();
        let keys = seq_v.load_signers(&ops, corrupted).unwrap();
        let mut ovl_v = Verify::with_first(&repo, seq_v.first.clone());

        let (seq_signers, _, seq_walk) = seq_v.run_checks_sequential(&ops, &keys).unwrap();
        let (ovl_signers, _, ovl_walk) = ovl_v.run_checks_overlapped(&ops, &keys).unwrap();

        assert_eq!(seq_v.first, ovl_v.first);
        assert_eq!(seq_v.first.as_ref().map(|(pos, _)| *pos), expected_pos);
        if expected_pos.is_none() {
            assert_eq!(seq_signers, ovl_signers);
            assert_eq!(seq_walk.seen.len(), ovl_walk.seen.len());
        }
    };

    // Clean repository.
    assert_paths_match(None);

    // Missing object at op 1 + bad signature at op 3 -> position 1 (object) wins.
    let mut recs = original_records.clone();
    corrupt_sig(&mut recs, 3);
    rewrite(&recs);
    let blob1_path = repo.store().object_path(&blobs[1].0);
    fs::remove_file(&blob1_path).unwrap();
    assert_paths_match(Some(1));
    fs::write(&blob1_path, &blobs[1].1).unwrap();

    // Bad signature at op 1 + missing object at op 3 -> position 1 (signature) wins.
    let mut recs = original_records.clone();
    corrupt_sig(&mut recs, 1);
    rewrite(&recs);
    let blob3_path = repo.store().object_path(&blobs[3].0);
    fs::remove_file(&blob3_path).unwrap();
    assert_paths_match(Some(1));
    fs::write(&blob3_path, &blobs[3].1).unwrap();

    // Tie on op 2 (bad signature AND missing object at op 2) -> signature reason wins.
    let mut recs = original_records;
    corrupt_sig(&mut recs, 2);
    rewrite(&recs);
    let blob2_path = repo.store().object_path(&blobs[2].0);
    fs::remove_file(&blob2_path).unwrap();
    assert_paths_match(Some(2));
}
