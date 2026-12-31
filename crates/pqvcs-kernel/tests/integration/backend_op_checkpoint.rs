//! Kernel integration tests for `OpCheckpointState`, atomic `.ord/oplog`
//! prefix compaction, and anchored local-operation chain verification.

use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::log::{OpLogFile, OPLOG_COMPACT_TEMP_PREFIX};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::{
    op_id, op_type, ActionType, CheckpointAgentRun, CheckpointPrunedRef, CheckpointStash,
    DelegationRecord, DelegationScope, LocalOperationRecord, OpCheckpointState, SignedRecord,
    StoredRecord,
};
use pqvcs_kernel::verify::{BorrowedLocalOp, LocalOpChainAnchor, Verifier};

use crate::test_dir::TestDir;

fn dummy_object_id(seed: &[u8]) -> ObjectId {
    let encoded = Blob {
        content: seed.to_vec(),
    }
    .encode()
    .expect("encode blob");
    ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded)
}

fn sign_op(
    key: &KeyPair,
    op_type_code: u64,
    repo_id: &[u8],
    previous: Vec<u8>,
    inputs: Vec<ObjectId>,
    outputs: Vec<ObjectId>,
    time: u64,
) -> (SignedRecord<LocalOperationRecord>, StoredRecord, ObjectId) {
    let rec = LocalOperationRecord {
        operation_type: op_type_code,
        repository: repo_id.to_vec(),
        signer: key.public().key_id(),
        delegation: None,
        agent_run: None,
        previous,
        inputs,
        outputs,
        client_time: time,
    };
    let signed = SignedRecord::sign(&rec, key, Profile::Default).expect("sign op");
    let id = op_id(&signed, HashAlgorithm::Sha384);
    let stored = StoredRecord::from_signed(&signed);
    (signed, stored, id)
}

#[test]
fn op_checkpoint_state_round_trip_and_rejects_bad_magic() {
    let key = KeyPair::generate(Profile::Default).expect("generate key");
    let state = OpCheckpointState {
        pruned_count: 42,
        boundary_op_id: dummy_object_id(b"boundary"),
        signer_heads: vec![(key.public().key_id(), vec![0xAB; 48])],
        git_sync_point: Some(dummy_object_id(b"git-sync")),
        git_commit_records: vec![
            dummy_object_id(b"git-commit-1"),
            dummy_object_id(b"git-commit-2"),
        ],
        open_agent_runs: vec![CheckpointAgentRun {
            run_id: vec![0x11; 16],
            start_op_id: dummy_object_id(b"run-start"),
        }],
        active_stashes: vec![CheckpointStash {
            push_op_id: dummy_object_id(b"stash-push"),
            stash_revision: dummy_object_id(b"stash-rev"),
            base_revision: dummy_object_id(b"base-rev"),
        }],
        referenced_pruned_ops: vec![CheckpointPrunedRef {
            op_id: dummy_object_id(b"pruned-ref"),
            op_type: op_type::SAVE,
        }],
    };

    let blob = state.to_blob().expect("to_blob");
    let decoded = OpCheckpointState::from_blob(&blob).expect("from_blob");
    assert_eq!(decoded, state);
    assert_eq!(
        decoded.signer_head(&key.public().key_id()),
        Some([0xAB; 48].as_slice())
    );

    let encoded_blob = blob.encode().expect("encode blob");
    let decoded_stored =
        OpCheckpointState::decode_stored_blob(&encoded_blob).expect("decode_stored_blob");
    assert_eq!(decoded_stored, state);

    let bad_blob = Blob {
        content: b"not-a-checkpoint".to_vec(),
    };
    assert!(OpCheckpointState::from_blob(&bad_blob).is_err());

    let mut trailing = blob.content.clone();
    trailing.push(0x00);
    assert!(OpCheckpointState::from_blob(&Blob { content: trailing }).is_err());
}

#[test]
fn oplog_compact_with_checkpoint_is_atomic_and_preserves_original_on_invalid_input() {
    let dir = TestDir::new("oplog-compact-atomic");
    let oplog_path = dir.path().join("oplog");
    let key = KeyPair::generate(Profile::Default).expect("generate key");
    let repo_id = [7u8; 32];
    let v0 = dummy_object_id(b"view-0");
    let v1 = dummy_object_id(b"view-1");
    let v2 = dummy_object_id(b"view-2");
    let ckpt_blob = dummy_object_id(b"ckpt-blob");

    let (_, init_stored, init_id) = sign_op(
        &key,
        op_type::INIT,
        &repo_id,
        vec![0u8; 48],
        Vec::new(),
        vec![v0.clone(), dummy_object_id(b"root-change")],
        1_000,
    );
    let (_, op1_stored, op1_id) = sign_op(
        &key,
        op_type::SAVE,
        &repo_id,
        init_id.digest().to_vec(),
        vec![v0.clone()],
        vec![v1.clone(), dummy_object_id(b"c1"), dummy_object_id(b"wc1")],
        2_000,
    );
    let (_, op2_stored, _op2_id) = sign_op(
        &key,
        op_type::SAVE,
        &repo_id,
        op1_id.digest().to_vec(),
        vec![v1.clone()],
        vec![v2.clone(), dummy_object_id(b"c2"), dummy_object_id(b"wc2")],
        3_000,
    );

    let (mut log, _) = OpLogFile::open(&oplog_path).expect("open oplog");
    log.append(&init_stored).expect("append init");
    log.append(&op1_stored).expect("append op1");
    log.append(&op2_stored).expect("append op2");
    drop(log);

    let original_bytes = std::fs::read(&oplog_path).expect("read original oplog");

    // Passing a non-localop StoredRecord must fail before touching the original oplog.
    let del = DelegationRecord {
        delegator: key.public().key_id(),
        agent_public_key: key.public().clone(),
        workload: b"test".to_vec(),
        agent_run: vec![1u8; 16],
        scopes: vec![DelegationScope {
            repository: repo_id.to_vec(),
            actions: vec![ActionType::Land],
            patterns: vec![b"**".to_vec()],
        }],
        not_before: 1_000,
        expiry: 2_000,
    };
    let bad_signed = SignedRecord::sign(&del, &key, Profile::Default).expect("sign del");
    let bad_record = StoredRecord::from_signed(&bad_signed);
    let err = OpLogFile::compact_with_checkpoint(
        &oplog_path,
        &bad_record,
        std::slice::from_ref(&op2_stored),
    )
    .expect_err("invalid checkpoint record must fail");
    assert!(matches!(err, KernelError::InvalidParams(_)));
    assert_eq!(
        std::fs::read(&oplog_path).expect("read after failed compact"),
        original_bytes,
        "original oplog must remain untouched on error"
    );

    let (_, ckpt_stored, _) = sign_op(
        &key,
        op_type::CHECKPOINT,
        &repo_id,
        op1_id.digest().to_vec(),
        Vec::new(),
        vec![v1.clone(), ckpt_blob],
        4_000,
    );
    let new_len = OpLogFile::compact_with_checkpoint(&oplog_path, &ckpt_stored, &[op2_stored])
        .expect("compact oplog");
    assert_eq!(
        new_len,
        std::fs::metadata(&oplog_path)
            .expect("stat compacted")
            .len()
    );

    // No temp staging files left behind.
    for entry in std::fs::read_dir(dir.path()).expect("read_dir") {
        let name = entry.expect("dir entry").file_name();
        let name = name.to_string_lossy();
        assert!(
            !name.starts_with(OPLOG_COMPACT_TEMP_PREFIX),
            "unexpected leftover temp file: {name}"
        );
    }

    let (_, _, ops) = OpLogFile::open_read_only_with_operations(&oplog_path).expect("reopen");
    assert_eq!(ops.len(), 2);
    assert_eq!(ops[0].operation_type, op_type::CHECKPOINT);
    assert_eq!(ops[0].previous, op1_id.digest());
    assert_eq!(ops[1].operation_type, op_type::SAVE);
    assert_eq!(ops[1].previous, op1_id.digest());
}

#[test]
fn verify_local_ops_batches_decoded_with_anchors_validates_checkpoint_chains() {
    let key = KeyPair::generate(Profile::Default).expect("generate key");
    let repo_id = [9u8; 32];
    let v1 = dummy_object_id(b"v1");
    let v2 = dummy_object_id(b"v2");
    let v3 = dummy_object_id(b"v3");
    let boundary = dummy_object_id(b"boundary-op");

    let (ckpt_signed, _, _ckpt_id) = sign_op(
        &key,
        op_type::CHECKPOINT,
        &repo_id,
        boundary.digest().to_vec(),
        Vec::new(),
        vec![v1.clone(), dummy_object_id(b"ckpt-blob")],
        1_000,
    );
    let (surviving_signed, _, surviving_id) = sign_op(
        &key,
        op_type::SAVE,
        &repo_id,
        boundary.digest().to_vec(),
        vec![v1],
        vec![v2.clone(), dummy_object_id(b"c1"), dummy_object_id(b"wc1")],
        2_000,
    );
    let (next_signed, _, _) = sign_op(
        &key,
        op_type::SAVE,
        &repo_id,
        surviving_id.digest().to_vec(),
        vec![v2],
        vec![v3, dummy_object_id(b"c2"), dummy_object_id(b"wc2")],
        3_000,
    );

    let p0 = ckpt_signed.decode_payload().expect("payload 0");
    let p1 = surviving_signed.decode_payload().expect("payload 1");
    let p2 = next_signed.decode_payload().expect("payload 2");
    let borrowed = [
        BorrowedLocalOp {
            signed: &ckpt_signed,
            header: &p0.header,
            record: &p0.record,
        },
        BorrowedLocalOp {
            signed: &surviving_signed,
            header: &p1.header,
            record: &p1.record,
        },
        BorrowedLocalOp {
            signed: &next_signed,
            header: &p2.header,
            record: &p2.record,
        },
    ];

    let verifier = Verifier::new(Profile::Default, HashAlgorithm::Sha384);
    let anchor = LocalOpChainAnchor {
        first_previous: boundary.digest(),
        post_checkpoint_previous: Some(boundary.digest()),
    };
    let ok_res = verifier.verify_local_ops_batches_decoded_with_anchors(&[(
        &borrowed,
        key.public(),
        Some(anchor),
    )]);
    assert_eq!(ok_res.len(), 1);
    assert!(
        ok_res[0].is_ok(),
        "expected valid anchored chain, got {:?}",
        ok_res[0]
    );

    // Wrong anchor must fail at position 0 with BrokenChain.
    let wrong = dummy_object_id(b"wrong-boundary");
    let bad_anchor = LocalOpChainAnchor {
        first_previous: wrong.digest(),
        post_checkpoint_previous: Some(boundary.digest()),
    };
    let bad_res = verifier.verify_local_ops_batches_decoded_with_anchors(&[(
        &borrowed,
        key.public(),
        Some(bad_anchor),
    )]);
    assert!(matches!(
        bad_res[0],
        Err((0, KernelError::BrokenChain { position: 0 }))
    ));
}
