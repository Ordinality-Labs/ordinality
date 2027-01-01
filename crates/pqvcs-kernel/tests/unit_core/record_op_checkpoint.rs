//! Unit tests for canonical `OpCheckpointState` encoding and decoding.

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::error::{DecodeError, KernelError};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::{
    op_type, CheckpointAgentRun, CheckpointPrunedRef, CheckpointStash, OpCheckpointState,
};

const OP_CHECKPOINT_MAGIC: &[u8] = b"ord/op-checkpoint/v1\0";

fn test_object_id(alg: HashAlgorithm, seed: &[u8]) -> ObjectId {
    let encoded = Blob {
        content: seed.to_vec(),
    }
    .encode()
    .expect("encode blob");
    ObjectId::of_encoded(alg, &encoded)
}

fn key_id(byte: u8) -> KeyId {
    KeyId::from_slice(&[byte; KeyId::LEN]).expect("valid key id")
}

/// Builds a raw `Blob` containing an `OpCheckpointState` payload directly via
/// `Encoder`, bypassing `OpCheckpointState::to_blob` validation so malformed
/// wire blobs can be tested against `from_blob`.
#[allow(clippy::too_many_arguments)]
fn raw_checkpoint_blob(
    pruned_count: u64,
    boundary_op_id: &ObjectId,
    signer_heads: &[(&[u8], &[u8])],
    git_sync_flag: u64,
    git_sync_point: Option<&ObjectId>,
    git_commit_records: &[ObjectId],
    open_agent_runs: &[(&[u8], &ObjectId)],
    active_stashes: &[CheckpointStash],
    referenced_pruned_ops: &[CheckpointPrunedRef],
) -> Blob {
    let mut e = Encoder::new(DomainTag::BLOB);
    e.u64(pruned_count);
    boundary_op_id.encode_into(&mut e);
    e.list(signer_heads, |e, (k, head)| {
        e.bytes(k);
        e.bytes(head);
    });
    e.u64(git_sync_flag);
    if let Some(id) = git_sync_point {
        id.encode_into(&mut e);
    }
    e.list(git_commit_records, |e, id| id.encode_into(e));
    e.list(open_agent_runs, |e, (run_id, start_op_id)| {
        e.bytes(run_id);
        start_op_id.encode_into(e);
    });
    e.list(active_stashes, |e, stash| {
        stash.push_op_id.encode_into(e);
        stash.stash_revision.encode_into(e);
        stash.base_revision.encode_into(e);
    });
    e.list(referenced_pruned_ops, |e, pruned| {
        pruned.op_id.encode_into(e);
        e.u64(pruned.op_type);
    });
    let inner = e.finish().expect("finish encoder");
    let body = inner
        .strip_prefix(DomainTag::BLOB.name().as_bytes())
        .and_then(|rest| rest.strip_prefix(&[0]))
        .expect("strip blob domain tag");
    let mut content = Vec::with_capacity(OP_CHECKPOINT_MAGIC.len() + body.len());
    content.extend_from_slice(OP_CHECKPOINT_MAGIC);
    content.extend_from_slice(body);
    Blob { content }
}

fn sample_state(alg: HashAlgorithm) -> OpCheckpointState {
    OpCheckpointState {
        pruned_count: 17,
        boundary_op_id: test_object_id(alg, b"boundary"),
        signer_heads: vec![
            (key_id(0x11), vec![0xAA; alg.len()]),
            (key_id(0x22), vec![0xBB; alg.len()]),
        ],
        git_sync_point: Some(test_object_id(alg, b"git-sync")),
        git_commit_records: vec![
            test_object_id(alg, b"commit-1"),
            test_object_id(alg, b"commit-2"),
        ],
        open_agent_runs: vec![CheckpointAgentRun {
            run_id: vec![0x33; 16],
            start_op_id: test_object_id(alg, b"run-start"),
        }],
        active_stashes: vec![CheckpointStash {
            push_op_id: test_object_id(alg, b"stash-push"),
            stash_revision: test_object_id(alg, b"stash-rev"),
            base_revision: test_object_id(alg, b"base-rev"),
        }],
        referenced_pruned_ops: vec![CheckpointPrunedRef {
            op_id: test_object_id(alg, b"pruned-op"),
            op_type: op_type::SAVE,
        }],
    }
}

#[test]
fn round_trip_minimal_and_full_sha384_and_sha512() {
    for alg in HashAlgorithm::ALL {
        let minimal = OpCheckpointState {
            pruned_count: 1,
            boundary_op_id: test_object_id(alg, b"min-boundary"),
            signer_heads: Vec::new(),
            git_sync_point: None,
            git_commit_records: Vec::new(),
            open_agent_runs: Vec::new(),
            active_stashes: Vec::new(),
            referenced_pruned_ops: Vec::new(),
        };
        let blob = minimal.to_blob().expect("encode minimal");
        assert_eq!(
            OpCheckpointState::from_blob(&blob).expect("decode minimal"),
            minimal
        );
        let stored = blob.encode().expect("encode stored minimal");
        assert_eq!(
            OpCheckpointState::decode_stored_blob(&stored).expect("decode stored minimal"),
            minimal
        );

        let full = sample_state(alg);
        let blob = full.to_blob().expect("encode full");
        let decoded = OpCheckpointState::from_blob(&blob).expect("decode full");
        assert_eq!(decoded, full);
        assert_eq!(
            decoded.signer_head(&key_id(0x11)),
            Some(vec![0xAA; alg.len()].as_slice())
        );
        assert_eq!(
            decoded.signer_head(&key_id(0x22)),
            Some(vec![0xBB; alg.len()].as_slice())
        );
        assert_eq!(decoded.signer_head(&key_id(0x33)), None);
    }
}

#[test]
fn rejects_unsorted_signer_heads_in_encode_and_decode() {
    let mut state = sample_state(HashAlgorithm::Sha384);
    state.signer_heads.reverse();
    assert!(matches!(
        state.to_blob(),
        Err(KernelError::Decode(DecodeError::InvalidValue {
            field: "checkpoint signer heads",
        }))
    ));

    let k1 = key_id(0x11);
    let k2 = key_id(0x22);
    let h1 = vec![0xAA; 48];
    let h2 = vec![0xBB; 48];
    let blob = raw_checkpoint_blob(
        5,
        &test_object_id(HashAlgorithm::Sha384, b"boundary"),
        &[(k2.as_bytes(), &h2), (k1.as_bytes(), &h1)],
        0,
        None,
        &[],
        &[],
        &[],
        &[],
    );
    assert_eq!(
        OpCheckpointState::from_blob(&blob),
        Err(DecodeError::InvalidValue {
            field: "checkpoint signer heads",
        })
    );
}

#[test]
fn rejects_duplicate_signer_key_ids_in_encode_and_decode() {
    let k = key_id(0x11);
    let mut state = sample_state(HashAlgorithm::Sha384);
    state.signer_heads = vec![(k, vec![0xAA; 48]), (k, vec![0xBB; 48])];
    assert!(matches!(
        state.to_blob(),
        Err(KernelError::Decode(DecodeError::InvalidValue {
            field: "checkpoint signer heads",
        }))
    ));

    let h1 = vec![0xAA; 48];
    let h2 = vec![0xBB; 48];
    let blob = raw_checkpoint_blob(
        5,
        &test_object_id(HashAlgorithm::Sha384, b"boundary"),
        &[(k.as_bytes(), &h1), (k.as_bytes(), &h2)],
        0,
        None,
        &[],
        &[],
        &[],
        &[],
    );
    assert_eq!(
        OpCheckpointState::from_blob(&blob),
        Err(DecodeError::InvalidValue {
            field: "checkpoint signer heads",
        })
    );
}

#[test]
fn rejects_invalid_signer_head_digest_lengths_in_encode_and_decode() {
    let k = key_id(0x11);
    for (alg, bad_lens) in [
        (HashAlgorithm::Sha384, [0usize, 32, 47, 49, 64]),
        (HashAlgorithm::Sha512, [0usize, 32, 48, 63, 65]),
    ] {
        for bad_len in bad_lens {
            let mut state = sample_state(alg);
            state.signer_heads = vec![(k, vec![0xAA; bad_len])];
            assert!(
                matches!(
                    state.to_blob(),
                    Err(KernelError::Decode(DecodeError::InvalidValue {
                        field: "checkpoint signer head",
                    }))
                ),
                "to_blob should reject head len {bad_len} for {alg:?}"
            );

            let bad_head = vec![0xAA; bad_len];
            let blob = raw_checkpoint_blob(
                5,
                &test_object_id(alg, b"boundary"),
                &[(k.as_bytes(), &bad_head)],
                0,
                None,
                &[],
                &[],
                &[],
                &[],
            );
            assert_eq!(
                OpCheckpointState::from_blob(&blob),
                Err(DecodeError::InvalidValue {
                    field: "checkpoint signer head",
                }),
                "from_blob should reject head len {bad_len} for {alg:?}"
            );
        }
    }
}

#[test]
fn rejects_non_16_byte_agent_run_ids_in_encode_and_decode() {
    let start_op_id = test_object_id(HashAlgorithm::Sha384, b"run-start");
    for bad_len in [0usize, 1, 15, 17, 32] {
        let mut state = sample_state(HashAlgorithm::Sha384);
        state.open_agent_runs = vec![CheckpointAgentRun {
            run_id: vec![0x44; bad_len],
            start_op_id: start_op_id.clone(),
        }];
        assert!(
            matches!(
                state.to_blob(),
                Err(KernelError::Decode(DecodeError::InvalidValue {
                    field: "checkpoint agent run id",
                }))
            ),
            "to_blob should reject run_id len {bad_len}"
        );

        let bad_run_id = vec![0x44; bad_len];
        let blob = raw_checkpoint_blob(
            5,
            &test_object_id(HashAlgorithm::Sha384, b"boundary"),
            &[],
            0,
            None,
            &[],
            &[(&bad_run_id, &start_op_id)],
            &[],
            &[],
        );
        assert_eq!(
            OpCheckpointState::from_blob(&blob),
            Err(DecodeError::InvalidValue {
                field: "checkpoint agent run id",
            }),
            "from_blob should reject run_id len {bad_len}"
        );
    }
}

#[test]
fn rejects_bad_magic_git_sync_flag_truncation_and_trailing_bytes() {
    let bad_magic = Blob {
        content: b"ord/op-checkpoint/v2\0".to_vec(),
    };
    assert_eq!(
        OpCheckpointState::from_blob(&bad_magic),
        Err(DecodeError::InvalidValue {
            field: "op checkpoint magic",
        })
    );

    let bad_flag = raw_checkpoint_blob(
        1,
        &test_object_id(HashAlgorithm::Sha384, b"boundary"),
        &[],
        2,
        None,
        &[],
        &[],
        &[],
        &[],
    );
    assert_eq!(
        OpCheckpointState::from_blob(&bad_flag),
        Err(DecodeError::InvalidValue {
            field: "checkpoint git sync flag",
        })
    );

    let valid = sample_state(HashAlgorithm::Sha384)
        .to_blob()
        .expect("encode valid");
    let mut truncated = valid.content.clone();
    truncated.pop();
    assert_eq!(
        OpCheckpointState::from_blob(&Blob { content: truncated }),
        Err(DecodeError::Truncated)
    );

    let mut trailing = valid.content;
    trailing.push(0x00);
    assert_eq!(
        OpCheckpointState::from_blob(&Blob { content: trailing }),
        Err(DecodeError::TrailingBytes)
    );
}
