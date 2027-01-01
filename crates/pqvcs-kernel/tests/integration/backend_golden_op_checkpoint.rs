//! Golden vectors for `OpCheckpointState` v1 (`vectors/history/op-checkpoint.txt`).
//!
//! Every expected byte comes from the independent reference encoder in
//! `tests/integration/reference/history.rs`, never from production code.
//!
//! To regenerate `vectors/history/op-checkpoint.txt`:
//! ```text
//! cargo test -p pqvcs-kernel --test integration -- --ignored backend_golden_op_checkpoint::write_op_checkpoint_vectors
//! ```

use crate::golden::{check_reference, ids, one_spec_id, spec_ids, Out};
use crate::reference;
use crate::vector_file::{be_u64, parse, Case};

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::{
    op_type, CheckpointAgentRun, CheckpointPrunedRef, CheckpointStash, OpCheckpointState,
};
use reference::encoding::{object_id, Field};
use reference::hash::lower_hex;
use reference::history as spec;

const OP_CHECKPOINT: &str = include_str!("../../vectors/history/op-checkpoint.txt");
const KEY_IDS: &str = include_str!("../../vectors/keys/key-ids.txt");

fn present_ids(case: &Case, prefix: &str) -> Vec<ObjectId> {
    ids(case, prefix).into_iter().map(Option::unwrap).collect()
}

fn opt_id(case: &Case, prefix: &str) -> Option<ObjectId> {
    let mut all = ids(case, prefix);
    assert_eq!(all.len(), 1, "{}: {prefix}", case.id);
    all.remove(0)
}

fn opt_spec_id(case: &Case, prefix: &str) -> Option<Vec<Field>> {
    let algs = case.all(&format!("{prefix}_alg"));
    let digests = case.all(&format!("{prefix}_digest"));
    assert_eq!(algs.len(), 1, "{}: {prefix}", case.id);
    assert_eq!(digests.len(), 1, "{}: {prefix}", case.id);
    if algs[0].is_empty() {
        None
    } else {
        Some(object_id(std::str::from_utf8(algs[0]).unwrap(), digests[0]))
    }
}

#[test]
fn op_checkpoint_vectors() {
    let cases = parse(OP_CHECKPOINT);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let pruned_count = case.u64("pruned_count");

        let signer_keys = case.all("signer_key_id");
        let signer_heads_raw = case.all("signer_head");
        assert_eq!(signer_keys.len(), signer_heads_raw.len(), "{}", case.id);

        let open_run_ids = case.all("open_run_id");
        let open_run_starts_spec = spec_ids(case, "open_run_start");
        assert_eq!(
            open_run_ids.len(),
            open_run_starts_spec.len(),
            "{}",
            case.id
        );

        let stash_pushes_spec = spec_ids(case, "stash_push");
        let stash_revs_spec = spec_ids(case, "stash_rev");
        let stash_bases_spec = spec_ids(case, "stash_base");
        assert_eq!(
            stash_pushes_spec.len(),
            stash_revs_spec.len(),
            "{}",
            case.id
        );
        assert_eq!(
            stash_pushes_spec.len(),
            stash_bases_spec.len(),
            "{}",
            case.id
        );

        let pruned_ref_ids_spec = spec_ids(case, "pruned_ref");
        let pruned_ref_types: Vec<u64> = case
            .all("pruned_ref_type")
            .into_iter()
            .map(be_u64)
            .collect();
        assert_eq!(
            pruned_ref_ids_spec.len(),
            pruned_ref_types.len(),
            "{}",
            case.id
        );

        let ref_state = spec::OpCheckpoint {
            pruned_count,
            boundary_op_id: one_spec_id(case, "boundary_op_id"),
            signer_heads: signer_keys
                .iter()
                .zip(&signer_heads_raw)
                .map(|(k, h)| (k.to_vec(), h.to_vec()))
                .collect(),
            git_sync_point: opt_spec_id(case, "git_sync_point"),
            git_commit_records: spec_ids(case, "git_commit"),
            open_agent_runs: open_run_ids
                .iter()
                .zip(open_run_starts_spec)
                .map(|(run_id, start)| (run_id.to_vec(), start))
                .collect(),
            active_stashes: stash_pushes_spec
                .into_iter()
                .zip(stash_revs_spec)
                .zip(stash_bases_spec)
                .map(|((p, r), b)| (p, r, b))
                .collect(),
            referenced_pruned_ops: pruned_ref_ids_spec
                .into_iter()
                .zip(&pruned_ref_types)
                .map(|(id, &ty)| (id, ty))
                .collect(),
        };

        let ref_content = spec::op_checkpoint_content(&ref_state);
        assert_eq!(
            lower_hex(&ref_content),
            lower_hex(case.one("content")),
            "{}: reference content",
            case.id
        );
        let ref_blob = spec::op_checkpoint_blob(&ref_state);
        check_reference(case, &ref_blob);

        let state = OpCheckpointState {
            pruned_count,
            boundary_op_id: opt_id(case, "boundary_op_id").unwrap(),
            signer_heads: signer_keys
                .iter()
                .zip(&signer_heads_raw)
                .map(|(k, h)| (KeyId::from_slice(k).unwrap(), h.to_vec()))
                .collect(),
            git_sync_point: opt_id(case, "git_sync_point"),
            git_commit_records: present_ids(case, "git_commit"),
            open_agent_runs: open_run_ids
                .iter()
                .zip(present_ids(case, "open_run_start"))
                .map(|(run_id, start_op_id)| CheckpointAgentRun {
                    run_id: run_id.to_vec(),
                    start_op_id,
                })
                .collect(),
            active_stashes: present_ids(case, "stash_push")
                .into_iter()
                .zip(present_ids(case, "stash_rev"))
                .zip(present_ids(case, "stash_base"))
                .map(
                    |((push_op_id, stash_revision), base_revision)| CheckpointStash {
                        push_op_id,
                        stash_revision,
                        base_revision,
                    },
                )
                .collect(),
            referenced_pruned_ops: present_ids(case, "pruned_ref")
                .into_iter()
                .zip(&pruned_ref_types)
                .map(|(op_id, &op_type)| CheckpointPrunedRef { op_id, op_type })
                .collect(),
        };

        let blob = state.to_blob().unwrap();
        assert_eq!(
            hex::encode(&blob.content),
            hex::encode(case.one("content")),
            "{}: content",
            case.id
        );
        let encoded_blob = blob.encode().unwrap();
        assert_eq!(
            hex::encode(&encoded_blob),
            hex::encode(case.one("encoding")),
            "{}: encoding",
            case.id
        );
        assert_eq!(
            OpCheckpointState::from_blob(&Blob {
                content: case.one("content").to_vec()
            })
            .unwrap(),
            state,
            "{}: from_blob",
            case.id
        );
        assert_eq!(
            OpCheckpointState::decode_stored_blob(case.one("encoding")).unwrap(),
            state,
            "{}: decode_stored_blob",
            case.id
        );
        for (alg, key) in [
            (HashAlgorithm::Sha384, "sha384"),
            (HashAlgorithm::Sha512, "sha512"),
        ] {
            assert_eq!(
                ObjectId::of(alg, &blob).unwrap().digest(),
                case.one(key),
                "{}: {key}",
                case.id
            );
        }
    }
}

#[test]
#[ignore = "writes vectors/history/op-checkpoint.txt from the reference encoder"]
fn write_op_checkpoint_vectors() {
    let keys = parse(KEY_IDS);
    let strict_key_id = keys
        .iter()
        .find(|c| c.id == "strict")
        .unwrap()
        .one("key_id")
        .to_vec();
    let agent_key_id = vec![0xaa; 48];
    assert!(strict_key_id < agent_key_id);

    let id = |byte: u8| -> (&'static str, Vec<u8>) { ("sha384", vec![byte; 48]) };
    let to_fields = |(alg, digest): &(&'static str, Vec<u8>)| object_id(alg, digest);

    let mut out = Out::new(
        "Golden vectors for OpCheckpointState v1, stored inside a pqvcs/blob/v1 Blob referenced by
checkpoint_op.outputs[1]. Part of the open file-format spec.
Blob::content starts with the 21-byte magic prefix \"ord/op-checkpoint/v1\\0\" followed by 8
canonical fields: pruned_count (u64), boundary_op_id (Object_ID), signer_heads (list of
(Key_ID, Op_Log_Head_Hash), strictly ascending by Key_ID bytes, each head matching
boundary_op_id's digest length), git_sync_point (u64 flag 0/1 + optional Object_ID),
git_commit_records (list<Object_ID>), open_agent_runs (list<(16-byte run_id, Object_ID)>),
active_stashes (list<(Object_ID, Object_ID, Object_ID)>), referenced_pruned_ops
(list<(Object_ID, u64)>).
`content` is Blob::content; `encoding` is the canonical pqvcs/blob/v1 stored Blob; `sha384`
and `sha512` are the Blob's Object_ID digests.
Format: `key = lowercasehex`; each case starts with tcId. Integers are 8-byte big-endian.
Repeated keys are list items in order. An Object_ID is two keys, <name>_alg and <name>_digest
(both empty when absent).
Expected bytes come from the reference encoder in tests/integration/reference/history.rs, not from production code.",
    );

    // Case 1: minimal
    let min_boundary = id(0xb1);
    let min_head = vec![0xb1; 48];
    let minimal = spec::OpCheckpoint {
        pruned_count: 3,
        boundary_op_id: to_fields(&min_boundary),
        signer_heads: vec![(strict_key_id.clone(), min_head.clone())],
        git_sync_point: None,
        git_commit_records: Vec::new(),
        open_agent_runs: Vec::new(),
        active_stashes: Vec::new(),
        referenced_pruned_ops: Vec::new(),
    };
    out.case(
        "minimal",
        "Minimal checkpoint after pruning 3 device operations with no Git bridge, open runs, stashes, or pruned refs.",
    );
    out.kv("pruned_count", &3u64.to_be_bytes());
    out.id("boundary_op_id", &Some(min_boundary));
    out.kv("signer_key_id", &strict_key_id);
    out.kv("signer_head", &min_head);
    out.id("git_sync_point", &None);
    out.kv("content", &spec::op_checkpoint_content(&minimal));
    out.ids_of(&spec::op_checkpoint_blob(&minimal));

    // Case 2: full
    let full_boundary = id(0xc1);
    let device_head = vec![0xc1; 48];
    let agent_head = vec![0xc2; 48];
    let sync_id = id(0xd1);
    let commit1 = id(0xd2);
    let commit2 = id(0xd3);
    let run_id = b"run-0123456789ab".to_vec();
    let run_start = id(0xe1);
    let stash_push = id(0xf1);
    let stash_rev = id(0xf2);
    let stash_base = id(0xf3);
    let pruned_ref = id(0xa1);
    let full = spec::OpCheckpoint {
        pruned_count: 42,
        boundary_op_id: to_fields(&full_boundary),
        signer_heads: vec![
            (strict_key_id.clone(), device_head.clone()),
            (agent_key_id.clone(), agent_head.clone()),
        ],
        git_sync_point: Some(to_fields(&sync_id)),
        git_commit_records: vec![to_fields(&commit1), to_fields(&commit2)],
        open_agent_runs: vec![(run_id.clone(), to_fields(&run_start))],
        active_stashes: vec![(
            to_fields(&stash_push),
            to_fields(&stash_rev),
            to_fields(&stash_base),
        )],
        referenced_pruned_ops: vec![(to_fields(&pruned_ref), op_type::SAVE)],
    };
    out.case(
        "full",
        "Populated checkpoint exercising every field: two sorted signers, Git bridge state, open agent run, active stash, and pruned op reference.",
    );
    out.kv("pruned_count", &42u64.to_be_bytes());
    out.id("boundary_op_id", &Some(full_boundary));
    out.kv("signer_key_id", &strict_key_id);
    out.kv("signer_head", &device_head);
    out.kv("signer_key_id", &agent_key_id);
    out.kv("signer_head", &agent_head);
    out.id("git_sync_point", &Some(sync_id));
    out.id("git_commit", &Some(commit1));
    out.id("git_commit", &Some(commit2));
    out.kv("open_run_id", &run_id);
    out.id("open_run_start", &Some(run_start));
    out.id("stash_push", &Some(stash_push));
    out.id("stash_rev", &Some(stash_rev));
    out.id("stash_base", &Some(stash_base));
    out.id("pruned_ref", &Some(pruned_ref));
    out.kv("pruned_ref_type", &op_type::SAVE.to_be_bytes());
    out.kv("content", &spec::op_checkpoint_content(&full));
    out.ids_of(&spec::op_checkpoint_blob(&full));

    out.write("vectors/history", "op-checkpoint.txt");
}
