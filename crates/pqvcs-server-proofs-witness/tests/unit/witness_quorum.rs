use std::collections::BTreeSet;

use pqvcs_server_error::error::{BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_proofs_witness::witness_quorum::{
    WitnessQuorumError, WitnessQuorumInput, WitnessQuorumOutcome, WitnessQuorumPaths,
    WitnessQuorumPins, WitnessQuorumPublisher,
};

use crate::witness_quorum_v2::support::{
    build_frame, path, publication_pins, roster, signed_note, strict_items, verifiers, Op,
    RecordingFloorFs, PUBLISHER,
};

fn v1_paths() -> WitnessQuorumPaths {
    WitnessQuorumPaths::new(
        path("pub/witness-v1/state.bin"),
        path("pub/witness-v1/notes"),
        path("pub/witness-v1/strict"),
    )
    .expect("distinct v1 paths")
}

fn v1_pins(profiles: ProfileSet) -> WitnessQuorumPins {
    let strict = profiles.contains(Profile::Strict);
    WitnessQuorumPins {
        publication: publication_pins(profiles),
        roster: roster(0, strict),
        publisher_note_key: PUBLISHER.to_vec(),
    }
}

#[test]
fn fresh_strict_publish_batches_writes_and_skips_readbacks() {
    let profiles = ProfileSet::all();
    let frame = build_frame(&mut RecordingFloorFs::new(), &profiles, 1, 0);
    let note = signed_note(
        frame.head.tree_size,
        &frame.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict = strict_items(&frame, &note, &[1, 2, 3], 0);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();

    let mut fs = RecordingFloorFs::new();
    let paths = v1_paths();
    let mut publisher =
        WitnessQuorumPublisher::new(&mut fs, paths.clone(), v1_pins(profiles)).expect("pub");

    let outcome = publisher
        .publish_signed_note(
            WitnessQuorumInput {
                head: &frame.head,
                anchor_payload: &frame.anchor,
                dependent_payload: &frame.dependent,
                signed_note: &note,
                strict_items: &strict_refs,
            },
            verifiers(),
        )
        .expect("fresh strict publish");
    assert!(matches!(outcome, WitnessQuorumOutcome::Published(_)));

    let fs = publisher.storage_mut();
    let note_path = paths.note_path(frame.head.tree_size).expect("note");
    let strict_path = paths.strict_path(frame.head.tree_size).expect("strict");

    assert!(fs.create_single_calls.is_empty());
    assert_eq!(fs.create_batch_calls.len(), 1);
    assert_eq!(
        fs.create_batch_calls[0],
        vec![note_path.clone(), strict_path.clone()]
    );
    assert_eq!(fs.sync_dirs_calls.len(), 1);
    let expected_dirs: BTreeSet<StoragePath> = [note_path.parent(), strict_path.parent()]
        .into_iter()
        .collect();
    let actual_dirs: BTreeSet<StoragePath> = fs.sync_dirs_calls[0].iter().cloned().collect();
    assert_eq!(actual_dirs, expected_dirs);
    assert_eq!(fs.sync_dirs_calls[0].len(), 2);

    let immutable_ops: Vec<&Op> = fs
        .ops
        .iter()
        .filter(|op| matches!(op, Op::CreateBatch(_) | Op::SyncDirs(_)))
        .collect();
    assert_eq!(immutable_ops.len(), 2);
    assert_eq!(
        immutable_ops[0],
        &Op::CreateBatch(vec![note_path.clone(), strict_path.clone()])
    );
    assert!(matches!(immutable_ops[1], Op::SyncDirs(d) if d.len() == 2));

    for artifact in [&note_path, &strict_path] {
        assert!(
            !fs.read_bounded_calls.contains(artifact),
            "unexpected readback for freshly created artifact {artifact:?}"
        );
    }
}

#[test]
fn fresh_default_publish_without_strict_uses_single_batch_and_zero_readbacks() {
    let profiles = ProfileSet::singleton(Profile::Default);
    let frame = build_frame(&mut RecordingFloorFs::new(), &profiles, 1, 0);
    let note = signed_note(
        frame.head.tree_size,
        &frame.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );

    let mut fs = RecordingFloorFs::new();
    let paths = v1_paths();
    let mut publisher =
        WitnessQuorumPublisher::new(&mut fs, paths.clone(), v1_pins(profiles)).expect("pub");

    let outcome = publisher
        .publish_signed_note(
            WitnessQuorumInput {
                head: &frame.head,
                anchor_payload: &frame.anchor,
                dependent_payload: &frame.dependent,
                signed_note: &note,
                strict_items: &[],
            },
            verifiers(),
        )
        .expect("fresh non-strict publish");
    assert!(matches!(outcome, WitnessQuorumOutcome::Published(_)));

    let fs = publisher.storage_mut();
    let note_path = paths.note_path(frame.head.tree_size).expect("note");

    assert!(fs.create_single_calls.is_empty());
    assert_eq!(fs.create_batch_calls.len(), 1);
    assert_eq!(fs.create_batch_calls[0], vec![note_path.clone()]);
    assert_eq!(fs.sync_dirs_calls.len(), 1);
    assert_eq!(fs.sync_dirs_calls[0], vec![note_path.parent()]);
    assert!(!fs.read_bounded_calls.contains(&note_path));
}

#[test]
fn retry_reads_back_only_already_exists_paths_and_halts_on_conflict() {
    let profiles = ProfileSet::all();
    let frame = build_frame(&mut RecordingFloorFs::new(), &profiles, 1, 0);
    let note = signed_note(
        frame.head.tree_size,
        &frame.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict = strict_items(&frame, &note, &[1, 2, 3], 0);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();

    let paths = v1_paths();
    let note_path = paths.note_path(frame.head.tree_size).expect("note");
    let strict_path = paths.strict_path(frame.head.tree_size).expect("strict");

    // Pre-populate note_path with identical bytes (simulating crash before strict/state).
    let mut fs = RecordingFloorFs::new();
    fs.insert_raw(note_path.clone(), note.clone());
    let mut publisher =
        WitnessQuorumPublisher::new(&mut fs, paths.clone(), v1_pins(profiles.clone()))
            .expect("pub");
    let outcome = publisher
        .publish_signed_note(
            WitnessQuorumInput {
                head: &frame.head,
                anchor_payload: &frame.anchor,
                dependent_payload: &frame.dependent,
                signed_note: &note,
                strict_items: &strict_refs,
            },
            verifiers(),
        )
        .expect("retry with identical existing note succeeds");
    assert!(matches!(outcome, WitnessQuorumOutcome::Published(_)));

    let fs = publisher.storage_mut();
    assert!(fs.read_bounded_calls.contains(&note_path));
    assert!(!fs.read_bounded_calls.contains(&strict_path));
    assert_eq!(fs.sync_dirs_calls.len(), 1);
    assert_eq!(fs.sync_dirs_calls[0].len(), 2);

    // Mismatched pre-existing note bytes must return ForkHaltEvidence.
    let mut conflict_note_fs = RecordingFloorFs::new();
    let mut bad_note = note.clone();
    bad_note[0] ^= 0xff;
    conflict_note_fs.insert_raw(note_path, bad_note);
    let mut conflict_pub = WitnessQuorumPublisher::new(
        &mut conflict_note_fs,
        paths.clone(),
        v1_pins(profiles.clone()),
    )
    .expect("pub");
    let err = conflict_pub
        .publish_signed_note(
            WitnessQuorumInput {
                head: &frame.head,
                anchor_payload: &frame.anchor,
                dependent_payload: &frame.dependent,
                signed_note: &note,
                strict_items: &strict_refs,
            },
            verifiers(),
        )
        .expect_err("mismatched pre-existing note must halt");
    assert!(matches!(err, WitnessQuorumError::ForkHaltEvidence));

    // Mismatched pre-existing strict bundle bytes must also return ForkHaltEvidence.
    let mut conflict_strict_fs = RecordingFloorFs::new();
    conflict_strict_fs.insert_raw(strict_path, b"corrupted-strict-bundle".to_vec());
    let mut conflict_strict_pub =
        WitnessQuorumPublisher::new(&mut conflict_strict_fs, paths, v1_pins(profiles))
            .expect("pub");
    let err = conflict_strict_pub
        .publish_signed_note(
            WitnessQuorumInput {
                head: &frame.head,
                anchor_payload: &frame.anchor,
                dependent_payload: &frame.dependent,
                signed_note: &note,
                strict_items: &strict_refs,
            },
            verifiers(),
        )
        .expect_err("mismatched pre-existing strict bundle must halt");
    assert!(matches!(err, WitnessQuorumError::ForkHaltEvidence));
}

#[test]
fn truncated_batch_outcomes_fail_closed_with_protocol_violation() {
    let profiles = ProfileSet::all();
    let frame = build_frame(&mut RecordingFloorFs::new(), &profiles, 1, 0);
    let note = signed_note(
        frame.head.tree_size,
        &frame.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict = strict_items(&frame, &note, &[1, 2, 3], 0);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();

    let mut fs = RecordingFloorFs::new();
    fs.truncate_outcomes = true;
    let mut publisher =
        WitnessQuorumPublisher::new(&mut fs, v1_paths(), v1_pins(profiles)).expect("pub");

    let err = publisher
        .publish_signed_note(
            WitnessQuorumInput {
                head: &frame.head,
                anchor_payload: &frame.anchor,
                dependent_payload: &frame.dependent,
                signed_note: &note,
                strict_items: &strict_refs,
            },
            verifiers(),
        )
        .expect_err("truncated outcomes must fail closed");
    assert!(matches!(
        err,
        WitnessQuorumError::Storage(StorageFailure::Backend(ref backend))
            if backend.kind() == BackendErrorKind::ProtocolViolation
    ));
}
