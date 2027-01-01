mod cache_tests;
pub(crate) mod support;

use std::collections::BTreeSet;

use pqvcs_server_error::error::{BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_proofs_witness::witness_quorum::WitnessQuorumInput;
use pqvcs_server_proofs_witness::witness_quorum_v2::{
    WitnessQuorumPublisherV2, WitnessQuorumV2Error, WitnessQuorumV2Outcome,
};
use support::{
    build_frame, genesis_epoch, policy, signed_note, strict_items, transition_for, v2_paths,
    v2_pins, verifiers, Op, RecordingFloorFs,
};

#[test]
fn fresh_publish_signed_note_4_artifacts_uses_4_immutable_ops_and_zero_readbacks() {
    let profiles = ProfileSet::all();
    let epoch0 = genesis_epoch(profiles.clone());
    let frame = build_frame(&mut RecordingFloorFs::new(), &profiles, 1, 0);
    let note = signed_note(
        frame.head.tree_size,
        &frame.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict = strict_items(&frame, &note, &[1, 2, 3], 0);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();

    let mut fs = RecordingFloorFs::new();
    let paths = v2_paths();
    let mut publisher =
        WitnessQuorumPublisherV2::new(&mut fs, paths.clone(), v2_pins(profiles)).expect("pub");
    publisher.initialize_genesis(&epoch0).expect("genesis");
    publisher.storage_mut().reset_counters();

    let outcome = publisher
        .publish_signed_note(
            &epoch0,
            WitnessQuorumInput {
                head: &frame.head,
                anchor_payload: &frame.anchor,
                dependent_payload: &frame.dependent,
                signed_note: &note,
                strict_items: &strict_refs,
            },
            verifiers(),
        )
        .expect("fresh publish");
    assert!(matches!(outcome, WitnessQuorumV2Outcome::Published(_)));

    let fs = publisher.storage_mut();
    let intent_path = paths.intent_path(0, frame.head.tree_size).expect("intent");
    let note_path = paths.note_path(0, frame.head.tree_size).expect("note");
    let strict_path = paths.strict_path(0, frame.head.tree_size).expect("strict");
    let receipt_path = paths
        .receipt_path(0, frame.head.tree_size)
        .expect("receipt");

    assert!(fs.create_single_calls.is_empty());
    assert_eq!(fs.create_batch_calls.len(), 2);
    assert_eq!(fs.create_batch_calls[0], vec![intent_path.clone()]);
    assert_eq!(
        fs.create_batch_calls[1],
        vec![note_path.clone(), strict_path.clone(), receipt_path.clone()]
    );
    assert_eq!(fs.sync_dirs_calls.len(), 2);
    assert_eq!(fs.sync_dirs_calls[0], vec![intent_path.parent()]);
    let expected_phase2_dirs: BTreeSet<StoragePath> = [
        note_path.parent(),
        strict_path.parent(),
        receipt_path.parent(),
    ]
    .into_iter()
    .collect();
    let actual_phase2_dirs: BTreeSet<StoragePath> = fs.sync_dirs_calls[1].iter().cloned().collect();
    assert_eq!(actual_phase2_dirs, expected_phase2_dirs);
    assert_eq!(fs.sync_dirs_calls[1].len(), 3);

    // Phase 1 intent create + sync must complete before phase 2 artifact batch.
    let immutable_ops: Vec<&Op> = fs
        .ops
        .iter()
        .filter(|op| matches!(op, Op::CreateBatch(_) | Op::SyncDirs(_)))
        .collect();
    assert_eq!(immutable_ops.len(), 4);
    assert_eq!(
        immutable_ops[0],
        &Op::CreateBatch(vec![intent_path.clone()])
    );
    assert_eq!(immutable_ops[1], &Op::SyncDirs(vec![intent_path.parent()]));
    assert!(matches!(immutable_ops[2], Op::CreateBatch(p) if p.len() == 3));
    assert!(matches!(immutable_ops[3], Op::SyncDirs(d) if d.len() == 3));

    for p in [&intent_path, &note_path, &strict_path, &receipt_path] {
        assert!(
            !fs.read_bounded_calls.contains(p),
            "unexpected readback for freshly created artifact {p:?}"
        );
    }
}

#[test]
fn fresh_publish_signed_note_3_artifacts_without_strict_uses_4_immutable_ops() {
    let profiles = ProfileSet::singleton(Profile::Default);
    let epoch0 = genesis_epoch(profiles.clone());
    let frame = build_frame(&mut RecordingFloorFs::new(), &profiles, 1, 0);
    let note = signed_note(
        frame.head.tree_size,
        &frame.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );

    let mut fs = RecordingFloorFs::new();
    let paths = v2_paths();
    let mut publisher =
        WitnessQuorumPublisherV2::new(&mut fs, paths.clone(), v2_pins(profiles)).expect("pub");
    publisher.initialize_genesis(&epoch0).expect("genesis");
    publisher.storage_mut().reset_counters();

    let outcome = publisher
        .publish_signed_note(
            &epoch0,
            WitnessQuorumInput {
                head: &frame.head,
                anchor_payload: &frame.anchor,
                dependent_payload: &frame.dependent,
                signed_note: &note,
                strict_items: &[],
            },
            verifiers(),
        )
        .expect("fresh 3-artifact publish");
    assert!(matches!(outcome, WitnessQuorumV2Outcome::Published(_)));

    let fs = publisher.storage_mut();
    let intent_path = paths.intent_path(0, frame.head.tree_size).expect("intent");
    let note_path = paths.note_path(0, frame.head.tree_size).expect("note");
    let receipt_path = paths
        .receipt_path(0, frame.head.tree_size)
        .expect("receipt");

    assert!(fs.create_single_calls.is_empty());
    assert_eq!(fs.create_batch_calls.len(), 2);
    assert_eq!(fs.create_batch_calls[0], vec![intent_path.clone()]);
    assert_eq!(
        fs.create_batch_calls[1],
        vec![note_path.clone(), receipt_path.clone()]
    );
    assert_eq!(fs.sync_dirs_calls.len(), 2);
    assert_eq!(fs.sync_dirs_calls[0], vec![intent_path.parent()]);
    assert_eq!(fs.sync_dirs_calls[1].len(), 2);
    for p in [&intent_path, &note_path, &receipt_path] {
        assert!(!fs.read_bounded_calls.contains(p));
    }
}

#[test]
fn fresh_activate_successor_uses_2_immutable_ops_and_deduplicates_transitions_dir() {
    let profiles = ProfileSet::all();
    let epoch0 = genesis_epoch(profiles.clone());
    let frame = build_frame(&mut RecordingFloorFs::new(), &profiles, 1, 0);
    let note = signed_note(
        frame.head.tree_size,
        &frame.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict = strict_items(&frame, &note, &[1, 2, 3], 0);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();

    let mut fs = RecordingFloorFs::new();
    let paths = v2_paths();
    let mut publisher =
        WitnessQuorumPublisherV2::new(&mut fs, paths.clone(), v2_pins(profiles)).expect("pub");
    publisher.initialize_genesis(&epoch0).expect("genesis");
    let WitnessQuorumV2Outcome::Published(report) = publisher
        .publish_signed_note(
            &epoch0,
            WitnessQuorumInput {
                head: &frame.head,
                anchor_payload: &frame.anchor,
                dependent_payload: &frame.dependent,
                signed_note: &note,
                strict_items: &strict_refs,
            },
            verifiers(),
        )
        .expect("epoch0 publish")
    else {
        panic!("expected published");
    };
    let receipt0 = report.receipt.bytes;
    let (epoch1, package1) = transition_for(
        &epoch0,
        1,
        policy(40, 7),
        policy(41, 8),
        &frame.head,
        &receipt0,
    );

    publisher.storage_mut().reset_counters();
    let cutover = publisher
        .activate_successor(&epoch1, &package1, &receipt0)
        .expect("fresh cutover");
    assert!(!cutover.inert);
    assert_eq!(cutover.epoch, 1);

    let fs = publisher.storage_mut();
    let package_path = paths.transition_package_path(1).expect("package");
    let predecessor_path = paths.transition_predecessor_path(1).expect("predecessor");
    let receipt_path = paths
        .receipt_path(1, frame.head.tree_size)
        .expect("receipt1");

    assert!(fs.create_single_calls.is_empty());
    assert_eq!(fs.create_batch_calls.len(), 1);
    assert_eq!(
        fs.create_batch_calls[0],
        vec![
            package_path.clone(),
            predecessor_path.clone(),
            receipt_path.clone()
        ]
    );
    assert_eq!(fs.sync_dirs_calls.len(), 1);
    assert_eq!(package_path.parent(), predecessor_path.parent());
    assert_eq!(fs.sync_dirs_calls[0].len(), 2);
    let expected_dirs: BTreeSet<StoragePath> = [package_path.parent(), receipt_path.parent()]
        .into_iter()
        .collect();
    let actual_dirs: BTreeSet<StoragePath> = fs.sync_dirs_calls[0].iter().cloned().collect();
    assert_eq!(actual_dirs, expected_dirs);

    for p in [&package_path, &predecessor_path, &receipt_path] {
        assert!(
            !fs.read_bounded_calls.contains(p),
            "unexpected readback for freshly created cutover artifact {p:?}"
        );
    }
}

#[test]
fn retry_reads_back_only_already_exists_paths_and_halts_on_conflict() {
    let profiles = ProfileSet::all();
    let epoch0 = genesis_epoch(profiles.clone());
    let frame = build_frame(&mut RecordingFloorFs::new(), &profiles, 1, 0);
    let note = signed_note(
        frame.head.tree_size,
        &frame.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict = strict_items(&frame, &note, &[1, 2, 3], 0);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();

    let mut fs = RecordingFloorFs::new();
    let paths = v2_paths();
    let note_path = paths.note_path(0, frame.head.tree_size).expect("note");
    let intent_path = paths.intent_path(0, frame.head.tree_size).expect("intent");
    let strict_path = paths.strict_path(0, frame.head.tree_size).expect("strict");
    let receipt_path = paths
        .receipt_path(0, frame.head.tree_size)
        .expect("receipt");
    fs.insert_raw(note_path.clone(), note.clone());

    let mut publisher =
        WitnessQuorumPublisherV2::new(&mut fs, paths.clone(), v2_pins(profiles.clone()))
            .expect("pub");
    publisher.initialize_genesis(&epoch0).expect("genesis");
    publisher.storage_mut().reset_counters();

    let outcome = publisher
        .publish_signed_note(
            &epoch0,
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
    assert!(matches!(outcome, WitnessQuorumV2Outcome::Published(_)));

    let fs = publisher.storage_mut();
    assert!(fs.read_bounded_calls.contains(&note_path));
    assert!(!fs.read_bounded_calls.contains(&intent_path));
    assert!(!fs.read_bounded_calls.contains(&strict_path));
    assert!(!fs.read_bounded_calls.contains(&receipt_path));

    let mut conflict_fs = RecordingFloorFs::new();
    let mut bad_note = note.clone();
    bad_note[0] ^= 0xff;
    conflict_fs.insert_raw(note_path, bad_note);
    let mut conflict_pub =
        WitnessQuorumPublisherV2::new(&mut conflict_fs, paths, v2_pins(profiles)).expect("pub");
    conflict_pub.initialize_genesis(&epoch0).expect("genesis");
    let err = conflict_pub
        .publish_signed_note(
            &epoch0,
            WitnessQuorumInput {
                head: &frame.head,
                anchor_payload: &frame.anchor,
                dependent_payload: &frame.dependent,
                signed_note: &note,
                strict_items: &strict_refs,
            },
            verifiers(),
        )
        .expect_err("mismatched pre-existing artifact must halt");
    assert!(matches!(err, WitnessQuorumV2Error::ForkHaltEvidence));
}

#[test]
fn cutover_retry_reads_back_only_already_exists_and_halts_on_conflict() {
    let profiles = ProfileSet::all();
    let epoch0 = genesis_epoch(profiles.clone());
    let frame = build_frame(&mut RecordingFloorFs::new(), &profiles, 1, 0);
    let note = signed_note(
        frame.head.tree_size,
        &frame.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict = strict_items(&frame, &note, &[1, 2, 3], 0);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();

    let mut fs = RecordingFloorFs::new();
    let paths = v2_paths();
    let mut publisher =
        WitnessQuorumPublisherV2::new(&mut fs, paths.clone(), v2_pins(profiles.clone()))
            .expect("pub");
    publisher.initialize_genesis(&epoch0).expect("genesis");
    let WitnessQuorumV2Outcome::Published(report) = publisher
        .publish_signed_note(
            &epoch0,
            WitnessQuorumInput {
                head: &frame.head,
                anchor_payload: &frame.anchor,
                dependent_payload: &frame.dependent,
                signed_note: &note,
                strict_items: &strict_refs,
            },
            verifiers(),
        )
        .expect("epoch0 publish")
    else {
        panic!("expected published");
    };
    let receipt0 = report.receipt.bytes;
    let (epoch1, package1) = transition_for(
        &epoch0,
        1,
        policy(40, 7),
        policy(41, 8),
        &frame.head,
        &receipt0,
    );

    let package_path = paths.transition_package_path(1).expect("package");
    let predecessor_path = paths.transition_predecessor_path(1).expect("predecessor");
    let receipt_path = paths
        .receipt_path(1, frame.head.tree_size)
        .expect("receipt1");

    // Pre-populate ONLY package_path with identical bytes -> retry reads back only package_path.
    publisher
        .storage_mut()
        .insert_raw(package_path.clone(), package1.clone());
    publisher.storage_mut().reset_counters();
    let report = publisher
        .activate_successor(&epoch1, &package1, &receipt0)
        .expect("retry with identical package succeeds");
    assert!(!report.inert);
    let fs = publisher.storage_mut();
    assert!(fs.read_bounded_calls.contains(&package_path));
    assert!(!fs.read_bounded_calls.contains(&predecessor_path));
    assert!(!fs.read_bounded_calls.contains(&receipt_path));

    // Separate store with conflicting package_path bytes -> ForkHaltEvidence.
    let mut conflict_fs = RecordingFloorFs::new();
    let mut conflict_pub =
        WitnessQuorumPublisherV2::new(&mut conflict_fs, paths, v2_pins(profiles)).expect("pub");
    conflict_pub.initialize_genesis(&epoch0).expect("genesis");
    conflict_pub
        .publish_signed_note(
            &epoch0,
            WitnessQuorumInput {
                head: &frame.head,
                anchor_payload: &frame.anchor,
                dependent_payload: &frame.dependent,
                signed_note: &note,
                strict_items: &strict_refs,
            },
            verifiers(),
        )
        .expect("epoch0 publish");
    let mut bad_package = package1.clone();
    bad_package[0] ^= 0xff;
    conflict_pub
        .storage_mut()
        .insert_raw(package_path, bad_package);
    let err = conflict_pub
        .activate_successor(&epoch1, &package1, &receipt0)
        .expect_err("conflicting transition package must halt");
    assert!(matches!(err, WitnessQuorumV2Error::ForkHaltEvidence));
}

#[test]
fn truncated_batch_outcomes_fail_closed_with_protocol_violation() {
    let profiles = ProfileSet::all();
    let epoch0 = genesis_epoch(profiles.clone());
    let frame = build_frame(&mut RecordingFloorFs::new(), &profiles, 1, 0);
    let note = signed_note(
        frame.head.tree_size,
        &frame.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict = strict_items(&frame, &note, &[1, 2, 3], 0);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();

    let mut fs = RecordingFloorFs::new();
    let mut publisher =
        WitnessQuorumPublisherV2::new(&mut fs, v2_paths(), v2_pins(profiles)).expect("pub");
    publisher.initialize_genesis(&epoch0).expect("genesis");
    publisher.storage_mut().truncate_outcomes = true;

    let err = publisher
        .publish_signed_note(
            &epoch0,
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
        WitnessQuorumV2Error::Storage(StorageFailure::Backend(ref backend))
            if backend.kind() == BackendErrorKind::ProtocolViolation
    ));
}
