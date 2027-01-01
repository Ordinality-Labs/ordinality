use std::cell::RefCell;
use std::rc::Rc;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::storage::{
    BoundedReadError, CreateExclusiveOutcome, FenceToken, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath,
};
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;
use pqvcs_server_proofs_witness::witness_quorum::WitnessQuorumInput;
use pqvcs_server_proofs_witness::witness_quorum_v2::{
    WitnessQuorumPublisherV2, WitnessQuorumV2Error, WitnessQuorumV2Outcome,
};

use super::support::{
    build_frame, genesis_epoch, signed_note, strict_items, v2_paths, v2_pins, verifiers, Op,
    RecordingFloorFs,
};

#[derive(Clone)]
struct SharedRecordingFloorFs {
    inner: Rc<RefCell<RecordingFloorFs>>,
    object_metadata_calls: Rc<RefCell<Vec<StoragePath>>>,
    publish_calls: Rc<RefCell<Vec<StoragePath>>>,
}

impl SharedRecordingFloorFs {
    fn new() -> Self {
        Self {
            inner: Rc::new(RefCell::new(RecordingFloorFs::new())),
            object_metadata_calls: Rc::new(RefCell::new(Vec::new())),
            publish_calls: Rc::new(RefCell::new(Vec::new())),
        }
    }

    fn reset_counters(&self) {
        self.inner.borrow_mut().reset_counters();
        self.object_metadata_calls.borrow_mut().clear();
        self.publish_calls.borrow_mut().clear();
    }
}

impl StorageFs for SharedRecordingFloorFs {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.inner.borrow_mut().read_at(path, offset, buf)
    }

    fn read_object_bounded(
        &mut self,
        path: &StoragePath,
        start_offset: u64,
        max_bytes: usize,
        stop_at_limit: bool,
    ) -> Result<Vec<u8>, BoundedReadError> {
        self.inner
            .borrow_mut()
            .read_object_bounded(path, start_offset, max_bytes, stop_at_limit)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.borrow_mut().stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.borrow_mut().create_exclusive(path, bytes)
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        self.inner.borrow_mut().create_exclusive_batch(items)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.publish_calls.borrow_mut().push(path.clone());
        self.inner.borrow_mut().publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.borrow_mut().sync_dir(path)
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        self.inner.borrow_mut().sync_dirs(paths)
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        self.inner.borrow_mut().list_prefix(prefix, max_entries)
    }
}

impl FloorStorageFs for SharedRecordingFloorFs {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.object_metadata_calls.borrow_mut().push(path.clone());
        self.inner.borrow().object_metadata(path)
    }
}

#[test]
fn steady_state_second_publish_uses_cache_and_preserves_two_phase_barrier() {
    let profiles = ProfileSet::all();
    let epoch0 = genesis_epoch(profiles.clone());
    let mut pair_fs = RecordingFloorFs::new();
    let frame1 = build_frame(&mut pair_fs, &profiles, 1, 0);
    let note1 = signed_note(
        frame1.head.tree_size,
        &frame1.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict1 = strict_items(&frame1, &note1, &[1, 2, 3], 0);
    let strict1_refs: Vec<&[u8]> = strict1.iter().map(Vec::as_slice).collect();

    let frame2 = build_frame(&mut pair_fs, &profiles, 2, 2);
    let note2 = signed_note(
        frame2.head.tree_size,
        &frame2.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict2 = strict_items(&frame2, &note2, &[1, 2, 3], 0);
    let strict2_refs: Vec<&[u8]> = strict2.iter().map(Vec::as_slice).collect();

    let fs = SharedRecordingFloorFs::new();
    let paths = v2_paths();
    let mut publisher =
        WitnessQuorumPublisherV2::new(fs.clone(), paths.clone(), v2_pins(profiles)).expect("pub");
    publisher.initialize_genesis(&epoch0).expect("genesis");

    let out1 = publisher
        .publish_signed_note(
            &epoch0,
            WitnessQuorumInput {
                head: &frame1.head,
                anchor_payload: &frame1.anchor,
                dependent_payload: &frame1.dependent,
                signed_note: &note1,
                strict_items: &strict1_refs,
            },
            verifiers(),
        )
        .expect("first publish");
    assert!(matches!(out1, WitnessQuorumV2Outcome::Published(_)));

    // Reset counters without calling storage_mut() so the steady-state cache stays warm.
    fs.reset_counters();

    let out2 = publisher
        .publish_signed_note(
            &epoch0,
            WitnessQuorumInput {
                head: &frame2.head,
                anchor_payload: &frame2.anchor,
                dependent_payload: &frame2.dependent,
                signed_note: &note2,
                strict_items: &strict2_refs,
            },
            verifiers(),
        )
        .expect("second publish");
    assert!(matches!(out2, WitnessQuorumV2Outcome::Published(_)));

    let epoch_state_path = paths.epoch_state_path(0).expect("epoch state");
    let prior_receipt_path = paths
        .receipt_path(0, frame1.head.tree_size)
        .expect("prior receipt");
    let intent_path = paths.intent_path(0, frame2.head.tree_size).expect("intent");

    let inner = fs.inner.borrow();
    assert!(
        !inner.read_bounded_calls.contains(paths.global_floor()),
        "second publish must execute 0 read_global_floor calls"
    );
    assert!(
        !inner.read_bounded_calls.contains(&epoch_state_path),
        "second publish must execute 0 epoch_state_path reads"
    );
    assert!(
        !inner.read_bounded_calls.contains(&prior_receipt_path),
        "second publish must execute 0 receipt_path reads"
    );
    assert!(
        inner.read_bounded_calls.is_empty(),
        "second publish must execute 0 bounded reads overall, saw {:?}",
        inner.read_bounded_calls
    );
    let meta_calls = fs.object_metadata_calls.borrow();
    assert_eq!(
        meta_calls.as_slice(),
        &[paths.global_floor().clone()],
        "second publish must execute 0 epoch_state_path object_metadata lookups"
    );

    // Phase 1 intent create + sync must still precede Phase 2 artifact batch + sync.
    let immutable_ops: Vec<&Op> = inner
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
}

#[test]
fn cache_invalidates_on_storage_mut_and_external_global_floor_update() {
    let profiles = ProfileSet::all();
    let epoch0 = genesis_epoch(profiles.clone());
    let mut pair_fs = RecordingFloorFs::new();
    let frame1 = build_frame(&mut pair_fs, &profiles, 1, 0);
    let note1 = signed_note(
        frame1.head.tree_size,
        &frame1.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict1 = strict_items(&frame1, &note1, &[1, 2, 3], 0);
    let strict1_refs: Vec<&[u8]> = strict1.iter().map(Vec::as_slice).collect();

    let frame2 = build_frame(&mut pair_fs, &profiles, 2, 2);
    let note2 = signed_note(
        frame2.head.tree_size,
        &frame2.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict2 = strict_items(&frame2, &note2, &[1, 2, 3], 0);
    let strict2_refs: Vec<&[u8]> = strict2.iter().map(Vec::as_slice).collect();

    let frame3 = build_frame(&mut pair_fs, &profiles, 3, 4);
    let note3 = signed_note(
        frame3.head.tree_size,
        &frame3.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict3 = strict_items(&frame3, &note3, &[1, 2, 3], 0);
    let strict3_refs: Vec<&[u8]> = strict3.iter().map(Vec::as_slice).collect();

    let fs = SharedRecordingFloorFs::new();
    let paths = v2_paths();
    let mut pub1 =
        WitnessQuorumPublisherV2::new(fs.clone(), paths.clone(), v2_pins(profiles.clone()))
            .expect("pub1");
    pub1.initialize_genesis(&epoch0).expect("genesis");
    pub1.publish_signed_note(
        &epoch0,
        WitnessQuorumInput {
            head: &frame1.head,
            anchor_payload: &frame1.anchor,
            dependent_payload: &frame1.dependent,
            signed_note: &note1,
            strict_items: &strict1_refs,
        },
        verifiers(),
    )
    .expect("publish 1");

    // (a) Calling storage_mut() must invalidate the cache and force a full cold-path read.
    let _ = pub1.storage_mut();
    fs.reset_counters();
    pub1.publish_signed_note(
        &epoch0,
        WitnessQuorumInput {
            head: &frame2.head,
            anchor_payload: &frame2.anchor,
            dependent_payload: &frame2.dependent,
            signed_note: &note2,
            strict_items: &strict2_refs,
        },
        verifiers(),
    )
    .expect("publish 2 after storage_mut");

    let epoch_state_path = paths.epoch_state_path(0).expect("epoch state");
    let receipt1_path = paths
        .receipt_path(0, frame1.head.tree_size)
        .expect("receipt1");
    {
        let inner = fs.inner.borrow();
        assert!(inner.read_bounded_calls.contains(paths.global_floor()));
        assert!(inner.read_bounded_calls.contains(&epoch_state_path));
        assert!(inner.read_bounded_calls.contains(&receipt1_path));
        assert!(fs
            .object_metadata_calls
            .borrow()
            .contains(&epoch_state_path));
    }

    // (b) An external writer advancing global_floor must force pub1 onto the cold path.
    let mut external_pub =
        WitnessQuorumPublisherV2::new(fs.clone(), paths.clone(), v2_pins(profiles.clone()))
            .expect("external pub");
    external_pub
        .publish_signed_note(
            &epoch0,
            WitnessQuorumInput {
                head: &frame3.head,
                anchor_payload: &frame3.anchor,
                dependent_payload: &frame3.dependent,
                signed_note: &note3,
                strict_items: &strict3_refs,
            },
            verifiers(),
        )
        .expect("external publish 3");

    let frame4 = build_frame(&mut pair_fs, &profiles, 4, 6);
    let note4 = signed_note(
        frame4.head.tree_size,
        &frame4.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict4 = strict_items(&frame4, &note4, &[1, 2, 3], 0);
    let strict4_refs: Vec<&[u8]> = strict4.iter().map(Vec::as_slice).collect();

    fs.reset_counters();
    pub1.publish_signed_note(
        &epoch0,
        WitnessQuorumInput {
            head: &frame4.head,
            anchor_payload: &frame4.anchor,
            dependent_payload: &frame4.dependent,
            signed_note: &note4,
            strict_items: &strict4_refs,
        },
        verifiers(),
    )
    .expect("pub1 publish 4 after external floor update");

    let receipt3_path = paths
        .receipt_path(0, frame3.head.tree_size)
        .expect("receipt3");
    let inner = fs.inner.borrow();
    assert!(inner.read_bounded_calls.contains(paths.global_floor()));
    assert!(inner.read_bounded_calls.contains(&epoch_state_path));
    assert!(inner.read_bounded_calls.contains(&receipt3_path));
    assert!(fs
        .object_metadata_calls
        .borrow()
        .contains(&epoch_state_path));
}

#[test]
fn put_disjoint_immutable_batch_rejects_overlap_and_preserves_cache_on_disjoint_writes() {
    let profiles = ProfileSet::all();
    let epoch0 = genesis_epoch(profiles.clone());
    let mut pair_fs = RecordingFloorFs::new();
    let frame1 = build_frame(&mut pair_fs, &profiles, 1, 0);
    let note1 = signed_note(
        frame1.head.tree_size,
        &frame1.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict1 = strict_items(&frame1, &note1, &[1, 2, 3], 0);
    let strict1_refs: Vec<&[u8]> = strict1.iter().map(Vec::as_slice).collect();

    let frame2 = build_frame(&mut pair_fs, &profiles, 2, 2);
    let note2 = signed_note(
        frame2.head.tree_size,
        &frame2.head.tree_root,
        &["pub", "op1a", "op1b", "op2a", "op2b", "op3a", "op3b"],
    );
    let strict2 = strict_items(&frame2, &note2, &[1, 2, 3], 0);
    let strict2_refs: Vec<&[u8]> = strict2.iter().map(Vec::as_slice).collect();

    let fs = SharedRecordingFloorFs::new();
    let paths = v2_paths();
    let mut publisher =
        WitnessQuorumPublisherV2::new(fs.clone(), paths.clone(), v2_pins(profiles)).expect("pub");
    publisher.initialize_genesis(&epoch0).expect("genesis");
    publisher
        .publish_signed_note(
            &epoch0,
            WitnessQuorumInput {
                head: &frame1.head,
                anchor_payload: &frame1.anchor,
                dependent_payload: &frame1.dependent,
                signed_note: &note1,
                strict_items: &strict1_refs,
            },
            verifiers(),
        )
        .expect("publish 1");

    // Disjoint batch must preserve the publisher steady-state cache.
    let disjoint_a = StoragePath::parse(b"operator-components/0/1/op1").expect("disjoint a");
    let disjoint_b = StoragePath::parse(b"operator-components/0/1/op2").expect("disjoint b");
    publisher
        .put_disjoint_immutable_batch(&[(&disjoint_a, b"alpha"), (&disjoint_b, b"beta")])
        .expect("disjoint batch");

    fs.reset_counters();
    publisher
        .publish_signed_note(
            &epoch0,
            WitnessQuorumInput {
                head: &frame2.head,
                anchor_payload: &frame2.anchor,
                dependent_payload: &frame2.dependent,
                signed_note: &note2,
                strict_items: &strict2_refs,
            },
            verifiers(),
        )
        .expect("publish 2 still warm after disjoint batch");
    assert!(
        fs.inner.borrow().read_bounded_calls.is_empty(),
        "disjoint batch must not invalidate the steady-state cache"
    );

    // Overlapping path must be refused.
    let overlapping = paths.global_floor().clone();
    let err = publisher
        .put_disjoint_immutable_batch(&[(&overlapping, b"tamper")])
        .expect_err("overlapping path must be rejected");
    assert_eq!(err, WitnessQuorumV2Error::InvalidConfig("paths"));
}
