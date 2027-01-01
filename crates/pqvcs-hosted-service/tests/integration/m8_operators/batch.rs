//! Regression tests for batched 4-operator component persistence and steady-state caching.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::{
    CreateExclusiveOutcome, FenceToken, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath,
};
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;

#[cfg(feature = "postgres")]
use super::hosted_scope;
use super::{
    genesis_epoch, independent_bindings, operated_batch, operator_component_paths, publish_frame,
    v2_paths, v2_pins, verifiers, Notes, OperatorExchangeError, SimFs, WitnessPublicationArtifacts,
    WitnessQuorumV2Outcome, WitnessRotationService,
};

#[derive(Default)]
struct OpCounts {
    create_single_calls: Vec<StoragePath>,
    create_batch_calls: Vec<Vec<StoragePath>>,
    sync_dir_calls: Vec<StoragePath>,
    sync_dirs_calls: Vec<Vec<StoragePath>>,
    read_at_calls: Vec<StoragePath>,
    object_metadata_calls: Vec<StoragePath>,
    publish_calls: Vec<StoragePath>,
    bytes_read: usize,
}

impl OpCounts {
    fn reset(&mut self) {
        self.create_single_calls.clear();
        self.create_batch_calls.clear();
        self.sync_dir_calls.clear();
        self.sync_dirs_calls.clear();
        self.read_at_calls.clear();
        self.object_metadata_calls.clear();
        self.publish_calls.clear();
        self.bytes_read = 0;
    }

    fn total_ops(&self) -> usize {
        self.create_single_calls.len()
            + self.create_batch_calls.len()
            + self.sync_dir_calls.len()
            + self.sync_dirs_calls.len()
            + self.read_at_calls.len()
            + self.object_metadata_calls.len()
            + self.publish_calls.len()
    }
}

#[derive(Clone)]
struct RecordingSimFs {
    inner: Rc<RefCell<SimFs>>,
    counts: Rc<RefCell<OpCounts>>,
}

impl RecordingSimFs {
    fn new() -> Self {
        Self {
            inner: Rc::new(RefCell::new(SimFs::new())),
            counts: Rc::new(RefCell::new(OpCounts::default())),
        }
    }

    fn reset_counts(&self) {
        self.counts.borrow_mut().reset();
    }
}

impl StorageFs for RecordingSimFs {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.counts.borrow_mut().read_at_calls.push(path.clone());
        let read = self.inner.borrow_mut().read_at(path, offset, buf)?;
        self.counts.borrow_mut().bytes_read += read;
        Ok(read)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.borrow_mut().stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.counts
            .borrow_mut()
            .create_single_calls
            .push(path.clone());
        self.inner.borrow_mut().create_exclusive(path, bytes)
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        let paths: Vec<StoragePath> = items.iter().map(|(p, _)| (*p).clone()).collect();
        self.counts.borrow_mut().create_batch_calls.push(paths);
        self.inner.borrow_mut().create_exclusive_batch(items)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.counts.borrow_mut().publish_calls.push(path.clone());
        self.inner.borrow_mut().publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.counts.borrow_mut().sync_dir_calls.push(path.clone());
        self.inner.borrow_mut().sync_dir(path)
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        let dirs: Vec<StoragePath> = paths.iter().map(|p| (*p).clone()).collect();
        self.counts.borrow_mut().sync_dirs_calls.push(dirs);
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

impl FloorStorageFs for RecordingSimFs {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.counts
            .borrow_mut()
            .object_metadata_calls
            .push(path.clone());
        self.inner.borrow().object_metadata(path)
    }
}

#[test]
fn m8_operators_4_operator_publish_batches_components_and_detects_already_exists_conflict() {
    let mut pair_fs = SimFs::new();
    let epoch0 = genesis_epoch();
    let frame1 = publish_frame(&mut pair_fs, 1, 0);
    let frame2 = publish_frame(&mut pair_fs, 2, 2);

    let batch1 = operated_batch(&frame1, &epoch0, &[1, 2, 3, 4]);
    let artifacts1 = WitnessPublicationArtifacts {
        head: frame1.head.clone(),
        anchor_payload: frame1.anchor.clone(),
        dependent_payload: frame1.dependent.clone(),
        exchange: batch1.clone(),
    };
    let batch2 = operated_batch(&frame2, &epoch0, &[1, 2, 3, 4]);
    let artifacts2 = WitnessPublicationArtifacts {
        head: frame2.head.clone(),
        anchor_payload: frame2.anchor.clone(),
        dependent_payload: frame2.dependent.clone(),
        exchange: batch2.clone(),
    };

    let fs = RecordingSimFs::new();
    let component_paths = operator_component_paths();
    let mut service = WitnessRotationService::new(
        fs.clone(),
        v2_paths(),
        v2_pins(),
        independent_bindings(),
        component_paths.clone(),
    )
    .expect("rotation service");
    service.initialize_genesis(&epoch0).expect("genesis");

    // First (cold) publication with 4 operators.
    fs.reset_counts();
    let notes = Notes;
    let out1 = service
        .publish_with_operators(&epoch0, &artifacts1, verifiers(&notes))
        .expect("cold 4-operator publish");
    assert!(matches!(out1, WitnessQuorumV2Outcome::Published(_)));

    let expected_comp_paths1: Vec<StoragePath> = [1u8, 2, 3, 4]
        .into_iter()
        .map(|op| {
            component_paths
                .component_path(0, frame1.head.tree_size, [op; 16])
                .expect("component path")
        })
        .collect();
    {
        let counts = fs.counts.borrow();
        assert!(counts.create_single_calls.is_empty());
        assert_eq!(counts.create_batch_calls[0], expected_comp_paths1);
        assert_eq!(
            counts.sync_dirs_calls[0],
            vec![expected_comp_paths1[0].parent()]
        );
        for path in &expected_comp_paths1 {
            assert!(
                !counts.read_at_calls.contains(path),
                "fresh operator component must not be read back: {path:?}"
            );
        }
    }

    // Second (warm steady-state) publication with 4 operators.
    fs.reset_counts();
    let out2 = service
        .publish_with_operators(&epoch0, &artifacts2, verifiers(&notes))
        .expect("warm 4-operator publish");
    assert!(matches!(out2, WitnessQuorumV2Outcome::Published(_)));

    let expected_comp_paths2: Vec<StoragePath> = [1u8, 2, 3, 4]
        .into_iter()
        .map(|op| {
            component_paths
                .component_path(0, frame2.head.tree_size, [op; 16])
                .expect("component path")
        })
        .collect();
    {
        let counts = fs.counts.borrow();
        assert!(counts.create_single_calls.is_empty());
        // Batch 0 = 4 operator components, Batch 1 = Phase 1 intent, Batch 2 = Phase 2 artifacts.
        assert_eq!(counts.create_batch_calls.len(), 3);
        assert_eq!(counts.create_batch_calls[0], expected_comp_paths2);
        assert_eq!(counts.sync_dirs_calls.len(), 3);
        assert_eq!(
            counts.sync_dirs_calls[0],
            vec![expected_comp_paths2[0].parent()]
        );
        assert!(
            counts.read_at_calls.is_empty(),
            "warm publish must execute 0 read_at calls, saw {:?}",
            counts.read_at_calls
        );
        assert_eq!(counts.bytes_read, 0);
        assert_eq!(
            counts.object_metadata_calls,
            vec![v2_paths().global_floor().clone()]
        );
        assert_eq!(counts.publish_calls.len(), 2);
        assert_eq!(counts.sync_dir_calls.len(), 2);
        assert_eq!(counts.total_ops(), 11);
    }

    // Pre-existing identical operator component on AlreadyExists: reads back only that path and succeeds.
    let frame3 = publish_frame(&mut pair_fs, 3, 4);
    let batch3 = operated_batch(&frame3, &epoch0, &[1, 2, 3, 4]);
    let artifacts3 = WitnessPublicationArtifacts {
        head: frame3.head.clone(),
        anchor_payload: frame3.anchor.clone(),
        dependent_payload: frame3.dependent.clone(),
        exchange: batch3.clone(),
    };
    let comp1_path = component_paths
        .component_path(0, frame3.head.tree_size, [1; 16])
        .expect("comp1 path");
    let comp1_bytes = batch3.components[0].encode_vec().expect("encode comp1");
    fs.inner
        .borrow_mut()
        .create_exclusive(&comp1_path, &comp1_bytes)
        .expect("pre-populate identical comp1");

    fs.reset_counts();
    let out3 = service
        .publish_with_operators(&epoch0, &artifacts3, verifiers(&notes))
        .expect("AlreadyExists with identical bytes must succeed");
    assert!(matches!(out3, WitnessQuorumV2Outcome::Published(_)));
    {
        let counts = fs.counts.borrow();
        let read_set: BTreeSet<&StoragePath> = counts.read_at_calls.iter().collect();
        assert!(read_set.contains(&comp1_path));
        for op in [2u8, 3, 4] {
            let other = component_paths
                .component_path(0, frame3.head.tree_size, [op; 16])
                .expect("other path");
            assert!(!read_set.contains(&other));
        }
    }

    // Pre-existing conflicting operator component (flipped byte) -> ComponentConflict.
    let frame4 = publish_frame(&mut pair_fs, 4, 6);
    let batch4 = operated_batch(&frame4, &epoch0, &[1, 2, 3, 4]);
    let artifacts4 = WitnessPublicationArtifacts {
        head: frame4.head.clone(),
        anchor_payload: frame4.anchor.clone(),
        dependent_payload: frame4.dependent.clone(),
        exchange: batch4.clone(),
    };
    let comp2_path = component_paths
        .component_path(0, frame4.head.tree_size, [2; 16])
        .expect("comp2 path");
    let mut bad_bytes = batch4.components[1].encode_vec().expect("encode comp2");
    bad_bytes[0] ^= 0xff;
    fs.inner
        .borrow_mut()
        .create_exclusive(&comp2_path, &bad_bytes)
        .expect("pre-populate conflicting comp2");

    let err = service
        .publish_with_operators(&epoch0, &artifacts4, verifiers(&notes))
        .expect_err("conflicting pre-existing component bytes must fail");
    assert_eq!(
        err,
        OperatorExchangeError::ComponentConflict("storedComponent")
    );
}

#[test]
fn m8_operators_50_consecutive_4_operator_publishes_recording_benchmark() {
    let mut pair_fs = SimFs::new();
    let epoch0 = genesis_epoch();
    let notes = Notes;
    let fs = RecordingSimFs::new();
    let mut service = WitnessRotationService::new(
        fs.clone(),
        v2_paths(),
        v2_pins(),
        independent_bindings(),
        operator_component_paths(),
    )
    .expect("rotation service");
    service.initialize_genesis(&epoch0).expect("genesis");

    let mut total_ops = 0usize;
    let mut total_bytes_read = 0usize;
    let mut warm_ops = 0usize;
    let mut warm_bytes_read = 0usize;

    for i in 1u64..=50 {
        let frame = publish_frame(&mut pair_fs, i, (i - 1) * 2);
        let batch = operated_batch(&frame, &epoch0, &[1, 2, 3, 4]);
        let artifacts = WitnessPublicationArtifacts {
            head: frame.head,
            anchor_payload: frame.anchor,
            dependent_payload: frame.dependent,
            exchange: batch,
        };
        fs.reset_counts();
        let outcome = service
            .publish_with_operators(&epoch0, &artifacts, verifiers(&notes))
            .expect("publish");
        assert!(matches!(outcome, WitnessQuorumV2Outcome::Published(_)));

        let counts = fs.counts.borrow();
        let ops = counts.total_ops();
        let bytes = counts.bytes_read;
        total_ops += ops;
        total_bytes_read += bytes;
        if i >= 2 {
            assert_eq!(ops, 11, "warm publish #{i} must execute 11 storage ops");
            assert_eq!(bytes, 0, "warm publish #{i} must read 0 bytes");
            warm_ops += ops;
            warm_bytes_read += bytes;
        }
    }

    assert_eq!(warm_ops, 49 * 11);
    assert_eq!(warm_bytes_read, 0);
    println!(
        "RECORDING_BENCH_50: total_ops={total_ops} total_bytes_read={total_bytes_read} warm_ops_per_publish={} warm_bytes_read={warm_bytes_read}",
        warm_ops / 49
    );
}

#[cfg(feature = "postgres")]
#[test]
#[ignore = "requires disposable live PostgreSQL via PQVCS_BENCH_PG_URL and PQVCS_BENCH_PG_CERT"]
fn m8_operators_50_consecutive_4_operator_publishes_live_pg_benchmark() {
    let url = std::env::var("PQVCS_BENCH_PG_URL").expect("PQVCS_BENCH_PG_URL");
    let cert_path = std::env::var("PQVCS_BENCH_PG_CERT").expect("PQVCS_BENCH_PG_CERT");
    let cert_pem = std::fs::read(&cert_path).expect("read pg cert");
    let config = pqvcs_hosted_store::StoreConfig::new(url)
        .expect("store config")
        .with_root_certificate_pem(cert_pem);
    let store = pqvcs_hosted_store::PgHostedStore::new(config, hosted_scope()).expect("pg store");
    store.install_schema().expect("install schema");

    let mut pair_fs = SimFs::new();
    let epoch0 = genesis_epoch();
    let notes = Notes;
    let mut service = WitnessRotationService::new(
        store,
        v2_paths(),
        v2_pins(),
        independent_bindings(),
        operator_component_paths(),
    )
    .expect("rotation service");
    service.initialize_genesis(&epoch0).expect("genesis");

    // Pre-generate all 50 frames and exchanges so timing measures publish_with_operators only.
    let mut all_artifacts = Vec::with_capacity(50);
    for i in 1u64..=50 {
        let frame = publish_frame(&mut pair_fs, i, (i - 1) * 2);
        let batch = operated_batch(&frame, &epoch0, &[1, 2, 3, 4]);
        all_artifacts.push(WitnessPublicationArtifacts {
            head: frame.head,
            anchor_payload: frame.anchor,
            dependent_payload: frame.dependent,
            exchange: batch,
        });
    }

    let mut latencies_us = Vec::with_capacity(50);
    let total_start = std::time::Instant::now();
    for artifacts in &all_artifacts {
        let start = std::time::Instant::now();
        let outcome = service
            .publish_with_operators(&epoch0, artifacts, verifiers(&notes))
            .expect("live pg publish");
        assert!(matches!(outcome, WitnessQuorumV2Outcome::Published(_)));
        latencies_us.push(start.elapsed().as_micros());
    }
    let total_elapsed = total_start.elapsed();
    latencies_us.sort_unstable();
    let p50_ms = latencies_us[latencies_us.len() / 2] as f64 / 1000.0;
    let p95_idx = ((latencies_us.len() * 95) / 100).min(latencies_us.len() - 1);
    let p95_ms = latencies_us[p95_idx] as f64 / 1000.0;
    let throughput = 50.0 / total_elapsed.as_secs_f64();
    println!(
        "PG_BENCH_50: total_ms={:.2} p50_ms={:.2} p95_ms={:.2} throughput_pubs_per_sec={:.2}",
        total_elapsed.as_secs_f64() * 1000.0,
        p50_ms,
        p95_ms,
        throughput
    );
}
