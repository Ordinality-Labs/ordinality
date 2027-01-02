use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use pqvcs_server_admission::group_install::{
    GroupInstallError, GroupInstallInput, GroupInstallOutcome, GroupInstaller, JournalRootVerifier,
    MerkleFrontier, Rfc9162FrontierVerifier,
};
use pqvcs_server_foundation::storage::{
    BoundedStorageFs, PublishMode, StorageBounds, StorageFs, StoragePath,
};
use pqvcs_server_governance::earliest_error::MAX_NATIVE_FRAME_BODY_BYTES;
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::group_boundary::{Descriptor, StorageRole, Tuple};
use pqvcs_server_ops::log_bootstrap::header_bytes;
use pqvcs_server_sim::SimFs;

use pqvcs_server_sim_test_support::delivery::{bootstrap_fs, frame, frame_into, paths};

const MAX_FRONTIER_PEAKS: usize = 64;

/// Deterministic non-cryptographic `JournalRootVerifier` backed by `crc32c`, scoped to
/// the 8 MiB read-budget tests so trailing-bytes and benchmark tests keep real SHA-384.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FastCrc32cFrontierVerifier {
    native_hash: NativeHash,
    leaf_count: u64,
    peaks: Vec<Vec<u8>>,
    poisoned: bool,
}

impl FastCrc32cFrontierVerifier {
    const fn new(native_hash: NativeHash) -> Self {
        Self {
            native_hash,
            leaf_count: 0,
            peaks: Vec::new(),
            poisoned: false,
        }
    }

    fn hash_parts(&self, parts: &[&[u8]]) -> Vec<u8> {
        let mut lo = 0u32;
        let mut total_len = 0u64;
        for part in parts {
            lo = crc32c::crc32c_append(lo, part);
            total_len = total_len.saturating_add(part.len() as u64);
        }
        let hi = crc32c::crc32c_append(lo ^ 0xa5a5_5a5a, &total_len.to_be_bytes());
        let mut out = vec![0u8; self.native_hash.width()];
        out[..4].copy_from_slice(&lo.to_be_bytes());
        out[4..8].copy_from_slice(&hi.to_be_bytes());
        out
    }
}

impl JournalRootVerifier for FastCrc32cFrontierVerifier {
    fn reset(&mut self) {
        self.leaf_count = 0;
        self.peaks.clear();
        self.poisoned = false;
    }

    fn restore_frontier(&mut self, frontier: &MerkleFrontier) -> bool {
        let Ok(expected_peaks) = usize::try_from(frontier.leaf_count.count_ones()) else {
            self.poisoned = true;
            return false;
        };
        let width = self.native_hash.width();
        if frontier.peaks.len() != expected_peaks
            || frontier.peaks.len() > MAX_FRONTIER_PEAKS
            || frontier.peaks.iter().any(|peak| peak.len() != width)
        {
            self.poisoned = true;
            return false;
        }
        self.leaf_count = frontier.leaf_count;
        self.peaks = frontier.peaks.clone();
        self.poisoned = false;
        true
    }

    fn snapshot_frontier(&self) -> Option<MerkleFrontier> {
        if self.poisoned {
            return None;
        }
        Some(MerkleFrontier {
            leaf_count: self.leaf_count,
            peaks: self.peaks.clone(),
        })
    }

    fn add_frame(&mut self, position: u64, payload: &[u8]) {
        if self.poisoned || position != self.leaf_count {
            self.poisoned = true;
            return;
        }
        let mut current = self.hash_parts(&[&[0x00], payload]);
        let mut bit = self.leaf_count;
        while bit & 1 == 1 {
            let Some(left) = self.peaks.pop() else {
                self.poisoned = true;
                return;
            };
            current = self.hash_parts(&[&[0x01], &left, &current]);
            bit >>= 1;
        }
        self.peaks.push(current);
        let Some(next_count) = self.leaf_count.checked_add(1) else {
            self.poisoned = true;
            return;
        };
        self.leaf_count = next_count;
    }

    fn root(&self) -> Option<Vec<u8>> {
        if self.poisoned {
            return None;
        }
        if self.peaks.is_empty() {
            return Some(self.hash_parts(&[]));
        }
        let mut iter = self.peaks.iter().rev();
        let mut acc = iter.next()?.clone();
        for left in iter {
            acc = self.hash_parts(&[&[0x01], left, &acc]);
        }
        Some(acc)
    }
}

struct CountingVerifier<V> {
    inner: V,
    frames_hashed: Arc<AtomicU64>,
}

impl<V> CountingVerifier<V> {
    fn new(inner: V, frames_hashed: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            frames_hashed,
        }
    }
}

impl<V: JournalRootVerifier> JournalRootVerifier for CountingVerifier<V> {
    fn reset(&mut self) {
        self.inner.reset();
    }

    fn restore_frontier(&mut self, frontier: &MerkleFrontier) -> bool {
        self.inner.restore_frontier(frontier)
    }

    fn snapshot_frontier(&self) -> Option<MerkleFrontier> {
        self.inner.snapshot_frontier()
    }

    fn add_frame(&mut self, position: u64, payload: &[u8]) {
        self.frames_hashed.fetch_add(1, Ordering::Relaxed);
        self.inner.add_frame(position, payload);
    }

    fn root(&self) -> Option<Vec<u8>> {
        self.inner.root()
    }
}

/// Builds an exact 8 MiB sealed group (8 frames of 1 MiB each) using `tracker` and returns its
/// final Merkle frontier checkpoint alongside the input and frame count.
fn make_8mib_group_input_and_frontier_with<V: JournalRootVerifier>(
    mut tracker: V,
) -> (GroupInstallInput, u64, MerkleFrontier) {
    let frame_count = 8u64;
    let mut frame_bytes = Vec::with_capacity(8 * 1024 * 1024);
    let mut payload = vec![0u8; MAX_NATIVE_FRAME_BODY_BYTES];
    for idx in 0..frame_count {
        payload.fill((idx as u8).wrapping_add(0x21));
        payload[0] = idx as u8;
        tracker.add_frame(idx, &payload);
        frame_into(&mut frame_bytes, &payload);
    }
    assert_eq!(frame_bytes.len(), 8 * 1024 * 1024);
    let old = Tuple {
        count: 0,
        end: header_bytes(StorageRole::A).len() as u64,
        root: vec![0; 48],
    };
    let new = Tuple {
        count: frame_count,
        end: old.end + frame_bytes.len() as u64,
        root: tracker.root().expect("merkle root"),
    };
    let frontier = tracker.snapshot_frontier().expect("merkle frontier");
    let input = GroupInstallInput::new(
        Descriptor {
            old,
            new,
            deny_generation: 1,
        },
        frame_bytes,
        1,
    );
    (input, frame_count, frontier)
}

/// Builds an exact 8 MiB sealed group (8 frames of 1 MiB each) using `tracker`.
fn make_8mib_group_input_with<V: JournalRootVerifier>(tracker: V) -> (GroupInstallInput, u64) {
    let (input, frame_count, _) = make_8mib_group_input_and_frontier_with(tracker);
    (input, frame_count)
}

const NO_INSTALL_BINDING: &[u8] = b"pqvcs/group-install/no-binding/v1\0";

fn install_binding_path_from_descriptor_path(desc_path: &StoragePath) -> StoragePath {
    let mut segments: Vec<&[u8]> = desc_path.segments().collect();
    let root = segments
        .pop()
        .expect("descriptor path has final root segment");
    segments.push(b"install-binding");
    segments.push(root);
    let joined = segments.join(&b'/');
    StoragePath::parse(&joined).expect("valid install-binding path")
}

struct SharedFast8MibFixture {
    input: GroupInstallInput,
    frame_count: u64,
    segment_path: StoragePath,
    metadata_objects: [(StoragePath, Vec<u8>); 3],
}

fn shared_fast_8mib_group_input() -> &'static SharedFast8MibFixture {
    static FIXTURE: OnceLock<SharedFast8MibFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let (input, frame_count, frontier) = make_8mib_group_input_and_frontier_with(
            FastCrc32cFrontierVerifier::new(NativeHash::Sha384),
        );
        let group_paths = paths();
        let descriptor = input.descriptor();
        let segment_path = group_paths.segment_path(descriptor).expect("segment path");
        let frontier_path = group_paths
            .frontier_path(&descriptor.new)
            .expect("frontier path");
        let frontier_bytes = frontier
            .encode(NativeHash::Sha384)
            .expect("encode frontier");
        let desc_path = group_paths
            .descriptor_path(descriptor)
            .expect("descriptor path");
        let desc_bytes = descriptor
            .encode(StorageRole::A, NativeHash::Sha384)
            .expect("encode descriptor");
        let binding_path = install_binding_path_from_descriptor_path(&desc_path);
        let binding_bytes = NO_INSTALL_BINDING.to_vec();
        SharedFast8MibFixture {
            input,
            frame_count,
            segment_path,
            metadata_objects: [
                (frontier_path, frontier_bytes),
                (binding_path, binding_bytes),
                (desc_path, desc_bytes),
            ],
        }
    })
}

#[test]
fn at09_8mib_fresh_install_single_scan_single_readback_and_adapter_sized_chunks() {
    let fixture = shared_fast_8mib_group_input();
    let input = &fixture.input;
    let frame_count = fixture.frame_count;
    let segment_len = input.frame_bytes().len() as u64;
    let frames_hashed = Arc::new(AtomicU64::new(0));
    let mut installer = GroupInstaller::new(
        bootstrap_fs(StorageRole::A),
        paths(),
        StorageRole::A,
        NativeHash::Sha384,
        CountingVerifier::new(
            FastCrc32cFrontierVerifier::new(NativeHash::Sha384),
            Arc::clone(&frames_hashed),
        ),
    );

    let read_bytes_before = installer.storage().bytes_read();
    let read_ops_before = installer.storage().counts().read_at;
    let hashed_before = frames_hashed.load(Ordering::Relaxed);

    let outcome = installer.install(input).expect("fresh 8 MiB install");
    assert!(matches!(outcome, GroupInstallOutcome::Installed(_)));

    let bytes_read = installer.storage().bytes_read() - read_bytes_before;
    let read_ops = installer.storage().counts().read_at - read_ops_before;
    let hashed = frames_hashed.load(Ordering::Relaxed) - hashed_before;

    // Single scan_group_segment pass (not 2x).
    assert_eq!(
        hashed, frame_count,
        "fresh install must scan each frame once, got {hashed} for {frame_count} frames"
    );
    // Exactly one full-segment readback plus small fixed metadata objects (hwm, header, frontier,
    // binding, descriptor). A duplicate readback would exceed 2 * segment_len.
    assert!(
        bytes_read >= segment_len,
        "expected at least one segment readback ({segment_len} bytes), got {bytes_read}"
    );
    assert!(
        bytes_read < segment_len + 64 * 1024,
        "expected single segment readback (~{segment_len} bytes), got {bytes_read}"
    );
    // With default 16 MiB adapter cap, the 8 MiB segment reads in 1 read_at call plus a small
    // fixed number of metadata reads/probes. Hardcoded 8 KiB chunking would issue 1,024+ calls.
    assert!(
        read_ops <= 25,
        "expected adapter-sized read_at count <= 25 for 8 MiB segment, got {read_ops}"
    );
}

#[test]
fn at09_8mib_already_exists_replay_single_scan_single_readback_and_adapter_sized_chunks() {
    let fixture = shared_fast_8mib_group_input();
    let input = &fixture.input;
    let frame_count = fixture.frame_count;
    let segment_len = input.frame_bytes().len() as u64;

    // Seed an already-written segment, frontier, binding, and descriptor (crash before HWM
    // publication) so every install_* helper hits StorageFailure::AlreadyExists on replay.
    let mut fs = bootstrap_fs(StorageRole::A);
    fs.create_exclusive(&fixture.segment_path, input.frame_bytes())
        .expect("seed pre-existing segment");
    for (object_path, bytes) in &fixture.metadata_objects {
        fs.create_exclusive(object_path, bytes)
            .expect("seed pre-existing object");
    }

    let frames_hashed = Arc::new(AtomicU64::new(0));
    let mut installer = GroupInstaller::new(
        fs,
        paths(),
        StorageRole::A,
        NativeHash::Sha384,
        CountingVerifier::new(
            FastCrc32cFrontierVerifier::new(NativeHash::Sha384),
            Arc::clone(&frames_hashed),
        ),
    );

    let read_bytes_before = installer.storage().bytes_read();
    let read_ops_before = installer.storage().counts().read_at;
    let hashed_before = frames_hashed.load(Ordering::Relaxed);

    let outcome = installer
        .install(input)
        .expect("AlreadyExists replay install");
    let report = match outcome {
        GroupInstallOutcome::Installed(report) => report,
        GroupInstallOutcome::AlreadyInstalled => panic!("HWM was not yet published"),
    };
    assert!(
        !report.descriptor_created,
        "descriptor already existed before replay"
    );

    let bytes_read = installer.storage().bytes_read() - read_bytes_before;
    let read_ops = installer.storage().counts().read_at - read_ops_before;
    let hashed = frames_hashed.load(Ordering::Relaxed) - hashed_before;

    assert_eq!(
        hashed, frame_count,
        "AlreadyExists replay must scan each frame once, got {hashed}"
    );
    assert!(
        bytes_read >= segment_len && bytes_read < segment_len + 64 * 1024,
        "AlreadyExists replay must perform one segment readback (~{segment_len} bytes), got {bytes_read}"
    );
    assert!(
        read_ops <= 25,
        "AlreadyExists replay must use adapter-sized read_at calls (<= 25), got {read_ops}"
    );
}

#[test]
fn at09_8mib_bounded_storage_respects_max_read_bytes_cap() {
    let fixture = shared_fast_8mib_group_input();
    let input = &fixture.input;
    let frame_count = fixture.frame_count;
    let segment_len = input.frame_bytes().len();
    let chunk_cap = 1024 * 1024usize; // 1 MiB read cap on an 8 MiB segment => 8 segment reads.
    let expected_segment_reads = segment_len.div_ceil(chunk_cap) as u64;
    let default_bounds = StorageBounds::interface_default();
    let bounds = StorageBounds::new(
        chunk_cap,
        default_bounds.max_object_bytes(),
        default_bounds.max_path_bytes(),
    )
    .expect("valid test bounds");

    let bounded = BoundedStorageFs::new(bootstrap_fs(StorageRole::A), bounds);
    let frames_hashed = Arc::new(AtomicU64::new(0));
    let mut installer = GroupInstaller::new(
        bounded,
        paths(),
        StorageRole::A,
        NativeHash::Sha384,
        CountingVerifier::new(
            FastCrc32cFrontierVerifier::new(NativeHash::Sha384),
            Arc::clone(&frames_hashed),
        ),
    );

    let read_bytes_before = installer.storage().inner().bytes_read();
    let read_ops_before = installer.storage().inner().counts().read_at;
    let hashed_before = frames_hashed.load(Ordering::Relaxed);

    let outcome = installer.install(input).expect("bounded 8 MiB install");
    assert!(matches!(outcome, GroupInstallOutcome::Installed(_)));

    let bytes_read = installer.storage().inner().bytes_read() - read_bytes_before;
    let read_ops = installer.storage().inner().counts().read_at - read_ops_before;
    let hashed = frames_hashed.load(Ordering::Relaxed) - hashed_before;

    assert_eq!(hashed, frame_count);
    assert!(
        bytes_read >= segment_len as u64 && bytes_read < segment_len as u64 + 64 * 1024,
        "bounded install must perform one segment readback (~{segment_len} bytes), got {bytes_read}"
    );
    assert!(
        read_ops >= expected_segment_reads && read_ops <= expected_segment_reads + 25,
        "bounded 1 MiB cap install should issue ~{expected_segment_reads} segment reads plus metadata (<= {}), got {read_ops}",
        expected_segment_reads + 25
    );
}

#[test]
fn at09_fresh_install_still_rejects_trailing_bytes_after_new_mark() {
    let payload = b"trailing check payload";
    let frame_bytes = frame(payload);
    let mut tracker = Rfc9162FrontierVerifier::new(NativeHash::Sha384);
    tracker.add_frame(0, payload);
    let header = header_bytes(StorageRole::A);
    let old = Tuple {
        count: 0,
        end: header.len() as u64,
        root: vec![0; 48],
    };
    let new = Tuple {
        count: 1,
        end: old.end + frame_bytes.len() as u64,
        root: tracker.root().expect("root"),
    };
    let input = GroupInstallInput::new(
        Descriptor {
            old,
            new: new.clone(),
            deny_generation: 1,
        },
        frame_bytes,
        1,
    );

    // Put a journal image with bytes past `new.end` that cannot be aborted because we inject
    // trailing bytes directly after HWM? Note: abort_legacy_tail_bytes quarantines any tail
    // beyond old.end before installing. To test the post-HWM tip probe directly on a fresh
    // install without modifying production code, wrap SimFs to inject a trailing byte on the
    // journal path once HWM is published.
    struct TrailingJournalAfterHwm {
        inner: SimFs,
        journal_path: pqvcs_server_foundation::storage::StoragePath,
        hwm_path: pqvcs_server_foundation::storage::StoragePath,
        new_end: u64,
        hwm_published: bool,
    }

    impl StorageFs for TrailingJournalAfterHwm {
        fn max_object_bytes(&self) -> usize {
            self.inner.max_object_bytes()
        }

        fn max_read_bytes(&self) -> usize {
            self.inner.max_read_bytes()
        }

        fn read_at(
            &mut self,
            path: &pqvcs_server_foundation::storage::StoragePath,
            offset: u64,
            out: &mut [u8],
        ) -> Result<usize, pqvcs_server_error::error::StorageFailure> {
            if self.hwm_published
                && path == &self.journal_path
                && offset == self.new_end
                && !out.is_empty()
            {
                out[0] = 0xEE;
                return Ok(1);
            }
            self.inner.read_at(path, offset, out)
        }

        fn publish(
            &mut self,
            path: &pqvcs_server_foundation::storage::StoragePath,
            bytes: &[u8],
            mode: PublishMode,
        ) -> Result<
            pqvcs_server_foundation::storage::PublishReceipt,
            pqvcs_server_error::error::StorageFailure,
        > {
            let receipt = self.inner.publish(path, bytes, mode)?;
            if path == &self.hwm_path {
                self.hwm_published = true;
            }
            Ok(receipt)
        }

        fn create_exclusive(
            &mut self,
            path: &pqvcs_server_foundation::storage::StoragePath,
            bytes: &[u8],
        ) -> Result<(), pqvcs_server_error::error::StorageFailure> {
            self.inner.create_exclusive(path, bytes)
        }

        fn sync_dir(
            &mut self,
            dir: &pqvcs_server_foundation::storage::StoragePath,
        ) -> Result<(), pqvcs_server_error::error::StorageFailure> {
            self.inner.sync_dir(dir)
        }

        fn stat(
            &mut self,
            path: &pqvcs_server_foundation::storage::StoragePath,
        ) -> Result<
            pqvcs_server_foundation::storage::StorageObjectMetadata,
            pqvcs_server_error::error::StorageFailure,
        > {
            self.inner.stat(path)
        }

        fn list_prefix(
            &mut self,
            prefix: &pqvcs_server_foundation::storage::StoragePath,
            max_entries: usize,
        ) -> Result<
            Option<Vec<pqvcs_server_foundation::storage::StoragePath>>,
            pqvcs_server_error::error::StorageFailure,
        > {
            self.inner.list_prefix(prefix, max_entries)
        }
    }

    impl pqvcs_server_foundation::storage::FloorStorageFs for TrailingJournalAfterHwm {
        fn object_metadata(
            &self,
            path: &pqvcs_server_foundation::storage::StoragePath,
        ) -> Result<
            (u64, pqvcs_server_foundation::storage::FenceToken),
            pqvcs_server_error::error::StorageFailure,
        > {
            pqvcs_server_foundation::storage::FloorStorageFs::object_metadata(&self.inner, path)
        }
    }

    let group_paths = paths();
    let wrapped = TrailingJournalAfterHwm {
        inner: bootstrap_fs(StorageRole::A),
        journal_path: group_paths.journal().clone(),
        hwm_path: group_paths.hwm().clone(),
        new_end: new.end,
        hwm_published: false,
    };
    let mut installer = GroupInstaller::new(
        wrapped,
        group_paths,
        StorageRole::A,
        NativeHash::Sha384,
        Rfc9162FrontierVerifier::new(NativeHash::Sha384),
    );
    let err = installer
        .install(&input)
        .expect_err("trailing byte after descriptor.new.end must fail");
    assert_eq!(err, GroupInstallError::TrailingAfterNewMark);
}

#[test]
#[ignore = "8 MiB sealed group install before/after benchmark"]
fn at09_8mib_install_benchmark() {
    let (input, frame_count) =
        make_8mib_group_input_with(Rfc9162FrontierVerifier::new(NativeHash::Sha384));
    let iterations = 10usize;
    let mut total_ns = 0u128;
    let mut last_bytes_read = 0u64;
    let mut last_read_ops = 0u64;
    let mut last_hashed = 0u64;

    for _ in 0..iterations {
        let frames_hashed = Arc::new(AtomicU64::new(0));
        let mut installer = GroupInstaller::new(
            bootstrap_fs(StorageRole::A),
            paths(),
            StorageRole::A,
            NativeHash::Sha384,
            CountingVerifier::new(
                Rfc9162FrontierVerifier::new(NativeHash::Sha384),
                Arc::clone(&frames_hashed),
            ),
        );
        let read_bytes_before = installer.storage().bytes_read();
        let read_ops_before = installer.storage().counts().read_at;
        let hashed_before = frames_hashed.load(Ordering::Relaxed);

        let t0 = Instant::now();
        let outcome = installer.install(&input).expect("8 MiB benchmark install");
        total_ns += t0.elapsed().as_nanos();
        assert!(matches!(outcome, GroupInstallOutcome::Installed(_)));

        last_bytes_read = installer.storage().bytes_read() - read_bytes_before;
        last_read_ops = installer.storage().counts().read_at - read_ops_before;
        last_hashed = frames_hashed.load(Ordering::Relaxed) - hashed_before;
    }

    let avg_us = total_ns / (iterations as u128) / 1000;
    println!(
        "BENCH_8MIB_FRESH iterations={iterations} avg_us={avg_us} read_at_calls={last_read_ops} bytes_read={last_bytes_read} frames_hashed={last_hashed} frame_count={frame_count}"
    );
}
