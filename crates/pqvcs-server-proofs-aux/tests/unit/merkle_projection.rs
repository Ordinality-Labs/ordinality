use std::collections::BTreeMap;

use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::rec_codec::{put_b, put_u64, HashAlg, TypedId};
use pqvcs_server_foundation::storage::{
    CreateExclusiveOutcome, FenceToken, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath,
};
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_ops_core::envelope_v2::NativeHash;
use pqvcs_server_proofs_core::projected_carrier::CarrierKind;
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;

use aws_lc_rs::digest;

use pqvcs_server_foundation::rec_codec::RecordErrorKind;
use pqvcs_server_proofs_aux::bounded_proof_harness::{merkle_root_oracle, HarnessLimits};
use pqvcs_server_proofs_aux::merkle_projection::{
    decode_projection_packages, encode_projected_record, encode_projection_packages,
    merkle_root_from_leaf_hashes, rebuild_verified_tiles, LeafCut, ProjectedRecord,
    ProjectionError, ProjectionHead, ProjectionInstaller, ProjectionPaths, ProjectionPublishMode,
    ProjectionPublishOutcome, TileReference, HEAD_TAG, LEAF_PREFIX, MERKLE_TILE_HASHES,
};
use pqvcs_wire_test_support::wire as e;

struct TestHasher;

impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        let algorithm = match alg {
            HashAlg::Sha384 => &digest::SHA384,
            HashAlg::Sha512 => &digest::SHA512,
        };
        Some(digest::digest(algorithm, bytes).as_ref().to_vec())
    }
}

fn sha512(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA512, bytes).as_ref().to_vec()
}

fn valid_sha512_envelope(index: u64, prev_entry_hash: &[u8]) -> Vec<u8> {
    let width = prev_entry_hash.len();
    let mut out = pqvcs_server_ops_core::envelope_v2::TAG.to_vec();
    out.extend(e::u(index));
    out.extend(e::b(prev_entry_hash));
    out.extend(e::b(&vec![2; width]));
    out.extend(e::b(&vec![3; width]));
    out.extend(e::u(1_700_000_000_000));
    out.extend(e::u(4));
    out.extend(e::b(&[]));
    out.extend(e::d(0xd0));
    out.extend(e::d(0x10));
    out.extend(e::u(9));
    out.extend(e::d(0x20));
    out.extend(e::b(&[]));
    out.extend(e::b(&vec![5; width]));
    out.extend(e::b(&vec![6; width]));
    out.extend(e::b(&vec![7; width]));
    out.extend(e::u(5));
    out.extend(e::b(&vec![8; width]));
    out
}

fn synthetic_sha512_records(count: usize) -> Vec<ProjectedRecord> {
    let mut records = Vec::with_capacity(count);
    let mut previous = vec![0; 64];
    for index in 0..count {
        let envelope = valid_sha512_envelope(index as u64, &previous);
        let envelope_digest = sha512(&envelope);
        let mut leaf_preimage = vec![LEAF_PREFIX];
        leaf_preimage.extend_from_slice(&envelope);
        let leaf_hash = sha512(&leaf_preimage);
        records.push(ProjectedRecord {
            index: index as u64,
            carrier: CarrierKind::Identity,
            frame_payload: Vec::new(),
            envelope,
            envelope_digest: envelope_digest.clone(),
            prev_entry_hash: previous,
            subject: TypedId {
                alg: HashAlg::Sha512,
                digest: sha512(&(index as u64).to_be_bytes()),
            },
            leaf_hash,
        });
        previous = envelope_digest;
    }
    records
}

#[test]
fn sha512_rebuild_uses_native_widths_and_matches_independent_oracle() {
    let records = synthetic_sha512_records(MERKLE_TILE_HASHES);
    let leaf_hashes: Vec<Vec<u8>> = records
        .iter()
        .map(|record| record.leaf_hash.clone())
        .collect();
    let root = merkle_root_from_leaf_hashes(&TestHasher, NativeHash::Sha512, &leaf_hashes)
        .expect("sha512 root");
    assert_eq!(root.len(), 64);
    let cut = LeafCut {
        size: MERKLE_TILE_HASHES as u64,
        root,
    };
    let rebuilt = rebuild_verified_tiles(&records, &cut, NativeHash::Sha512, &TestHasher)
        .expect("sha512 rebuild");
    assert_eq!(rebuilt.tiles.len(), 1);
    assert_eq!(rebuilt.tiles[0].bytes.len(), MERKLE_TILE_HASHES * 64);
    assert_eq!(rebuilt.tiles[0].digest.len(), 64);
    assert!(rebuilt.tail_hashes.is_empty());
    assert_eq!(rebuilt.head.cut_root.len(), 64);
    assert!(rebuilt
        .head
        .tiles
        .iter()
        .all(|tile| tile.digest.len() == 64));

    let encoded = rebuilt.head.encode().expect("encode head");
    let decoded = ProjectionHead::decode(&encoded, NativeHash::Sha512).expect("decode head");
    assert_eq!(decoded, rebuilt.head);

    let envelope_leaves: Vec<Vec<u8>> = records
        .iter()
        .map(|record| record.envelope.clone())
        .collect();
    let limits = HarnessLimits {
        max_input_bytes: 1_048_568,
        max_tree_leaves: 1_000_000,
        max_proof_nodes: 64,
        max_cases: 1,
        max_artifact_bytes: 1024,
    };
    let independent = merkle_root_oracle(
        &TestHasher,
        HashAlg::Sha512,
        &envelope_leaves,
        cut.size,
        &limits,
    )
    .expect("independent oracle");
    assert_eq!(cut.root, independent);
}

#[test]
fn wrong_width_leaf_and_semantically_inconsistent_head_fail_exactly() {
    let records = synthetic_sha512_records(1);
    assert!(matches!(
        merkle_root_from_leaf_hashes(
            &TestHasher,
            NativeHash::Sha384,
            &[records[0].leaf_hash.clone()]
        ),
        Err(ProjectionError::MerkleHashWidth { index: 0 })
    ));

    let mut head = ProjectionHead {
        cut_size: 1,
        cut_root: vec![0; 64],
        tiles: vec![TileReference {
            index: 0,
            digest: vec![1; 64],
        }],
        tail_hashes: Vec::new(),
    };
    let encoded = head.encode().expect("encode inconsistent head");
    assert!(matches!(
        ProjectionHead::decode(&encoded, NativeHash::Sha512),
        Err(ProjectionError::InvalidHead("tiles.cut"))
    ));
    head.tiles.clear();
    head.tail_hashes.push(vec![0; 65]);
    let encoded = head.encode().expect("encode wrong-width head");
    assert!(matches!(
        ProjectionHead::decode(&encoded, NativeHash::Sha512),
        Err(ProjectionError::InvalidHead("hash.width"))
    ));
}

#[test]
fn projection_package_list_uses_approved_length_prefixed_k_and_roundtrips() {
    let package = Package {
        role: Role::OriginalSubject,
        signer: pqvcs_server_foundation::id::Digest48::from_array([7; 48]),
        sig_alg: b"test-algorithm".to_vec(),
        sig: b"test-signature".to_vec(),
    };
    let encoded =
        encode_projection_packages(std::slice::from_ref(&package)).expect("encode packages");
    assert_eq!(&encoded[..4], &1u32.to_be_bytes());
    assert_eq!(&encoded[4..12], &Role::OriginalSubject.code().to_be_bytes());
    assert_eq!(&encoded[12..16], &48u32.to_be_bytes());
    assert_eq!(&encoded[16..64], &[7; 48]);
    assert_eq!(
        decode_projection_packages(&encoded).expect("decode packages"),
        vec![package.clone()]
    );

    let record = encode_projected_record(b"envelope", b"payload", std::slice::from_ref(&package))
        .expect("encode projected record");
    let mut expected = Vec::new();
    put_b(&mut expected, b"envelope").expect("envelope B");
    put_b(&mut expected, b"payload").expect("payload B");
    expected.extend_from_slice(&encoded);
    assert_eq!(record, expected);
}

fn head_prefix(cut_size: u64, root_width: usize) -> Vec<u8> {
    let mut out = HEAD_TAG.to_vec();
    put_u64(&mut out, cut_size);
    put_b(&mut out, &vec![0; root_width]).expect("head root");
    out
}

#[test]
fn projection_head_count_bounds_are_checked_before_allocation() {
    let tile_count = 65_536u32;
    let cut_size = u64::from(tile_count) * MERKLE_TILE_HASHES as u64;
    let mut truncated_tiles = head_prefix(cut_size, 48);
    truncated_tiles.extend_from_slice(&tile_count.to_be_bytes());
    assert!(matches!(
        ProjectionHead::decode(&truncated_tiles, NativeHash::Sha384),
        Err(ProjectionError::HeadDecode(error))
            if error.kind == RecordErrorKind::Malformed
    ));

    let mut truncated_tail = head_prefix(255, 48);
    truncated_tail.extend_from_slice(&0u32.to_be_bytes());
    truncated_tail.extend_from_slice(&255u32.to_be_bytes());
    assert!(matches!(
        ProjectionHead::decode(&truncated_tail, NativeHash::Sha384),
        Err(ProjectionError::HeadDecode(error))
            if error.kind == RecordErrorKind::Malformed
    ));
}

#[test]
fn projection_head_counts_must_match_cut_before_entry_allocation() {
    let mut wrong_tile_count = head_prefix(0, 48);
    wrong_tile_count.extend_from_slice(&1u32.to_be_bytes());
    wrong_tile_count.resize(wrong_tile_count.len() + 8 + 4 + 48, 0);
    assert!(matches!(
        ProjectionHead::decode(&wrong_tile_count, NativeHash::Sha384),
        Err(ProjectionError::InvalidHead("tiles.cut"))
    ));

    let mut wrong_tail_count = head_prefix(0, 48);
    wrong_tail_count.extend_from_slice(&0u32.to_be_bytes());
    wrong_tail_count.extend_from_slice(&1u32.to_be_bytes());
    wrong_tail_count.resize(wrong_tail_count.len() + 4 + 48, 0);
    assert!(matches!(
        ProjectionHead::decode(&wrong_tail_count, NativeHash::Sha384),
        Err(ProjectionError::InvalidHead("tail.cut"))
    ));
}

fn replace_envelope(record: &mut ProjectedRecord, envelope: Vec<u8>) {
    record.envelope_digest = sha512(&envelope);
    let mut leaf_preimage = vec![LEAF_PREFIX];
    leaf_preimage.extend_from_slice(&envelope);
    record.leaf_hash = sha512(&leaf_preimage);
    record.envelope = envelope;
}

fn root_for_records(records: &[ProjectedRecord]) -> Vec<u8> {
    let leaf_hashes: Vec<Vec<u8>> = records
        .iter()
        .map(|record| record.leaf_hash.clone())
        .collect();
    merkle_root_from_leaf_hashes(&TestHasher, NativeHash::Sha512, &leaf_hashes)
        .expect("matching mutated cut root")
}

#[test]
fn rebuild_verifies_index_and_links_encoded_in_envelope_leaves() {
    let mut broken_link = synthetic_sha512_records(2);
    let correct_previous = broken_link[0].envelope_digest.clone();
    replace_envelope(&mut broken_link[1], valid_sha512_envelope(1, &[0; 64]));
    assert_eq!(broken_link[1].prev_entry_hash, correct_previous);
    let cut = LeafCut {
        size: 2,
        root: root_for_records(&broken_link),
    };
    assert!(matches!(
        rebuild_verified_tiles(&broken_link, &cut, NativeHash::Sha512, &TestHasher),
        Err(ProjectionError::InvalidInput("envelope.prevEntryHash"))
    ));

    let mut broken_index = synthetic_sha512_records(2);
    let correct_previous = broken_index[0].envelope_digest.clone();
    replace_envelope(
        &mut broken_index[1],
        valid_sha512_envelope(2, &correct_previous),
    );
    let cut = LeafCut {
        size: 2,
        root: root_for_records(&broken_index),
    };
    assert!(matches!(
        rebuild_verified_tiles(&broken_index, &cut, NativeHash::Sha512, &TestHasher),
        Err(ProjectionError::InvalidInput("envelope.index"))
    ));
}

#[derive(Debug, Clone)]
struct StoredEntry {
    bytes: Vec<u8>,
    generation: u64,
    fence: FenceToken,
}

#[derive(Debug)]
struct RecordingStorage {
    files: BTreeMap<StoragePath, StoredEntry>,
    max_read_bytes: usize,
    truncate_batch_outcomes: bool,
    create_exclusive_calls: u64,
    create_exclusive_batch_sizes: Vec<usize>,
    publish_paths: Vec<StoragePath>,
    sync_dir_paths: Vec<StoragePath>,
    read_at_paths: Vec<StoragePath>,
}

impl RecordingStorage {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            max_read_bytes: usize::MAX,
            truncate_batch_outcomes: false,
            create_exclusive_calls: 0,
            create_exclusive_batch_sizes: Vec::new(),
            publish_paths: Vec::new(),
            sync_dir_paths: Vec::new(),
            read_at_paths: Vec::new(),
        }
    }

    fn reset_logs(&mut self) {
        self.create_exclusive_calls = 0;
        self.create_exclusive_batch_sizes.clear();
        self.publish_paths.clear();
        self.sync_dir_paths.clear();
        self.read_at_paths.clear();
    }
}

impl StorageFs for RecordingStorage {
    fn max_read_bytes(&self) -> usize {
        self.max_read_bytes
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.read_at_paths.push(path.clone());
        if buf.len() > self.max_read_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        let Some(entry) = self.files.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if start > entry.bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let available = &entry.bytes[start..];
        let count = available.len().min(buf.len());
        buf[..count].copy_from_slice(&available[..count]);
        Ok(count)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let Some(entry) = self.files.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        Ok(StorageObjectMetadata {
            generation: entry.generation,
            fence: entry.fence,
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.create_exclusive_calls += 1;
        if self.files.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.files.insert(
            path.clone(),
            StoredEntry {
                bytes: bytes.to_vec(),
                generation: 1,
                fence: FenceToken::new(1),
            },
        );
        Ok(())
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        self.create_exclusive_batch_sizes.push(items.len());
        let mut outcomes = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            if self.files.contains_key(*path) {
                outcomes.push(CreateExclusiveOutcome::AlreadyExists);
            } else {
                self.files.insert(
                    (*path).clone(),
                    StoredEntry {
                        bytes: bytes.to_vec(),
                        generation: 1,
                        fence: FenceToken::new(1),
                    },
                );
                outcomes.push(CreateExclusiveOutcome::Created);
            }
        }
        if self.truncate_batch_outcomes && !outcomes.is_empty() {
            outcomes.pop();
        }
        Ok(outcomes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.publish_paths.push(path.clone());
        match mode {
            PublishMode::NoReplace => {
                if self.files.contains_key(path) {
                    return Err(StorageFailure::AlreadyExists);
                }
                let entry = StoredEntry {
                    bytes: bytes.to_vec(),
                    generation: 1,
                    fence: FenceToken::new(1),
                };
                self.files.insert(path.clone(), entry);
                Ok(PublishReceipt {
                    generation: 1,
                    fence: FenceToken::new(1),
                })
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let Some(existing) = self.files.get(path) else {
                    return Err(StorageFailure::NotFound);
                };
                if existing.generation != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: existing.generation,
                    });
                }
                if existing.fence != fence {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: existing.fence.get(),
                    });
                }
                let next_gen = existing.generation + 1;
                self.files.insert(
                    path.clone(),
                    StoredEntry {
                        bytes: bytes.to_vec(),
                        generation: next_gen,
                        fence,
                    },
                );
                Ok(PublishReceipt {
                    generation: next_gen,
                    fence,
                })
            }
        }
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.sync_dir_paths.push(path.clone());
        Ok(())
    }

    fn list_prefix(
        &mut self,
        _prefix: &StoragePath,
        _max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        Ok(Some(self.files.keys().cloned().collect()))
    }
}

impl FloorStorageFs for RecordingStorage {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        let Some(entry) = self.files.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        Ok((entry.generation, entry.fence))
    }
}

fn recording_paths() -> (ProjectionPaths, StoragePath, StoragePath) {
    let head = StoragePath::parse(b"heads/projection").expect("head path");
    let tile_dir = StoragePath::parse(b"tiles").expect("tile dir");
    let paths = ProjectionPaths::new(head.clone(), tile_dir.clone()).expect("projection paths");
    (paths, head, tile_dir)
}

#[test]
fn multi_tile_publish_and_retry_batch_writes_sync_once_and_read_once_per_tile() {
    let all_records = synthetic_sha512_records(MERKLE_TILE_HASHES * 4);
    let three_tiles = &all_records[..MERKLE_TILE_HASHES * 3];
    let cut_three = LeafCut {
        size: three_tiles.len() as u64,
        root: root_for_records(three_tiles),
    };
    let cut_four = LeafCut {
        size: all_records.len() as u64,
        root: root_for_records(&all_records),
    };

    let (paths, head_path, tile_dir) = recording_paths();
    let mut installer =
        ProjectionInstaller::new(RecordingStorage::new(), paths, NativeHash::Sha512);

    // 1. Initial 3-tile SHA-512 cut (each tile is 16,384 bytes).
    let outcome = installer
        .publish_exact_cut(
            three_tiles,
            &cut_three,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect("initial 3-tile publish");
    let receipt = match outcome {
        ProjectionPublishOutcome::Published(report) => {
            assert_eq!(report.tiles_created, 3);
            report.receipt.expect("receipt")
        }
        ProjectionPublishOutcome::AlreadyPublished(_) => panic!("expected fresh publish"),
    };
    let storage = installer.storage();
    assert_eq!(storage.create_exclusive_calls, 0);
    assert_eq!(storage.create_exclusive_batch_sizes, vec![3]);
    assert_eq!(storage.publish_paths, vec![head_path.clone()]);
    assert_eq!(
        storage
            .sync_dir_paths
            .iter()
            .filter(|path| **path == tile_dir)
            .count(),
        1
    );
    let tile_reads = storage
        .read_at_paths
        .iter()
        .filter(|path| **path != head_path)
        .count();
    assert_eq!(tile_reads, 3);

    // 2. Exact retry of the same 3-tile cut.
    installer.storage_mut().reset_logs();
    let retry = installer
        .publish_exact_cut(
            three_tiles,
            &cut_three,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect("exact retry");
    assert!(matches!(
        retry,
        ProjectionPublishOutcome::AlreadyPublished(_)
    ));
    let storage = installer.storage();
    assert_eq!(storage.create_exclusive_calls, 0);
    assert_eq!(storage.create_exclusive_batch_sizes, vec![3]);
    assert!(storage.publish_paths.is_empty());
    assert_eq!(
        storage
            .sync_dir_paths
            .iter()
            .filter(|path| **path == tile_dir)
            .count(),
        1
    );
    let tile_reads = storage
        .read_at_paths
        .iter()
        .filter(|path| **path != head_path)
        .count();
    assert_eq!(tile_reads, 3);

    // 3. Advance to 4 tiles: 3 reused, 1 created, still one batch and one tile-dir sync.
    installer.storage_mut().reset_logs();
    let advance = installer
        .publish_exact_cut(
            &all_records,
            &cut_four,
            ProjectionPublishMode::ReplaceExpected {
                generation: receipt.generation,
                fence: receipt.fence,
            },
            &TestHasher,
        )
        .expect("advance to 4 tiles");
    match advance {
        ProjectionPublishOutcome::Published(report) => assert_eq!(report.tiles_created, 1),
        ProjectionPublishOutcome::AlreadyPublished(_) => panic!("expected advance publish"),
    }
    let storage = installer.storage();
    assert_eq!(storage.create_exclusive_batch_sizes, vec![4]);
    assert_eq!(
        storage
            .sync_dir_paths
            .iter()
            .filter(|path| **path == tile_dir)
            .count(),
        1
    );
    let tile_reads = storage
        .read_at_paths
        .iter()
        .filter(|path| **path != head_path)
        .count();
    assert_eq!(tile_reads, 4);
}

#[test]
fn empty_tile_cut_skips_batch_create_and_tile_dir_sync() {
    let records = synthetic_sha512_records(3);
    let cut = LeafCut {
        size: records.len() as u64,
        root: root_for_records(&records),
    };
    let (paths, _head_path, tile_dir) = recording_paths();
    let mut installer =
        ProjectionInstaller::new(RecordingStorage::new(), paths, NativeHash::Sha512);

    let outcome = installer
        .publish_exact_cut(
            &records,
            &cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect("empty-tile cut publish");
    match outcome {
        ProjectionPublishOutcome::Published(report) => assert_eq!(report.tiles_created, 0),
        ProjectionPublishOutcome::AlreadyPublished(_) => panic!("expected fresh publish"),
    }
    let storage = installer.storage();
    assert!(storage.create_exclusive_batch_sizes.is_empty());
    assert_eq!(
        storage
            .sync_dir_paths
            .iter()
            .filter(|path| **path == tile_dir)
            .count(),
        0
    );
}

#[test]
fn wrong_batch_outcome_count_fails_closed_before_sync_or_head_publish() {
    let records = synthetic_sha512_records(MERKLE_TILE_HASHES * 2);
    let cut = LeafCut {
        size: records.len() as u64,
        root: root_for_records(&records),
    };
    let (paths, _head_path, tile_dir) = recording_paths();
    let mut storage = RecordingStorage::new();
    storage.truncate_batch_outcomes = true;
    let mut installer = ProjectionInstaller::new(storage, paths, NativeHash::Sha512);

    let err = installer
        .publish_exact_cut(
            &records,
            &cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect_err("wrong outcome count must fail closed");
    assert_eq!(
        err,
        ProjectionError::Storage(StorageFailure::Backend(BackendError::new(
            BackendErrorKind::ProtocolViolation
        )))
    );
    let storage = installer.storage();
    assert_eq!(storage.create_exclusive_batch_sizes, vec![2]);
    assert!(storage.publish_paths.is_empty());
    assert_eq!(
        storage
            .sync_dir_paths
            .iter()
            .filter(|path| **path == tile_dir)
            .count(),
        0
    );
}

#[test]
fn small_adapter_max_read_bytes_chunks_tile_readback_safely() {
    let records = synthetic_sha512_records(MERKLE_TILE_HASHES * 2);
    let cut = LeafCut {
        size: records.len() as u64,
        root: root_for_records(&records),
    };
    let (paths, head_path, _tile_dir) = recording_paths();
    let mut storage = RecordingStorage::new();
    storage.max_read_bytes = 4096;
    let mut installer = ProjectionInstaller::new(storage, paths, NativeHash::Sha512);

    let outcome = installer
        .publish_exact_cut(
            &records,
            &cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect("chunked readback should succeed");
    match outcome {
        ProjectionPublishOutcome::Published(report) => assert_eq!(report.tiles_created, 2),
        ProjectionPublishOutcome::AlreadyPublished(_) => panic!("expected fresh publish"),
    }
    // Each 16,384-byte SHA-512 tile takes 4 full 4096-byte reads + 1 EOF read = 5 reads.
    let tile_reads = installer
        .storage()
        .read_at_paths
        .iter()
        .filter(|path| **path != head_path)
        .count();
    assert_eq!(tile_reads, 10);
}
