use pqvcs_server_foundation::rec_codec::{put_b, put_u64, HashAlg, TypedId};
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_ops_core::envelope_v2::NativeHash;
use pqvcs_server_proofs_core::projected_carrier::CarrierKind;
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;

use aws_lc_rs::digest;

use pqvcs_server_foundation::rec_codec::RecordErrorKind;
use pqvcs_server_proofs_aux::bounded_proof_harness::{merkle_root_oracle, HarnessLimits};
use pqvcs_server_proofs_aux::merkle_projection::{
    decode_projection_packages, encode_projected_record, encode_projection_packages,
    merkle_root_from_leaf_hashes, rebuild_verified_tiles, LeafCut, ProjectedRecord,
    ProjectionError, ProjectionHead, TileReference, HEAD_TAG, LEAF_PREFIX, MERKLE_TILE_HASHES,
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

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_server_error::error::{BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::storage::{
    CreateExclusiveOutcome, FenceToken, FloorStorageFs, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath,
};
use pqvcs_server_proofs_aux::merkle_projection::{
    ProjectionInstaller, ProjectionPaths, ProjectionPublishMode, ProjectionPublishOutcome,
};

struct CountingHasher {
    calls: AtomicUsize,
}

impl NativeHasher for CountingHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        TestHasher.hash(alg, bytes)
    }
}

struct MockFloorFs {
    objects: BTreeMap<StoragePath, (Vec<u8>, u64, u64)>,
    create_single_calls: usize,
    create_batch_calls: usize,
    last_batch_len: usize,
    sync_dirs_calls: Vec<Vec<StoragePath>>,
    truncate_outcomes: bool,
    corrupt_path: Option<StoragePath>,
}

impl MockFloorFs {
    fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
            create_single_calls: 0,
            create_batch_calls: 0,
            last_batch_len: 0,
            sync_dirs_calls: Vec::new(),
            truncate_outcomes: false,
            corrupt_path: None,
        }
    }
}

impl StorageFs for MockFloorFs {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let Some((bytes, _, _)) = self.objects.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        let start = usize::try_from(offset).unwrap_or(bytes.len());
        if start >= bytes.len() {
            return Ok(0);
        }
        let slice = &bytes[start..];
        let n = slice.len().min(buf.len());
        buf[..n].copy_from_slice(&slice[..n]);
        if self.corrupt_path.as_ref() == Some(path) && n > 0 {
            buf[0] ^= 0xff;
        }
        Ok(n)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let Some((_, generation, fence)) = self.objects.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        Ok(StorageObjectMetadata {
            generation: *generation,
            fence: FenceToken::new(*fence),
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.create_single_calls += 1;
        if self.objects.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.objects.insert(path.clone(), (bytes.to_vec(), 1, 1));
        Ok(())
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        self.create_batch_calls += 1;
        self.last_batch_len = items.len();
        let mut outcomes = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            if self.objects.contains_key(*path) {
                outcomes.push(CreateExclusiveOutcome::AlreadyExists);
            } else {
                self.objects
                    .insert((*path).clone(), ((*bytes).to_vec(), 1, 1));
                outcomes.push(CreateExclusiveOutcome::Created);
            }
        }
        if self.truncate_outcomes {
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
        let (generation, fence) = match mode {
            PublishMode::NoReplace => {
                if self.objects.contains_key(path) {
                    return Err(StorageFailure::AlreadyExists);
                }
                (1, 1)
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let Some((_, g, f)) = self.objects.get(path) else {
                    return Err(StorageFailure::NotFound);
                };
                if *g != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: *g,
                    });
                }
                if *f != fence.get() {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: *f,
                    });
                }
                (generation + 1, fence.get() + 1)
            }
        };
        self.objects
            .insert(path.clone(), (bytes.to_vec(), generation, fence));
        Ok(PublishReceipt {
            generation,
            fence: FenceToken::new(fence),
        })
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        self.sync_dirs_calls
            .push(paths.iter().map(|p| (*p).clone()).collect());
        Ok(())
    }
}

impl FloorStorageFs for MockFloorFs {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        let Some((_, generation, fence)) = self.objects.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        Ok((*generation, FenceToken::new(*fence)))
    }
}

#[test]
fn ensure_tiles_uses_single_batch_deduplicated_sync_dirs_and_no_readback_hash() {
    let records = synthetic_sha512_records(MERKLE_TILE_HASHES * 2);
    let cut = LeafCut {
        size: (MERKLE_TILE_HASHES * 2) as u64,
        root: root_for_records(&records),
    };
    let rebuild_hasher = CountingHasher {
        calls: AtomicUsize::new(0),
    };
    let rebuilt = rebuild_verified_tiles(&records, &cut, NativeHash::Sha512, &rebuild_hasher)
        .expect("rebuild 2 tiles");
    let expected_rebuild_hashes = rebuild_hasher.calls.load(Ordering::Relaxed);
    assert_eq!(rebuilt.tiles.len(), 2);

    let paths = ProjectionPaths::new(
        StoragePath::parse(b"proj/head.bin").unwrap(),
        StoragePath::parse(b"proj/tiles").unwrap(),
    )
    .unwrap();
    let publish_hasher = CountingHasher {
        calls: AtomicUsize::new(0),
    };
    let mut installer =
        ProjectionInstaller::new(MockFloorFs::new(), paths.clone(), NativeHash::Sha512);
    let outcome = installer
        .publish_exact_cut(
            &records,
            &cut,
            ProjectionPublishMode::Initialize,
            &publish_hasher,
        )
        .expect("publish 2 tiles");
    let ProjectionPublishOutcome::Published(report) = outcome else {
        panic!("expected Published outcome");
    };
    assert_eq!(report.tiles_created, 2);
    // Publish must only hash during rebuild_verified_tiles, never during tile readback.
    assert_eq!(
        publish_hasher.calls.load(Ordering::Relaxed),
        expected_rebuild_hashes
    );
    assert_eq!(installer.storage().create_single_calls, 0);
    assert_eq!(installer.storage().create_batch_calls, 1);
    assert_eq!(installer.storage().last_batch_len, 2);
    assert_eq!(installer.storage().sync_dirs_calls.len(), 1);
    assert_eq!(
        installer.storage().sync_dirs_calls[0],
        vec![StoragePath::parse(b"proj/tiles").unwrap()]
    );

    // Protocol violation when outcomes.len() != batch.len().
    let mut bad_fs = MockFloorFs::new();
    bad_fs.truncate_outcomes = true;
    let mut bad_installer = ProjectionInstaller::new(bad_fs, paths.clone(), NativeHash::Sha512);
    let err = bad_installer
        .publish_exact_cut(
            &records,
            &cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect_err("truncated outcomes must fail closed");
    assert!(matches!(
        err,
        ProjectionError::Storage(StorageFailure::Backend(backend))
            if backend.kind() == BackendErrorKind::ProtocolViolation
    ));

    // Corrupt tile readback fails closed with TileMismatch.
    let tile0_path = paths.tile_path(&rebuilt.tiles[0].digest).unwrap();
    let mut corrupt_fs = MockFloorFs::new();
    corrupt_fs.corrupt_path = Some(tile0_path);
    let mut corrupt_installer = ProjectionInstaller::new(corrupt_fs, paths, NativeHash::Sha512);
    let err = corrupt_installer
        .publish_exact_cut(
            &records,
            &cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect_err("corrupt tile readback must fail closed");
    assert_eq!(err, ProjectionError::TileMismatch { index: 0 });
}

#[test]
fn publish_exact_cut_rejects_stale_preconditions_without_hashing() {
    let records = synthetic_sha512_records(2);
    let initial_cut = LeafCut {
        size: 1,
        root: root_for_records(&records[..1]),
    };
    let next_cut = LeafCut {
        size: 2,
        root: root_for_records(&records),
    };
    let paths = ProjectionPaths::new(
        StoragePath::parse(b"proj/head.bin").unwrap(),
        StoragePath::parse(b"proj/tiles").unwrap(),
    )
    .unwrap();
    let mut installer = ProjectionInstaller::new(MockFloorFs::new(), paths, NativeHash::Sha512);

    // ReplaceExpected on missing head fails before hashing any records.
    let missing_hasher = CountingHasher {
        calls: AtomicUsize::new(0),
    };
    let err = installer
        .publish_exact_cut(
            &records,
            &next_cut,
            ProjectionPublishMode::ReplaceExpected {
                generation: 1,
                fence: FenceToken::new(1),
            },
            &missing_hasher,
        )
        .expect_err("missing head must fail");
    assert_eq!(err, ProjectionError::MissingHead);
    assert_eq!(missing_hasher.calls.load(Ordering::Relaxed), 0);

    // Publish initial head at generation 1, fence 1.
    let ProjectionPublishOutcome::Published(report) = installer
        .publish_exact_cut(
            &records[..1],
            &initial_cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect("initial publish succeeds")
    else {
        panic!("expected Published outcome");
    };
    let receipt = report.receipt.expect("initial publish receipt");

    // Stale generation fails without hashing.
    let stale_gen_hasher = CountingHasher {
        calls: AtomicUsize::new(0),
    };
    let err = installer
        .publish_exact_cut(
            &records,
            &next_cut,
            ProjectionPublishMode::ReplaceExpected {
                generation: receipt.generation + 1,
                fence: receipt.fence,
            },
            &stale_gen_hasher,
        )
        .expect_err("stale generation must fail");
    assert_eq!(
        err,
        ProjectionError::StaleGeneration {
            expected: receipt.generation + 1,
            actual: receipt.generation,
        }
    );
    assert_eq!(stale_gen_hasher.calls.load(Ordering::Relaxed), 0);

    // Stale fence fails without hashing.
    let stale_fence_hasher = CountingHasher {
        calls: AtomicUsize::new(0),
    };
    let err = installer
        .publish_exact_cut(
            &records,
            &next_cut,
            ProjectionPublishMode::ReplaceExpected {
                generation: receipt.generation,
                fence: FenceToken::new(receipt.fence.get() + 1),
            },
            &stale_fence_hasher,
        )
        .expect_err("stale fence must fail");
    assert_eq!(
        err,
        ProjectionError::StaleFence {
            expected: receipt.fence.get() + 1,
            actual: receipt.fence.get(),
        }
    );
    assert_eq!(stale_fence_hasher.calls.load(Ordering::Relaxed), 0);

    // Initialize on existing head still compares head bytes to distinguish exact retry vs conflict.
    let retry = installer
        .publish_exact_cut(
            &records[..1],
            &initial_cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect("exact retry succeeds");
    assert!(matches!(
        retry,
        ProjectionPublishOutcome::AlreadyPublished(_)
    ));

    let conflict = installer
        .publish_exact_cut(
            &records,
            &next_cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect_err("conflicting initialize must fail");
    assert_eq!(
        conflict,
        ProjectionError::PublicationConflict(StorageFailure::AlreadyExists)
    );
}
