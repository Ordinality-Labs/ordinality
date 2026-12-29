use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use super::intake_fence::{deny, hash, TestHash};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{HashAlg, SignedHeader};
use pqvcs_server_foundation::storage::{
    CreateExclusiveOutcome, FenceToken, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath,
};
use pqvcs_server_identity::identity_replay::NativeDigest;
use pqvcs_server_ops_core::group_boundary::StorageRole;
use pqvcs_server_proofs_custody::floor_custody::{
    deny_entry_digest, verify_signed_floor, FloorCustodian, FloorCustodyError, FloorOperatorPin,
    FloorQuorum, FloorStorageFs, ValidatedDenyChain,
};
use pqvcs_server_proofs_custody::intake_fence::{DenyEntry, FloorStatement, Signed, FLOOR_CONTEXT};

struct CountingDigest {
    calls: Cell<usize>,
}

impl CountingDigest {
    fn new() -> Self {
        Self {
            calls: Cell::new(0),
        }
    }

    fn reset(&self) {
        self.calls.set(0);
    }

    fn count(&self) -> usize {
        self.calls.get()
    }
}

impl NativeDigest for CountingDigest {
    fn digest(&self, algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        self.calls.set(self.calls.get() + 1);
        TestHash.digest(algorithm, bytes)
    }

    fn digest_into(&self, algorithm: &[u8], bytes: &[u8], out: &mut [u8]) -> Option<usize> {
        self.calls.set(self.calls.get() + 1);
        let alg = match algorithm {
            b"sha384" => HashAlg::Sha384,
            b"sha512" => HashAlg::Sha512,
            _ => return None,
        };
        let digest = hash(alg, bytes);
        let dest = out.get_mut(..digest.len())?;
        dest.copy_from_slice(&digest);
        Some(digest.len())
    }
}

#[derive(Clone)]
struct StoredObject {
    bytes: Vec<u8>,
    generation: u64,
    fence: FenceToken,
}

#[derive(Default)]
struct CountingStorageInner {
    objects: BTreeMap<String, StoredObject>,
    next_generation: u64,
    read_paths: Vec<String>,
    create_single_calls: usize,
    create_batch_calls: usize,
    sync_dir_calls: Vec<String>,
    sync_dirs_calls: Vec<Vec<String>>,
}

#[derive(Clone, Default)]
struct CountingStorage {
    inner: Rc<RefCell<CountingStorageInner>>,
}

impl CountingStorage {
    fn reset_reads(&self) {
        self.inner.borrow_mut().read_paths.clear();
    }

    fn read_paths(&self) -> Vec<String> {
        self.inner.borrow().read_paths.clone()
    }

    fn reset_sync_and_create_counts(&self) {
        let mut inner = self.inner.borrow_mut();
        inner.create_single_calls = 0;
        inner.create_batch_calls = 0;
        inner.sync_dir_calls.clear();
        inner.sync_dirs_calls.clear();
    }
}

fn path_key(path: &StoragePath) -> String {
    String::from_utf8(path.as_bytes()).unwrap()
}

impl StorageFs for CountingStorage {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let key = path_key(path);
        let mut inner = self.inner.borrow_mut();
        inner.read_paths.push(key.clone());
        let obj = inner.objects.get(&key).ok_or(StorageFailure::NotFound)?;
        let start = usize::try_from(offset).map_err(|_| StorageFailure::BoundsExceeded)?;
        if start >= obj.bytes.len() {
            return Ok(0);
        }
        let available = &obj.bytes[start..];
        let len = available.len().min(buf.len());
        buf[..len].copy_from_slice(&available[..len]);
        Ok(len)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let inner = self.inner.borrow();
        let obj = inner
            .objects
            .get(&path_key(path))
            .ok_or(StorageFailure::NotFound)?;
        Ok(StorageObjectMetadata {
            generation: obj.generation,
            fence: obj.fence,
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        let key = path_key(path);
        let mut inner = self.inner.borrow_mut();
        inner.create_single_calls += 1;
        if inner.objects.contains_key(&key) {
            return Err(StorageFailure::AlreadyExists);
        }
        inner.next_generation += 1;
        let generation = inner.next_generation;
        inner.objects.insert(
            key,
            StoredObject {
                bytes: bytes.to_vec(),
                generation,
                fence: FenceToken::new(generation),
            },
        );
        Ok(())
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        let mut inner = self.inner.borrow_mut();
        inner.create_batch_calls += 1;
        let mut outcomes = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            let key = path_key(path);
            if inner.objects.contains_key(&key) {
                outcomes.push(CreateExclusiveOutcome::AlreadyExists);
            } else {
                inner.next_generation += 1;
                let generation = inner.next_generation;
                inner.objects.insert(
                    key,
                    StoredObject {
                        bytes: bytes.to_vec(),
                        generation,
                        fence: FenceToken::new(generation),
                    },
                );
                outcomes.push(CreateExclusiveOutcome::Created);
            }
        }
        Ok(outcomes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        let key = path_key(path);
        let mut inner = self.inner.borrow_mut();
        match mode {
            PublishMode::NoReplace => {
                if inner.objects.contains_key(&key) {
                    return Err(StorageFailure::AlreadyExists);
                }
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let current = inner.objects.get(&key).ok_or(StorageFailure::NotFound)?;
                if current.generation != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: current.generation,
                    });
                }
                if current.fence != fence {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: current.fence.get(),
                    });
                }
            }
        }
        inner.next_generation += 1;
        let receipt = PublishReceipt {
            generation: inner.next_generation,
            fence: FenceToken::new(inner.next_generation),
        };
        inner.objects.insert(
            key,
            StoredObject {
                bytes: bytes.to_vec(),
                generation: receipt.generation,
                fence: receipt.fence,
            },
        );
        Ok(receipt)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.borrow_mut().sync_dir_calls.push(path_key(path));
        Ok(())
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        self.inner
            .borrow_mut()
            .sync_dirs_calls
            .push(paths.iter().map(|path| path_key(path)).collect());
        Ok(())
    }
}

impl FloorStorageFs for CountingStorage {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        let inner = self.inner.borrow();
        let obj = inner
            .objects
            .get(&path_key(path))
            .ok_or(StorageFailure::NotFound)?;
        Ok((obj.generation, obj.fence))
    }
}

fn floor_quorum() -> FloorQuorum {
    FloorQuorum {
        domain: [1; 16],
        native_hash: HashAlg::Sha384,
        storage_role: StorageRole::A,
        f: 0,
        q: 1,
        operators: vec![FloorOperatorPin {
            operator: [3; 16],
            profile: Profile::Strict,
            algorithm: b"ML-DSA-87".to_vec(),
            key_ids: vec![[7; 48]],
        }],
        profiles: ProfileSet::singleton(Profile::Strict),
    }
}

fn valid_floor_entry(fence: u64, prev_hash: Vec<u8>) -> DenyEntry {
    let fill = (fence as u8).wrapping_add(21);
    let mut entry = deny(fence, prev_hash, fill);
    let count = fence + 1;
    entry.old_count = count;
    entry.old_end = 16 + count * 8;
    entry.old_root = vec![fill; HashAlg::Sha384.width()];
    entry
}

fn build_entries(len: usize) -> Vec<DenyEntry> {
    let mut entries = Vec::with_capacity(len);
    let mut prev_hash = Vec::new();
    for fence in 0..len as u64 {
        let entry = valid_floor_entry(fence, prev_hash);
        prev_hash = deny_entry_digest(&TestHash, HashAlg::Sha384, &entry).unwrap();
        entries.push(entry);
    }
    entries
}

fn sign_payload(payload: &[u8]) -> Vec<u8> {
    let digest = hash(HashAlg::Sha384, payload);
    [b"unit-floor-sig".as_slice(), digest.as_slice()].concat()
}

fn verify_sig(payload: &[u8], _algorithm: &[u8], sig: &[u8]) -> bool {
    sig == sign_payload(payload)
}

fn signed_statement_for(quorum: &FloorQuorum, entry: &DenyEntry) -> Signed<FloorStatement> {
    let pin = &quorum.operators[0];
    let statement = FloorStatement {
        header: SignedHeader {
            profile: pin.profile,
            algorithm: pin.algorithm.clone(),
            key_ids: pin.key_ids.clone(),
            profile_offset: FLOOR_CONTEXT.len() + 4,
        },
        operator: pin.operator,
        domain: quorum.domain,
        fence: entry.fence,
        deny_hash: deny_entry_digest(&TestHash, quorum.native_hash, entry).unwrap(),
        old_count: entry.old_count,
        old_end: entry.old_end,
        old_root: entry.old_root.clone(),
    };
    let sig = sign_payload(&statement.encode().unwrap());
    FloorStatement::decode_signed(&statement.encode_signed(&sig).unwrap()).unwrap()
}

#[test]
fn validated_deny_chain_enforces_exact_prefix_and_indexed_lookups() {
    let quorum = floor_quorum();
    let entries = build_entries(4);

    let empty = ValidatedDenyChain::empty();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.last(), None);
    assert_eq!(empty.entry_at(0), None);
    assert_eq!(empty.previous_at(0), None);

    assert_eq!(
        ValidatedDenyChain::from_entries(Vec::new(), &quorum, &TestHash).unwrap_err(),
        FloorCustodyError::IncompleteChain { fence: 0 }
    );

    let mut broken = entries.clone();
    broken[2].prev_hash[0] ^= 0xff;
    assert_eq!(
        ValidatedDenyChain::from_entries(broken, &quorum, &TestHash).unwrap_err(),
        FloorCustodyError::IncompleteChain { fence: 2 }
    );

    let mut chain =
        ValidatedDenyChain::from_entries(entries[..2].to_vec(), &quorum, &TestHash).unwrap();
    assert_eq!(chain.len(), 2);
    assert!(!chain.is_empty());
    assert_eq!(chain.entry_at(0), Some(&entries[0]));
    assert_eq!(chain.previous_at(0), None);
    assert_eq!(chain.entry_at(1), Some(&entries[1]));
    assert_eq!(chain.previous_at(1), Some(&entries[0]));
    assert_eq!(chain.entry_at(2), None);
    assert_eq!(chain.previous_at(2), Some(&entries[1]));

    // Gap and broken prev_hash must be refused on incremental push.
    assert_eq!(
        chain
            .push(entries[3].clone(), &quorum, &TestHash)
            .unwrap_err(),
        FloorCustodyError::IncompleteChain { fence: 2 }
    );
    let mut bad_next = entries[2].clone();
    bad_next.prev_hash[0] ^= 0x01;
    assert_eq!(
        chain.push(bad_next, &quorum, &TestHash).unwrap_err(),
        FloorCustodyError::IncompleteChain { fence: 2 }
    );

    // Valid next entries append cleanly.
    chain.push(entries[2].clone(), &quorum, &TestHash).unwrap();
    chain.push(entries[3].clone(), &quorum, &TestHash).unwrap();
    assert_eq!(chain.as_slice(), entries.as_slice());
    assert_eq!(chain.last(), Some(&entries[3]));
    assert_eq!(chain.entry_at(3), Some(&entries[3]));
    assert_eq!(chain.previous_at(3), Some(&entries[2]));
}

#[test]
fn validated_deny_chain_verify_signed_floor_avoids_full_chain_rehash() {
    let quorum = floor_quorum();
    let short_entries = build_entries(2);
    let long_entries = build_entries(32);

    let short_chain =
        ValidatedDenyChain::from_entries(short_entries.clone(), &quorum, &TestHash).unwrap();
    let long_chain =
        ValidatedDenyChain::from_entries(long_entries.clone(), &quorum, &TestHash).unwrap();

    let short_signed = signed_statement_for(&quorum, short_entries.last().unwrap());
    let long_signed = signed_statement_for(&quorum, long_entries.last().unwrap());

    let counting = CountingDigest::new();
    short_chain
        .verify_signed_floor(&short_signed, &quorum, &counting, &verify_sig)
        .unwrap();
    let short_digests = counting.count();

    counting.reset();
    long_chain
        .verify_signed_floor(&long_signed, &quorum, &counting, &verify_sig)
        .unwrap();
    let long_digests = counting.count();

    // Only tip + predecessor are hashed (2 digests), independent of chain length.
    assert_eq!(short_digests, 2);
    assert_eq!(long_digests, short_digests);

    // Stateless verify_signed_floor remains intact and validates the full unvalidated slice.
    counting.reset();
    verify_signed_floor(&long_signed, &long_entries, &quorum, &counting, &verify_sig).unwrap();
    assert!(counting.count() >= long_entries.len());

    // Empty validated chain refuses verification with IncompleteChain { fence: 0 }.
    assert_eq!(
        ValidatedDenyChain::empty()
            .verify_signed_floor(&short_signed, &quorum, &TestHash, &verify_sig)
            .unwrap_err(),
        FloorCustodyError::IncompleteChain { fence: 0 }
    );
}

#[test]
fn floor_custodian_complete_extension_uses_constant_digests_on_normal_and_retry_paths() {
    let quorum = floor_quorum();
    let operator = quorum.operators[0].operator;
    let entries = build_entries(16);
    let counting = CountingDigest::new();

    let mut custodian = FloorCustodian::open(
        CountingStorage::default(),
        quorum,
        operator,
        &TestHash,
        &verify_sig,
    )
    .unwrap();

    let mut normal_at_1 = 0;
    let mut retry_at_1 = 0;
    let mut normal_at_15 = 0;
    let mut retry_at_15 = 0;

    for (index, entry) in entries.into_iter().enumerate() {
        let prepared = custodian.prepare_extension(entry, &TestHash).unwrap();
        let sig = sign_payload(&prepared.statement.encode().unwrap());

        counting.reset();
        custodian
            .complete_extension(&prepared, &sig, &counting, &verify_sig)
            .unwrap();
        let normal_digests = counting.count();

        // Retry the exact same completion to exercise the StorageFailure::AlreadyExists path.
        counting.reset();
        custodian
            .complete_extension(&prepared, &sig, &counting, &verify_sig)
            .unwrap();
        let retry_digests = counting.count();

        if index == 1 {
            normal_at_1 = normal_digests;
            retry_at_1 = retry_digests;
        } else if index == 15 {
            normal_at_15 = normal_digests;
            retry_at_15 = retry_digests;
        }
    }

    assert_eq!(normal_at_1, 3);
    assert_eq!(normal_at_15, normal_at_1);
    assert_eq!(retry_at_1, 5);
    assert_eq!(retry_at_15, retry_at_1);
}

#[test]
fn floor_custodian_resume_extension_skips_signed_prefix_and_advances_cursor() {
    let quorum = floor_quorum();
    let operator = quorum.operators[0].operator;
    let entries = build_entries(12);
    let mut storage = CountingStorage::default();

    let mut custodian = FloorCustodian::open(
        storage.clone(),
        quorum.clone(),
        operator,
        &TestHash,
        &verify_sig,
    )
    .unwrap();

    for entry in &entries[..10] {
        let prepared = custodian
            .prepare_extension(entry.clone(), &TestHash)
            .unwrap();
        let sig = sign_payload(&prepared.statement.encode().unwrap());
        custodian
            .complete_extension(&prepared, &sig, &TestHash, &verify_sig)
            .unwrap();
    }

    // Prepare fences 10 and 11 without signing them yet.
    let prepared_10 = custodian
        .prepare_extension(entries[10].clone(), &TestHash)
        .unwrap();
    let prepared_11 = custodian
        .prepare_extension(entries[11].clone(), &TestHash)
        .unwrap();

    // Open verifies 12 entries and 10 signed statements with O(N) digest work.
    let counting_open = CountingDigest::new();
    let mut custodian = FloorCustodian::open(
        storage.clone(),
        quorum,
        operator,
        &counting_open,
        &verify_sig,
    )
    .unwrap();
    // 11 (validate_exact_prefix) + 1 (tip) + 19 (10 signed statements: 1 + 9*2) = 31.
    assert_eq!(counting_open.count(), 31);

    // resume_extension must issue zero reads for fences 0..10 and return fence 10.
    storage.reset_reads();
    let resumed_10 = custodian.resume_extension(&TestHash).unwrap().unwrap();
    assert_eq!(resumed_10, prepared_10);
    let reads = storage.read_paths();
    assert_eq!(reads.len(), 1);
    assert!(
        reads[0].ends_with("/statements/000000000000000a"),
        "unexpected read path: {:?}",
        reads
    );

    // Externally commit fence 10's signed statement while signed_through is still 10.
    let sig_10 = sign_payload(&prepared_10.statement.encode().unwrap());
    let stmt_10_bytes = prepared_10.encode_signed(&sig_10).unwrap();
    let stmt_10_path = StoragePath::parse(reads[0].as_bytes()).unwrap();
    storage
        .create_exclusive(&stmt_10_path, &stmt_10_bytes)
        .unwrap();

    // resume_extension reads fence 10 (present), advances signed_through to 11,
    // reads fence 11 (NotFound), and returns fence 11 without reading fences 0..10.
    storage.reset_reads();
    let resumed_11 = custodian.resume_extension(&TestHash).unwrap().unwrap();
    assert_eq!(resumed_11, prepared_11);
    let reads = storage.read_paths();
    assert!(
        reads
            .iter()
            .all(|path| path.ends_with("/statements/000000000000000a")
                || path.ends_with("/statements/000000000000000b")),
        "unexpected read paths: {:?}",
        reads
    );
    assert!(reads
        .iter()
        .any(|path| path.ends_with("/statements/000000000000000b")));

    // A second resume_extension must start at fence 11 (proving signed_through advanced).
    storage.reset_reads();
    let resumed_11_again = custodian.resume_extension(&TestHash).unwrap().unwrap();
    assert_eq!(resumed_11_again, prepared_11);
    let reads = storage.read_paths();
    assert_eq!(reads.len(), 1);
    assert!(
        reads[0].ends_with("/statements/000000000000000b"),
        "expected only fence 11 read after cursor advance, got {:?}",
        reads
    );

    // Completing fence 11 leaves signed_through == chain.len(), so resume_extension issues 0 reads.
    let sig_11 = sign_payload(&prepared_11.statement.encode().unwrap());
    custodian
        .complete_extension(&prepared_11, &sig_11, &TestHash, &verify_sig)
        .unwrap();
    storage.reset_reads();
    assert_eq!(custodian.resume_extension(&TestHash).unwrap(), None);
    assert!(storage.read_paths().is_empty());
}

#[test]
fn floor_custodian_open_coalesces_directory_syncs_into_single_sync_dirs() {
    let quorum = floor_quorum();
    let operator = quorum.operators[0].operator;
    let entries = build_entries(2);
    let storage = CountingStorage::default();

    let mut custodian = FloorCustodian::open(
        storage.clone(),
        quorum.clone(),
        operator,
        &TestHash,
        &verify_sig,
    )
    .unwrap();
    let prepared_0 = custodian
        .prepare_extension(entries[0].clone(), &TestHash)
        .unwrap();

    // 1. Open with an unsigned entry (no signed statements): 1 sync_dirs([entries, head_parent]), 0 sync_dir.
    storage.reset_sync_and_create_counts();
    let mut reopened_unsigned = FloorCustodian::open(
        storage.clone(),
        quorum.clone(),
        operator,
        &TestHash,
        &verify_sig,
    )
    .unwrap();
    {
        let inner = storage.inner.borrow();
        assert_eq!(inner.create_single_calls, 0);
        assert_eq!(inner.create_batch_calls, 0);
        assert!(inner.sync_dir_calls.is_empty());
        assert_eq!(inner.sync_dirs_calls.len(), 1);
        assert_eq!(inner.sync_dirs_calls[0].len(), 2);
        assert!(inner.sync_dirs_calls[0][0].ends_with("/entries"));
        assert!(!inner.sync_dirs_calls[0][1].ends_with("/statements"));
    }

    // 2. Complete fence 0's signed statement and open again:
    //    1 sync_dirs([entries, statements, head_parent]), 0 sync_dir.
    let sig_0 = sign_payload(&prepared_0.statement.encode().unwrap());
    reopened_unsigned
        .complete_extension(&prepared_0, &sig_0, &TestHash, &verify_sig)
        .unwrap();
    storage.reset_sync_and_create_counts();
    let reopened_signed =
        FloorCustodian::open(storage.clone(), quorum, operator, &TestHash, &verify_sig).unwrap();
    assert_eq!(reopened_signed.current_fence(), Some(0));
    {
        let inner = storage.inner.borrow();
        assert_eq!(inner.create_single_calls, 0);
        assert_eq!(inner.create_batch_calls, 0);
        assert!(inner.sync_dir_calls.is_empty());
        assert_eq!(inner.sync_dirs_calls.len(), 1);
        assert_eq!(inner.sync_dirs_calls[0].len(), 3);
        assert!(inner.sync_dirs_calls[0][0].ends_with("/entries"));
        assert!(inner.sync_dirs_calls[0][1].ends_with("/statements"));
        assert!(!inner.sync_dirs_calls[0][2].ends_with("/entries"));
        assert!(!inner.sync_dirs_calls[0][2].ends_with("/statements"));
    }
}
