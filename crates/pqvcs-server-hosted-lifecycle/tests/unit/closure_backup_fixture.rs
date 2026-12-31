//! Deterministic bundle fixture and counting [`StorageFs`] wrapper for
//! closure-backup restore unit tests.

use std::collections::BTreeMap;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::{put_id_list, HashAlg, TypedId};
use pqvcs_server_foundation::storage::{
    BoundedReadError, CreateExclusiveOutcome, FenceToken, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath,
};
use pqvcs_server_hosted_lifecycle::closure_backup::{
    BackupInstallOutcome, BackupPaths, BoundaryMark, ClosureBackupStore, ClosureVerificationInput,
    CommittedPin, ReceiptSignatureVerifier, VerifiedCommittedFacts,
};
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_ops_core::group_boundary::{Descriptor, StorageRole, Tuple};
use pqvcs_server_ops_core::land_receipt::{LandReceiptV1, ReceiptPin};
use pqvcs_server_ops_core::redacted::{CapsuleItem, CapsuleVariant, Redacted};
use pqvcs_server_proofs_aux::merkle_projection::LeafCut;
use pqvcs_server_proofs_core::object_role_closure::{MarkerSignatureVerifier, ObjectClosurePins};
use pqvcs_server_proofs_core::proof_preimage::{
    encode_section12_body, encode_section6_body, ClosurePayload, DependencyCensus, NativeHasher,
    PreimageForm, PreimageItem,
};

const DOMAIN: [u8; 16] = [1; 16];
const JOURNAL_LOG: [u8; 16] = [2; 16];
const REPO: [u8; 16] = [3; 16];
const TARGET_LOG: [u8; 16] = [4; 16];
const GENERATION: u64 = 9;
const SIG_ALG: &[u8] = b"ML-DSA-87";
const RECEIPT_SIG: &[u8] = b"valid-receipt-signature";

fn u(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn n(v: usize) -> Vec<u8> {
    u32::try_from(v).unwrap_or(u32::MAX).to_be_bytes().to_vec()
}

fn b(bytes: &[u8]) -> Vec<u8> {
    [n(bytes.len()), bytes.to_vec()].concat()
}

fn wire_id(id: &TypedId) -> Vec<u8> {
    [b(id.alg.name()), b(&id.digest)].concat()
}

fn fake_hash(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; alg.width()];
    for (i, byte) in bytes.iter().enumerate() {
        out[i % alg.width()] ^= byte.rotate_left((i % 8) as u32);
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte ^= (i as u8).wrapping_mul(19).wrapping_add(7);
    }
    out
}

fn typed_id(bytes: &[u8]) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: fake_hash(HashAlg::Sha384, bytes),
    }
}

#[derive(Debug)]
struct TestHasher;

impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        Some(fake_hash(alg, bytes))
    }
}

static HASHER: TestHasher = TestHasher;

#[derive(Debug)]
struct AcceptMarkers;

impl MarkerSignatureVerifier for AcceptMarkers {
    fn verify_marker_signature(&self, _: &Redacted, _: &[u8], _: &[u8], _: &[u8]) -> Option<bool> {
        Some(true)
    }
}

#[derive(Debug)]
pub(super) struct AcceptReceipts {
    payload: Vec<u8>,
}

impl ReceiptSignatureVerifier for AcceptReceipts {
    fn verify_receipt_signature(
        &self,
        _: &LandReceiptV1,
        payload: &[u8],
        alg: &[u8],
        sig: &[u8],
    ) -> Option<bool> {
        Some(alg == SIG_ALG && sig == RECEIPT_SIG && payload == self.payload)
    }
}

fn land_receipt_payload() -> Vec<u8> {
    let sh = [
        b(b"pqvcs-profile-strict-v1"),
        b(SIG_ALG),
        [n(1), b(&[0x5e; 48])].concat(),
    ]
    .concat();
    [
        b"pqvcs/land-receipt/v1\0".to_vec(),
        sh,
        b(&DOMAIN),
        b(&REPO),
        b(&JOURNAL_LOG),
        b(&TARGET_LOG),
        u(8),
        u(6),
        wire_id(&TypedId::sha384_filled(0x20)),
        wire_id(&TypedId::sha384_filled(0x21)),
        wire_id(&TypedId::sha384_filled(0x22)),
        u(GENERATION),
        wire_id(&TypedId::sha384_filled(0x23)),
        b(&[0x30; 48]),
        u(3),
        u(1_000),
        u(500),
        u(1),
        u(1),
    ]
    .concat()
}

pub(super) struct BundleFixture {
    pub(super) capsule_bytes: Vec<u8>,
    census: DependencyCensus,
    pin: CommittedPin,
    profiles: ProfileSet,
    pub(super) objects: Vec<CapsuleItem>,
    pub(super) receipt: Option<PreimageItem>,
}

impl BundleFixture {
    pub(super) fn new(object_count: usize, include_receipt: bool) -> Self {
        let mut objects: Vec<CapsuleItem> = (0..object_count)
            .map(|idx| {
                let payload = format!("closure-object-payload-{idx:04}").into_bytes();
                CapsuleItem {
                    original: typed_id(&payload),
                    variant: CapsuleVariant::CasBytes(payload),
                }
            })
            .collect();
        objects.sort_by_key(|item| wire_id(&item.original));
        let object_ids: Vec<TypedId> = objects.iter().map(|i| i.original.clone()).collect();

        let closure_payload = ClosurePayload {
            objects: object_ids.clone(),
            decision_tuple: b"decision".to_vec(),
            time_material: Vec::new(),
            policy_payload: b"policy".to_vec(),
        }
        .encode()
        .expect("closure encodes");
        let closure = PreimageItem {
            seq: 41,
            form: PreimageForm::PbClosure,
            subject: typed_id(&closure_payload),
            payload: closure_payload,
            envelope: Vec::new(),
            packages: Vec::new(),
            evidence: Vec::new(),
        };
        let receipt = include_receipt.then(|| {
            let payload = land_receipt_payload();
            PreimageItem {
                seq: GENERATION,
                form: PreimageForm::NonTargetReceipt,
                subject: typed_id(&payload),
                payload,
                envelope: Vec::new(),
                packages: vec![Package {
                    role: Role::OriginalSubject,
                    signer: Digest48::from_array([0x5e; 48]),
                    sig_alg: SIG_ALG.to_vec(),
                    sig: RECEIPT_SIG.to_vec(),
                }],
                evidence: Vec::new(),
            }
        });

        let mut preimages = vec![closure.clone()];
        let mut census = DependencyCensus::default();
        census.closures.insert(closure.key());
        if let Some(ref r) = receipt {
            preimages.push(r.clone());
            census.non_target_receipts.insert(r.key());
        }
        preimages.sort_by_key(|i| (i.seq, i.form.code(), wire_id(&i.subject)));

        let section6 = encode_section6_body(&preimages).expect("section6");
        let section12 = encode_section12_body(&objects).expect("section12");
        let object_wire: Vec<u8> = object_ids.iter().flat_map(wire_id).collect();
        let manifest = [
            u(2),
            b(&DOMAIN),
            b(&REPO),
            wire_id(&TypedId::sha384_filled(0x51)),
            wire_id(&TypedId::sha384_filled(0x52)),
            u(GENERATION),
            u(7),
            n(object_ids.len()),
            object_wire,
            n(0),
        ]
        .concat();
        let manifest_hash = fake_hash(HashAlg::Sha384, &manifest);
        let mut capsule_bytes = [
            b"pqvcs/capsule/v1\0".to_vec(),
            u(2),
            b(&manifest),
            b(&manifest_hash),
            n(12),
        ]
        .concat();
        for kind in 1..=12u64 {
            let body = match kind {
                6 => section6.clone(),
                12 => section12.clone(),
                _ => n(0),
            };
            capsule_bytes.extend_from_slice(&u(kind));
            capsule_bytes.extend_from_slice(&b(&body));
        }

        let mut encoded_ids = Vec::new();
        put_id_list(&mut encoded_ids, &object_ids).expect("object list");
        let pin = CommittedPin {
            role: StorageRole::A,
            native_hash: HashAlg::Sha384,
            descriptor: Descriptor {
                old: Tuple {
                    count: 32,
                    end: 272,
                    root: vec![1; 48],
                },
                new: Tuple {
                    count: 64,
                    end: 528,
                    root: vec![2; 48],
                },
                deny_generation: 5,
            },
            mark: BoundaryMark::New,
            generation: GENERATION,
            projection: LeafCut {
                size: GENERATION,
                root: vec![3; 48],
            },
            object_closure: fake_hash(HashAlg::Sha384, &encoded_ids),
            closure: closure.key(),
        };
        Self {
            capsule_bytes,
            census,
            pin,
            profiles: ProfileSet::singleton(Profile::Strict),
            objects,
            receipt,
        }
    }

    pub(super) fn receipt_verifier(&self) -> AcceptReceipts {
        AcceptReceipts {
            payload: self
                .receipt
                .as_ref()
                .map(|r| r.payload.clone())
                .unwrap_or_default(),
        }
    }

    pub(super) fn verification_input<'a>(
        &'a self,
        receipts: &'a dyn ReceiptSignatureVerifier,
    ) -> ClosureVerificationInput<'a> {
        ClosureVerificationInput {
            pin: &self.pin,
            census: &self.census,
            profiles: &self.profiles,
            object_pins: ObjectClosurePins {
                native_hash: HashAlg::Sha384,
                journal_log: JOURNAL_LOG,
                target_log: TARGET_LOG,
                region: b"eu-west-1",
                regional_markers_enabled: true,
                journal_cut_size: self.pin.selected_tuple().count,
                journal_checkpoint: TypedId::sha384_filled(0x90),
            },
            receipt_pin: ReceiptPin {
                domain: DOMAIN,
                repo: REPO,
                journal_log: JOURNAL_LOG,
                repo_log: TARGET_LOG,
            },
            export_permitted: true,
            verified_boundary: VerifiedCommittedFacts {
                tuple: self.pin.selected_tuple().clone(),
                projection: self.pin.projection.clone(),
                object_closure: self.pin.object_closure.clone(),
                generation: self.pin.generation,
                closure: self.pin.closure.clone(),
            },
            hasher: &HASHER,
            marker_signatures: &AcceptMarkers,
            receipt_signatures: receipts,
            marker_facts: &[],
            historical_paths: &[],
            current_redactions: &[],
        }
    }
}

pub(super) fn test_paths() -> BackupPaths {
    BackupPaths::new(
        StoragePath::parse(b"backup/bundles").unwrap(),
        StoragePath::parse(b"backup/head.bin").unwrap(),
        StoragePath::parse(b"restore/objects").unwrap(),
        StoragePath::parse(b"restore/receipts").unwrap(),
        StoragePath::parse(b"restore/head.bin").unwrap(),
    )
    .unwrap()
}

#[derive(Default)]
pub(super) struct MemFs {
    pub(super) objects: BTreeMap<StoragePath, Vec<u8>>,
}

impl StorageFs for MemFs {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let bytes = self.objects.get(path).ok_or(StorageFailure::NotFound)?;
        let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if start > bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let slice = &bytes[start..];
        let count = slice.len().min(buf.len());
        buf[..count].copy_from_slice(&slice[..count]);
        Ok(count)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        if !self.objects.contains_key(path) {
            return Err(StorageFailure::NotFound);
        }
        Ok(StorageObjectMetadata {
            generation: 0,
            fence: FenceToken::new(1),
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        if self.objects.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.objects.insert(path.clone(), bytes.to_vec());
        Ok(())
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        if matches!(mode, PublishMode::NoReplace) && self.objects.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.objects.insert(path.clone(), bytes.to_vec());
        Ok(PublishReceipt {
            generation: 0,
            fence: FenceToken::new(1),
        })
    }

    fn sync_dir(&mut self, _: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }
}

pub(super) struct CountingFs<S> {
    pub(super) inner: S,
    read_bounded_calls: BTreeMap<StoragePath, usize>,
    pub(super) create_batch_calls: usize,
    pub(super) sync_dirs_calls: Vec<Vec<StoragePath>>,
    pub(super) truncate_batch_outcomes: bool,
}

impl<S> CountingFs<S> {
    pub(super) fn new(inner: S) -> Self {
        Self {
            inner,
            read_bounded_calls: BTreeMap::new(),
            create_batch_calls: 0,
            sync_dirs_calls: Vec::new(),
            truncate_batch_outcomes: false,
        }
    }

    pub(super) fn reset_counters(&mut self) {
        self.read_bounded_calls.clear();
        self.create_batch_calls = 0;
        self.sync_dirs_calls.clear();
    }

    pub(super) fn reads(&self, path: &StoragePath) -> usize {
        self.read_bounded_calls.get(path).copied().unwrap_or(0)
    }
}

impl<S: StorageFs> StorageFs for CountingFs<S> {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.inner.read_at(path, offset, buf)
    }

    fn read_object_bounded(
        &mut self,
        path: &StoragePath,
        start_offset: u64,
        max_bytes: usize,
        stop_at_limit: bool,
    ) -> Result<Vec<u8>, BoundedReadError> {
        *self.read_bounded_calls.entry(path.clone()).or_default() += 1;
        self.inner
            .read_object_bounded(path, start_offset, max_bytes, stop_at_limit)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.create_exclusive(path, bytes)
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        self.create_batch_calls += 1;
        let mut outcomes = self.inner.create_exclusive_batch(items)?;
        if self.truncate_batch_outcomes {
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
        self.inner.publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.sync_dir(path)
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        self.sync_dirs_calls
            .push(paths.iter().map(|p| (*p).clone()).collect());
        self.inner.sync_dirs(paths)
    }
}

pub(super) fn install_bundle(
    store: &mut ClosureBackupStore<CountingFs<MemFs>>,
    fixture: &BundleFixture,
) -> TypedId {
    let receipts = fixture.receipt_verifier();
    let input = fixture.verification_input(&receipts);
    match store
        .install_backup(&input, &fixture.capsule_bytes)
        .expect("install backup")
    {
        BackupInstallOutcome::Installed(report) => report.bundle,
        BackupInstallOutcome::AlreadyInstalled => panic!("expected fresh install"),
    }
}
