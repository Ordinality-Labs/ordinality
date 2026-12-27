//! Committed closure backup and restore primitives (M4 task 3.5).
//!
//! A backup is meaningful only at an exclusive committed boundary. This module
//! therefore pins the descriptor's old or new mark (never a mixture), the
//! committed closure generation, the exact projection cut, and the projection
//! body's object-closure digest. Verification closes the capsule exactly: the
//! form-5 closure preimage is the pinned object closure, section 12 closes raw
//! objects or authenticated redacted markers against the manifest, every form-4
//! receipt is decoded and signature-checked at the caller boundary, and no
//! unused or missing object/receipt/marker input is accepted.
//!
//! Restoring is deliberately replay-safe rather than destructive. Raw bytes
//! and marker packages are materialized as immutable capsule items first; only
//! after their parent directories synchronize is a compare-and-published
//! restore head written. Exact retries verify and complete the same pin. A
//! restore head for another old/new pin is never overwritten. Before any raw
//! object is accepted, the caller's replayed redaction fence is consulted: a
//! raw object with a current redaction fence is a resurrection attempt and is
//! refused even when the bytes are present in an otherwise well-formed older
//! backup.
//!
//! The module is sans-I/O in the usual core sense: hashing and signatures are
//! injected, while storage is the bounded compare-and-publish [`StorageFs`]
//! boundary. It does not decide redaction policy, legal-hold precedence, or
//! certificate lifecycle; those facts arrive through the verifier inputs.

use std::fmt;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    put_b, put_id, put_id_list, put_u64, HashAlg, Reader, TypedId,
};
use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};
use pqvcs_server_foundation::wire::{Reader as WireReader, WireError};
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_ops_core::envelope_v2::NativeHash;
use pqvcs_server_ops_core::group_boundary::{Descriptor, StorageRole, Tuple};
use pqvcs_server_ops_core::land_receipt::{self, LandReceiptV1, ReceiptPin};
use pqvcs_server_proofs_aux::merkle_projection::LeafCut;
use pqvcs_server_proofs_core::native_role_paths::HistoricalPathNeed;
use pqvcs_server_proofs_core::object_role_closure::{
    verify_object_role_closure, MarkerProofFacts, MarkerSignatureVerifier, ObjectClosureError,
    ObjectClosureInput, ObjectClosurePins, VerifiedObjectClosure, VerifiedObjectRole,
};
use pqvcs_server_proofs_core::proof_preimage::{
    verify_capsule, ClosurePayload, DependencyCensus, NativeHasher, OccurrenceKey, PreimageError,
    PreimageForm, ProofPreimageDictionary,
};
use pqvcs_wire::capsule::{self, SubjectKind};

/// Internal immutable backup-bundle magic. This is storage framing, not an admitted wire record.
pub const BACKUP_TAG: &[u8] = b"CBK1";
/// Internal mutable backup-head magic.
pub const BACKUP_HEAD_TAG: &[u8] = b"CBH1";
/// Internal mutable restore-head magic.
pub const RESTORE_HEAD_TAG: &[u8] = b"CRH1";
/// Largest accepted backup bundle in this storage primitive.
pub const MAX_BACKUP_BUNDLE_BYTES: usize = 16_777_216;
/// Largest accepted mutable head object.
pub const MAX_BACKUP_HEAD_BYTES: usize = 4096;
const READ_CHUNK_BYTES: usize = 65_536;

fn native_hash(alg: HashAlg) -> NativeHash {
    match alg {
        HashAlg::Sha384 => NativeHash::Sha384,
        HashAlg::Sha512 => NativeHash::Sha512,
    }
}

fn invalid_input(field: &'static str) -> ClosureBackupError {
    ClosureBackupError::InvalidInput(field)
}

fn lower_hex(bytes: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        if let Some(high) = HEX.get(usize::from(byte >> 4)) {
            out.push(*high);
        }
        if let Some(low) = HEX.get(usize::from(byte & 0x0f)) {
            out.push(*low);
        }
    }
    out
}

fn join_path(base: &StoragePath, segments: &[Vec<u8>]) -> Result<StoragePath, ClosureBackupError> {
    let mut bytes = base.as_bytes();
    for segment in segments {
        if !bytes.is_empty() {
            bytes.push(b'/');
        }
        bytes.extend_from_slice(segment);
    }
    StoragePath::parse(&bytes).map_err(|_| invalid_input("paths.tooLong"))
}

fn path_has_prefix(path: &StoragePath, directory: &StoragePath) -> bool {
    let path_bytes = path.as_bytes();
    let dir_bytes = directory.as_bytes();
    path_bytes.len() > dir_bytes.len()
        && path_bytes.starts_with(&dir_bytes)
        && path_bytes.get(dir_bytes.len()) == Some(&b'/')
}

fn paths_prefix_related(left: &StoragePath, right: &StoragePath) -> bool {
    path_has_prefix(left, right) || path_has_prefix(right, left)
}

fn object_key_segments(id: &TypedId) -> Vec<Vec<u8>> {
    vec![id.alg.name().to_vec(), lower_hex(&id.digest)]
}

fn occurrence_key_segments(key: &OccurrenceKey) -> Vec<Vec<u8>> {
    let form = match key.form {
        PreimageForm::ProjectedEntry => "projected-entry",
        PreimageForm::JournalSidecar => "journal-sidecar",
        PreimageForm::Evidence => "evidence",
        PreimageForm::NonTargetReceipt => "non-target-receipt",
        PreimageForm::PbClosure => "pb-closure",
    };
    let mut out = vec![key.seq.to_string().into_bytes(), form.as_bytes().to_vec()];
    out.extend(object_key_segments(&key.subject));
    out
}

/// Which descriptor mark a backup pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BoundaryMark {
    /// The descriptor's old committed tuple.
    Old,
    /// The descriptor's new committed tuple.
    New,
}

impl BoundaryMark {
    /// Wire discriminant.
    pub const fn code(self) -> u64 {
        match self {
            Self::Old => 1,
            Self::New => 2,
        }
    }

    fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Old),
            2 => Some(Self::New),
            _ => None,
        }
    }
}

/// The exclusive committed generation pinned by one backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedPin {
    /// Native storage role (native-A or native-B header shape).
    pub role: StorageRole,
    /// Native hash algorithm of the journal/projection family.
    pub native_hash: HashAlg,
    /// Complete old/new descriptor shape. The selected mark is exactly one side.
    pub descriptor: Descriptor,
    /// Which descriptor side this backup commits to.
    pub mark: BoundaryMark,
    /// Committed closure generation, also the sequence of the pinned form-5 closure.
    pub generation: u64,
    /// Exact projection Merkle cut at that committed generation.
    pub projection: LeafCut,
    /// PB object-closure digest at the committed generation. This digests the
    /// canonical object-ID list, not the whole form-5 payload.
    pub object_closure: Vec<u8>,
    /// Selected form-5 closure occurrence. Its sequence is a journal occurrence
    /// position and is deliberately independent of the backup generation.
    pub closure: OccurrenceKey,
}

impl CommittedPin {
    /// The tuple selected by `mark`.
    pub fn selected_tuple(&self) -> &Tuple {
        match self.mark {
            BoundaryMark::Old => &self.descriptor.old,
            BoundaryMark::New => &self.descriptor.new,
        }
    }

    fn validate(&self) -> Result<(), ClosureBackupError> {
        self.descriptor
            .encode(self.role, native_hash(self.native_hash))
            .map_err(|_| invalid_input("pin.descriptor"))?;
        if self.projection.root.len() != self.native_hash.width() {
            return Err(invalid_input("pin.projection.rootWidth"));
        }
        if self.object_closure.len() != self.native_hash.width() {
            return Err(invalid_input("pin.objectClosure.width"));
        }
        if self.closure.form != PreimageForm::PbClosure
            || self.closure.subject.alg != self.native_hash
            || self.closure.subject.digest.len() != self.native_hash.width()
        {
            return Err(invalid_input("pin.closure"));
        }
        Ok(())
    }
}

/// Independently verified committed-state facts bound to a backup pin.
///
/// The sans-I/O backup verifier cannot replay the journal or projection owner
/// again. Callers therefore supply the exact outputs those owners already
/// verified; backup certification compares every field before using the pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCommittedFacts {
    /// Verified committed journal tuple selected by the pin's old/new mark.
    pub tuple: Tuple,
    /// Verified exact projection cut at that boundary.
    pub projection: LeafCut,
    /// Verified digest of the canonical projection-body object-ID list.
    pub object_closure: Vec<u8>,
    /// Verified committed backup generation.
    pub generation: u64,
    /// Verified selected form-5 closure occurrence.
    pub closure: OccurrenceKey,
}

/// A replayed current redaction fence for one object.
///
/// The fence is deliberately only an object ID and tombstone generation. It is
/// produced by the redaction/tombstone replay owner before restore or upload;
/// backup verification consumes it and never treats the backup itself as proof
/// that an older raw object may become current again.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RedactionFence {
    /// Original object ID now fenced by a tombstone.
    pub object: TypedId,
    /// Tombstone generation established by replay.
    pub tombstone_generation: u64,
}

/// Pure detached land-receipt signature verification boundary.
///
/// Return `Some(true)` for a valid signature, `Some(false)` for an invalid
/// one, and `None` when the algorithm is unavailable. Implementations are
/// responsible for certificate resolution, usage and epoch checks outside the
/// sans-I/O core.
pub trait ReceiptSignatureVerifier: fmt::Debug {
    /// Verifies `signature` over the exact `land-receipt/v1` payload bytes.
    fn verify_receipt_signature(
        &self,
        receipt: &LandReceiptV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool>;
}

impl<F> ReceiptSignatureVerifier for F
where
    F: Fn(&LandReceiptV1, &[u8], &[u8], &[u8]) -> Option<bool> + fmt::Debug,
{
    fn verify_receipt_signature(
        &self,
        receipt: &LandReceiptV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        self(receipt, payload, algorithm, signature)
    }
}

/// Verification inputs shared by backup creation and restore.
pub struct ClosureVerificationInput<'a> {
    /// Expected committed old/new pin. Restore compares this to the decoded backup pin.
    pub pin: &'a CommittedPin,
    /// Exact dependency census required of the capsule.
    pub census: &'a DependencyCensus,
    /// Active signed-header profiles.
    pub profiles: &'a ProfileSet,
    /// Object-closure scope pins and capabilities.
    pub object_pins: ObjectClosurePins<'a>,
    /// Land-receipt scope pin used for every form-4 receipt.
    pub receipt_pin: ReceiptPin,
    /// Whether export/import purpose and ACL checks permit the closure.
    pub export_permitted: bool,
    /// Native hashing boundary.
    pub hasher: &'a dyn NativeHasher,
    /// Marker signature boundary.
    pub marker_signatures: &'a dyn MarkerSignatureVerifier,
    /// Receipt signature boundary.
    pub receipt_signatures: &'a dyn ReceiptSignatureVerifier,
    /// Independently verified boundary, projection and closure facts.
    pub verified_boundary: VerifiedCommittedFacts,
    /// Exact caller-established marker replay facts.
    pub marker_facts: &'a [MarkerProofFacts],
    /// Exact role-7 historical inclusion needs already accepted for the journal cut.
    pub historical_paths: &'a [HistoricalPathNeed<'a>],
    /// Current replayed redaction fences. Raw objects named here cannot be restored.
    pub current_redactions: &'a [RedactionFence],
}

impl fmt::Debug for ClosureVerificationInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClosureVerificationInput")
            .field("pin", &self.pin)
            .field("census", &self.census)
            .field("profiles", &self.profiles)
            .field("object_pins", &self.object_pins)
            .field("receipt_pin", &self.receipt_pin)
            .field("export_permitted", &self.export_permitted)
            .field("verified_boundary", &self.verified_boundary)
            .field("marker_facts", &self.marker_facts)
            .field("current_redactions", &self.current_redactions)
            .finish_non_exhaustive()
    }
}

/// A backup closure that passed all verification stages.
#[derive(Debug, Clone)]
pub struct VerifiedBackup {
    /// Pin verified for the backup.
    pub pin: CommittedPin,
    /// Exact proof dictionary decoded from sections 6 and 12.
    pub dictionary: ProofPreimageDictionary,
    /// Object assurance produced by section-12 closure verification.
    pub objects: VerifiedObjectClosure,
    /// Parsed form-5 closure payload named by the pin.
    pub closure: ClosurePayload,
    /// Number of verified form-4 receipts.
    pub receipt_count: usize,
}

/// Why closure verification, backup installation, or restore was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosureBackupError {
    /// Caller input is internally inconsistent before storage is touched.
    InvalidInput(&'static str),
    /// Capsule framing failed.
    Capsule(WireError),
    /// Proof-preimage census or codec failed.
    Preimage(PreimageError),
    /// Object role closure failed.
    ObjectClosure(ObjectClosureError),
    /// A land receipt failed to decode.
    Receipt(WireError),
    /// A receipt package shape is not the approved form-4 shape.
    ReceiptShape(&'static str),
    /// Receipt signature verification does not support the algorithm.
    ReceiptSignatureUnavailable,
    /// Receipt signature verification failed.
    ReceiptSignatureMismatch,
    /// The pinned form-5 closure occurrence is missing or ambiguous.
    ClosurePinMismatch(&'static str),
    /// The pinned object closure digest does not match the closure preimage subject.
    ObjectClosureDigestMismatch,
    /// The closure object-ID list does not exactly match the capsule manifest.
    ObjectClosureSetMismatch,
    /// The backup attempts to restore raw bytes for an object under a current redaction fence.
    RedactedResurrection,
    /// A backup/restore head or immutable bundle is absent.
    Missing(&'static str),
    /// Stored bytes are malformed.
    Corrupt(&'static str),
    /// The decoded backup pin differs from the caller's verified pin.
    PinMismatch,
    /// The mutable backup head cannot move backward or sideways to another pin at the same generation.
    BackupGenerationConflict,
    /// The restore head already names another backup pin and is never overwritten.
    RestorePinConflict,
    /// A compare-and-publish precondition was lost.
    PublicationConflict(StorageFailure),
    /// A storage operation failed.
    Storage(StorageFailure),
}

impl ClosureBackupError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR_BACKUP_INVALID_INPUT",
            Self::Capsule(_) => "ERR_BACKUP_CAPSULE_INVALID",
            Self::Preimage(error) => error.kind.code(),
            Self::ObjectClosure(error) => error.kind.code(),
            Self::Receipt(_) => "ERR_BACKUP_RECEIPT_INVALID",
            Self::ReceiptShape(_) => "ERR_BACKUP_RECEIPT_SHAPE",
            Self::ReceiptSignatureUnavailable => "ERR_BACKUP_RECEIPT_SIGNATURE_UNAVAILABLE",
            Self::ReceiptSignatureMismatch => "ERR_BACKUP_RECEIPT_SIGNATURE_MISMATCH",
            Self::ClosurePinMismatch(_) => "ERR_BACKUP_CLOSURE_PIN_MISMATCH",
            Self::ObjectClosureDigestMismatch => "ERR_BACKUP_OBJECT_CLOSURE_DIGEST_MISMATCH",
            Self::ObjectClosureSetMismatch => "ERR_BACKUP_OBJECT_CLOSURE_SET_MISMATCH",
            Self::RedactedResurrection => "ERR_BACKUP_REDACTED_RESURRECTION",
            Self::Missing(_) => "ERR_BACKUP_MISSING",
            Self::Corrupt(_) => "ERR_BACKUP_CORRUPT",
            Self::PinMismatch => "ERR_BACKUP_PIN_MISMATCH",
            Self::BackupGenerationConflict => "ERR_BACKUP_GENERATION_CONFLICT",
            Self::RestorePinConflict => "ERR_BACKUP_RESTORE_PIN_CONFLICT",
            Self::PublicationConflict(_) => "ERR_BACKUP_PUBLICATION_CONFLICT",
            Self::Storage(failure) => failure.code(),
        }
    }
}

impl fmt::Display for ClosureBackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(field) => write!(f, "{}:{field}", self.code()),
            Self::Capsule(error) | Self::Receipt(error) => write!(f, "{error}"),
            Self::Preimage(error) => write!(f, "{error}"),
            Self::ObjectClosure(error) => write!(f, "{error}"),
            Self::ReceiptShape(field) => write!(f, "{}:{field}", self.code()),
            Self::ClosurePinMismatch(field) => write!(f, "{}:{field}", self.code()),
            Self::Missing(field) | Self::Corrupt(field) => write!(f, "{}:{field}", self.code()),
            Self::PublicationConflict(failure) | Self::Storage(failure) => {
                write!(f, "{}:{failure}", self.code())
            }
            _ => f.write_str(self.code()),
        }
    }
}
impl std::error::Error for ClosureBackupError {}

fn typed_id_for(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    bytes: &[u8],
) -> Result<TypedId, ClosureBackupError> {
    let digest = hasher
        .hash(alg, bytes)
        .filter(|digest| digest.len() == alg.width())
        .ok_or(invalid_input("hash.unavailable"))?;
    Ok(TypedId { alg, digest })
}

fn verify_receipts(
    input: &ClosureVerificationInput<'_>,
    dictionary: &ProofPreimageDictionary,
) -> Result<usize, ClosureBackupError> {
    let mut count = 0usize;
    for item in &dictionary.preimages {
        if item.form != PreimageForm::NonTargetReceipt {
            continue;
        }
        let package = item
            .packages
            .first()
            .ok_or(ClosureBackupError::ReceiptShape("package.missing"))?;
        if item.packages.len() != 1 || package.role != Role::OriginalSubject {
            return Err(ClosureBackupError::ReceiptShape("package"));
        }
        let receipt = land_receipt::decode(&item.payload, input.profiles, &input.receipt_pin)
            .map_err(ClosureBackupError::Receipt)?;
        if package.sig_alg != receipt.header.algorithm {
            return Err(ClosureBackupError::ReceiptShape("sigAlg"));
        }
        if receipt.header.key_ids.first().map(<[u8; 48]>::as_slice)
            != Some(package.signer.as_bytes())
        {
            return Err(ClosureBackupError::ReceiptShape("signer"));
        }
        match input.receipt_signatures.verify_receipt_signature(
            &receipt,
            &item.payload,
            &package.sig_alg,
            &package.sig,
        ) {
            None => return Err(ClosureBackupError::ReceiptSignatureUnavailable),
            Some(false) => return Err(ClosureBackupError::ReceiptSignatureMismatch),
            Some(true) => {}
        }
        count = count.saturating_add(1);
    }
    Ok(count)
}

fn verify_land_target_receipt(
    input: &ClosureVerificationInput<'_>,
    capsule: &capsule::Capsule<'_>,
) -> Result<bool, ClosureBackupError> {
    if capsule.manifest.subject_kind != SubjectKind::Land {
        return Ok(false);
    }
    let item = capsule
        .section(1)
        .and_then(|section| section.items.first())
        .ok_or(ClosureBackupError::ReceiptShape("target.missing"))?;
    let mut signed = WireReader::new(item);
    let payload = signed
        .b("receiptPayload")
        .map_err(ClosureBackupError::Receipt)?;
    let sig_alg = signed
        .b("signatureAlgorithm")
        .map_err(ClosureBackupError::Receipt)?;
    let signature = signed.b("signature").map_err(ClosureBackupError::Receipt)?;
    signed.finish().map_err(ClosureBackupError::Receipt)?;
    if sig_alg.is_empty() || signature.is_empty() {
        return Err(ClosureBackupError::ReceiptShape("target.empty"));
    }
    let receipt = land_receipt::decode(payload, input.profiles, &input.receipt_pin)
        .map_err(ClosureBackupError::Receipt)?;
    if receipt.header.algorithm != sig_alg {
        return Err(ClosureBackupError::ReceiptShape("target.sigAlg"));
    }
    if receipt.entry != capsule.manifest.subject
        || receipt.tree != capsule.manifest.result
        || receipt.seq != capsule.manifest.seq
        || receipt.index != capsule.manifest.index
    {
        return Err(ClosureBackupError::ReceiptShape("target.binding"));
    }
    match input
        .receipt_signatures
        .verify_receipt_signature(&receipt, payload, sig_alg, signature)
    {
        None => return Err(ClosureBackupError::ReceiptSignatureUnavailable),
        Some(false) => return Err(ClosureBackupError::ReceiptSignatureMismatch),
        Some(true) => {}
    }
    Ok(true)
}

fn check_redaction_fences(
    input: &ClosureVerificationInput<'_>,
    objects: &VerifiedObjectClosure,
) -> Result<(), ClosureBackupError> {
    for fence in input.current_redactions {
        if fence.object.digest.len() != fence.object.alg.width() {
            return Err(invalid_input("redactionFence.width"));
        }
    }
    for object in &objects.objects {
        if object.role == VerifiedObjectRole::RawContent
            && input
                .current_redactions
                .iter()
                .any(|fence| fence.object == object.original)
        {
            return Err(ClosureBackupError::RedactedResurrection);
        }
    }
    Ok(())
}

/// Verifies a capsule as the complete object/receipt/marker closure of `pin`.
///
/// Verification is exact in both directions: missing closure input is
/// incomplete, and unused objects, preimages or marker facts are refused. The
/// pinned form-5 occurrence is unique, its sequence is the committed closure
/// generation, and its subject digest is the PB object-closure digest. The
/// closure's object-ID list must equal the capsule manifest set. A raw object
/// under a current redaction fence is refused before it can be restored.
pub fn verify_backup_closure(
    input: &ClosureVerificationInput<'_>,
    capsule_bytes: &[u8],
) -> Result<VerifiedBackup, ClosureBackupError> {
    input.pin.validate()?;
    if input.object_pins.native_hash != input.pin.native_hash {
        return Err(invalid_input("objectPins.nativeHash"));
    }
    let capsule = capsule::decode(capsule_bytes).map_err(ClosureBackupError::Capsule)?;
    let manifest_hash = input
        .hasher
        .hash(HashAlg::Sha384, capsule.manifest_bytes)
        .filter(|digest| digest.len() == 48)
        .ok_or(invalid_input("hash.sha384.unavailable"))?;
    if manifest_hash.as_slice() != capsule.manifest_hash {
        return Err(invalid_input("capsule.manifestHash"));
    }
    let dictionary = verify_capsule(&capsule, input.census, input.hasher)
        .map_err(ClosureBackupError::Preimage)?;

    let facts = &input.verified_boundary;
    if facts.tuple != *input.pin.selected_tuple() {
        return Err(ClosureBackupError::ClosurePinMismatch("boundary.tuple"));
    }
    if facts.projection != input.pin.projection {
        return Err(ClosureBackupError::ClosurePinMismatch("projection"));
    }
    if facts.object_closure != input.pin.object_closure {
        return Err(ClosureBackupError::ObjectClosureDigestMismatch);
    }
    if facts.generation != input.pin.generation {
        return Err(ClosureBackupError::ClosurePinMismatch("generation"));
    }
    if facts.closure != input.pin.closure {
        return Err(ClosureBackupError::ClosurePinMismatch("closure"));
    }
    if input.object_pins.journal_cut_size != input.pin.selected_tuple().count {
        return Err(ClosureBackupError::ClosurePinMismatch("journalCut"));
    }
    if input.pin.closure.form != PreimageForm::PbClosure
        || input.pin.closure.subject.alg != input.pin.native_hash
        || !input.census.closures.contains(&input.pin.closure)
    {
        return Err(ClosureBackupError::ClosurePinMismatch("closure"));
    }
    let closure_item = dictionary
        .preimages
        .iter()
        .find(|item| item.form == PreimageForm::PbClosure && item.key() == input.pin.closure)
        .ok_or(ClosureBackupError::ClosurePinMismatch("preimage"))?;
    let closure =
        ClosurePayload::decode(&closure_item.payload).map_err(ClosureBackupError::Preimage)?;
    let mut object_list = Vec::new();
    put_id_list(&mut object_list, &closure.objects)
        .map_err(|_| invalid_input("closure.objects.encode"))?;
    let object_closure = input
        .hasher
        .hash(input.pin.native_hash, &object_list)
        .filter(|digest| digest.len() == input.pin.native_hash.width())
        .ok_or(invalid_input("hash.pin.unavailable"))?;
    if object_closure != input.pin.object_closure {
        return Err(ClosureBackupError::ObjectClosureDigestMismatch);
    }

    let object_input = ObjectClosureInput {
        capsule: &capsule,
        profiles: input.profiles,
        pins: input.object_pins.clone(),
        export_permitted: input.export_permitted,
        hasher: input.hasher,
        marker_signatures: input.marker_signatures,
        marker_facts: input.marker_facts,
        historical_paths: input.historical_paths,
    };
    let target_receipt = verify_land_target_receipt(input, &capsule)?;
    let objects =
        verify_object_role_closure(&object_input).map_err(ClosureBackupError::ObjectClosure)?;
    check_redaction_fences(input, &objects)?;
    let receipt_count =
        verify_receipts(input, &dictionary)?.saturating_add(usize::from(target_receipt));

    Ok(VerifiedBackup {
        pin: input.pin.clone(),
        dictionary,
        objects,
        closure,
        receipt_count,
    })
}

fn put_tuple(out: &mut Vec<u8>, tuple: &Tuple) -> Result<(), ClosureBackupError> {
    put_u64(out, tuple.count);
    put_u64(out, tuple.end);
    put_b(out, &tuple.root).map_err(|_| invalid_input("tuple.encode"))?;
    Ok(())
}

fn read_tuple(reader: &mut Reader<'_>) -> Result<Tuple, ClosureBackupError> {
    Ok(Tuple {
        count: reader
            .u64()
            .map_err(|_| ClosureBackupError::Corrupt("tuple.count"))?,
        end: reader
            .u64()
            .map_err(|_| ClosureBackupError::Corrupt("tuple.end"))?,
        root: reader
            .b()
            .map_err(|_| ClosureBackupError::Corrupt("tuple.root"))?
            .bytes
            .to_vec(),
    })
}

fn encode_pin(out: &mut Vec<u8>, pin: &CommittedPin) -> Result<(), ClosureBackupError> {
    pin.validate()?;
    put_u64(
        out,
        match pin.role {
            StorageRole::A => 1,
            StorageRole::B => 2,
        },
    );
    put_u64(
        out,
        match pin.native_hash {
            HashAlg::Sha384 => 384,
            HashAlg::Sha512 => 512,
        },
    );
    put_tuple(out, &pin.descriptor.old)?;
    put_tuple(out, &pin.descriptor.new)?;
    put_u64(out, pin.descriptor.deny_generation);
    put_u64(out, pin.mark.code());
    put_u64(out, pin.generation);
    put_u64(out, pin.projection.size);
    put_b(out, &pin.projection.root).map_err(|_| invalid_input("projection.encode"))?;
    put_b(out, &pin.object_closure).map_err(|_| invalid_input("objectClosure.encode"))?;
    put_u64(out, pin.closure.seq);
    put_id(out, &pin.closure.subject).map_err(|_| invalid_input("closure.encode"))?;
    Ok(())
}

fn decode_pin(reader: &mut Reader<'_>) -> Result<CommittedPin, ClosureBackupError> {
    let role = match reader
        .u64()
        .map_err(|_| ClosureBackupError::Corrupt("pin.role"))?
    {
        1 => StorageRole::A,
        2 => StorageRole::B,
        _ => return Err(ClosureBackupError::Corrupt("pin.role")),
    };
    let native_hash = match reader
        .u64()
        .map_err(|_| ClosureBackupError::Corrupt("pin.hash"))?
    {
        384 => HashAlg::Sha384,
        512 => HashAlg::Sha512,
        _ => return Err(ClosureBackupError::Corrupt("pin.hash")),
    };
    let old = read_tuple(reader)?;
    let new = read_tuple(reader)?;
    let deny_generation = reader
        .u64()
        .map_err(|_| ClosureBackupError::Corrupt("pin.denyGeneration"))?;
    let mark = BoundaryMark::from_code(
        reader
            .u64()
            .map_err(|_| ClosureBackupError::Corrupt("pin.mark"))?,
    )
    .ok_or(ClosureBackupError::Corrupt("pin.mark"))?;
    let generation = reader
        .u64()
        .map_err(|_| ClosureBackupError::Corrupt("pin.generation"))?;
    let projection_size = reader
        .u64()
        .map_err(|_| ClosureBackupError::Corrupt("pin.projection.size"))?;
    let projection_root = reader
        .b()
        .map_err(|_| ClosureBackupError::Corrupt("pin.projection.root"))?
        .bytes
        .to_vec();
    let object_closure = reader
        .b()
        .map_err(|_| ClosureBackupError::Corrupt("pin.objectClosure"))?
        .bytes
        .to_vec();
    let closure_seq = reader
        .u64()
        .map_err(|_| ClosureBackupError::Corrupt("pin.closure.seq"))?;
    let closure_subject = reader
        .id()
        .map_err(|_| ClosureBackupError::Corrupt("pin.closure.subject"))?;
    let pin = CommittedPin {
        role,
        native_hash,
        descriptor: Descriptor {
            old,
            new,
            deny_generation,
        },
        mark,
        generation,
        projection: LeafCut {
            size: projection_size,
            root: projection_root,
        },
        object_closure,
        closure: OccurrenceKey {
            seq: closure_seq,
            form: PreimageForm::PbClosure,
            subject: closure_subject,
        },
    };
    pin.validate()?;
    Ok(pin)
}

/// Encodes one immutable backup bundle.
pub fn encode_backup_bundle(
    pin: &CommittedPin,
    capsule_bytes: &[u8],
) -> Result<Vec<u8>, ClosureBackupError> {
    let mut out = Vec::from(BACKUP_TAG);
    encode_pin(&mut out, pin)?;
    put_b(&mut out, capsule_bytes).map_err(|_| invalid_input("capsule.encode"))?;
    if out.len() > MAX_BACKUP_BUNDLE_BYTES {
        return Err(invalid_input("capsule.tooLarge"));
    }
    Ok(out)
}

/// Decodes one immutable backup bundle and returns its pin and exact capsule bytes.
pub fn decode_backup_bundle(bytes: &[u8]) -> Result<(CommittedPin, Vec<u8>), ClosureBackupError> {
    if bytes.len() > MAX_BACKUP_BUNDLE_BYTES {
        return Err(ClosureBackupError::Corrupt("bundle.tooLarge"));
    }
    let mut reader = Reader::new(bytes);
    reader
        .tag(BACKUP_TAG)
        .map_err(|_| ClosureBackupError::Corrupt("bundle.tag"))?;
    let pin = decode_pin(&mut reader)?;
    let capsule_bytes = reader
        .b()
        .map_err(|_| ClosureBackupError::Corrupt("bundle.capsule"))?
        .bytes
        .to_vec();
    reader
        .finish()
        .map_err(|_| ClosureBackupError::Corrupt("bundle.trailing"))?;
    Ok((pin, capsule_bytes))
}

/// Mutable backup-head payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupHead {
    /// Committed generation of the selected backup.
    pub generation: u64,
    /// Native typed digest of the immutable bundle bytes.
    pub bundle: TypedId,
}

impl BackupHead {
    #[doc(hidden)]
    pub fn encode(&self) -> Result<Vec<u8>, ClosureBackupError> {
        if self.bundle.digest.len() != self.bundle.alg.width() {
            return Err(invalid_input("head.bundle.width"));
        }
        let mut out = Vec::from(BACKUP_HEAD_TAG);
        put_u64(&mut out, self.generation);
        put_id(&mut out, &self.bundle).map_err(|_| invalid_input("head.bundle.encode"))?;
        Ok(out)
    }

    #[doc(hidden)]
    pub fn decode(bytes: &[u8]) -> Result<Self, ClosureBackupError> {
        if bytes.len() > MAX_BACKUP_HEAD_BYTES {
            return Err(ClosureBackupError::Corrupt("backupHead.tooLarge"));
        }
        let mut reader = Reader::new(bytes);
        reader
            .tag(BACKUP_HEAD_TAG)
            .map_err(|_| ClosureBackupError::Corrupt("backupHead.tag"))?;
        let generation = reader
            .u64()
            .map_err(|_| ClosureBackupError::Corrupt("backupHead.generation"))?;
        let bundle = reader
            .id()
            .map_err(|_| ClosureBackupError::Corrupt("backupHead.bundle"))?;
        if bundle.digest.len() != bundle.alg.width() {
            return Err(ClosureBackupError::Corrupt("backupHead.bundle.width"));
        }
        reader
            .finish()
            .map_err(|_| ClosureBackupError::Corrupt("backupHead.trailing"))?;
        Ok(Self { generation, bundle })
    }
}

/// Mutable restore-head payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreHead {
    /// Committed generation restored at this target.
    pub generation: u64,
    /// Backup bundle digest.
    pub bundle: TypedId,
    /// PB object-closure digest restored by the bundle.
    pub object_closure: Vec<u8>,
}

impl RestoreHead {
    #[doc(hidden)]
    pub fn encode(&self) -> Result<Vec<u8>, ClosureBackupError> {
        if self.bundle.digest.len() != self.bundle.alg.width() {
            return Err(invalid_input("restoreHead.bundle.width"));
        }
        let mut out = Vec::from(RESTORE_HEAD_TAG);
        put_u64(&mut out, self.generation);
        put_id(&mut out, &self.bundle).map_err(|_| invalid_input("restoreHead.bundle.encode"))?;
        put_b(&mut out, &self.object_closure)
            .map_err(|_| invalid_input("restoreHead.objectClosure.encode"))?;
        Ok(out)
    }

    #[doc(hidden)]
    pub fn decode(bytes: &[u8]) -> Result<Self, ClosureBackupError> {
        if bytes.len() > MAX_BACKUP_HEAD_BYTES {
            return Err(ClosureBackupError::Corrupt("restoreHead.tooLarge"));
        }
        let mut reader = Reader::new(bytes);
        reader
            .tag(RESTORE_HEAD_TAG)
            .map_err(|_| ClosureBackupError::Corrupt("restoreHead.tag"))?;
        let generation = reader
            .u64()
            .map_err(|_| ClosureBackupError::Corrupt("restoreHead.generation"))?;
        let bundle = reader
            .id()
            .map_err(|_| ClosureBackupError::Corrupt("restoreHead.bundle"))?;
        let object_closure = reader
            .b()
            .map_err(|_| ClosureBackupError::Corrupt("restoreHead.objectClosure"))?
            .bytes
            .to_vec();
        reader
            .finish()
            .map_err(|_| ClosureBackupError::Corrupt("restoreHead.trailing"))?;
        if bundle.digest.len() != bundle.alg.width() {
            return Err(ClosureBackupError::Corrupt("restoreHead.bundle.width"));
        }
        Ok(Self {
            generation,
            bundle,
            object_closure,
        })
    }
}

/// Storage paths used by the backup primitive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupPaths {
    bundle_directory: StoragePath,
    backup_head: StoragePath,
    object_directory: StoragePath,
    receipt_directory: StoragePath,
    restore_head: StoragePath,
}

impl BackupPaths {
    /// Constructs distinct paths. Directories may be root only when all file
    /// paths remain outside root and distinct.
    pub fn new(
        bundle_directory: StoragePath,
        backup_head: StoragePath,
        object_directory: StoragePath,
        receipt_directory: StoragePath,
        restore_head: StoragePath,
    ) -> Result<Self, ClosureBackupError> {
        if backup_head.is_root() || restore_head.is_root() {
            return Err(invalid_input("paths.rootFile"));
        }
        if bundle_directory.is_root() || object_directory.is_root() || receipt_directory.is_root() {
            return Err(invalid_input("paths.rootDirectory"));
        }
        if backup_head == restore_head
            || paths_prefix_related(&backup_head, &restore_head)
            || object_directory == receipt_directory
            || bundle_directory == object_directory
            || bundle_directory == receipt_directory
        {
            return Err(invalid_input("paths.distinct"));
        }
        for directory in [&bundle_directory, &object_directory, &receipt_directory] {
            for head in [&backup_head, &restore_head] {
                if head == directory
                    || path_has_prefix(head, directory)
                    || path_has_prefix(directory, head)
                {
                    return Err(invalid_input("paths.headInDirectory"));
                }
            }
        }
        if paths_prefix_related(&bundle_directory, &object_directory)
            || paths_prefix_related(&bundle_directory, &receipt_directory)
            || paths_prefix_related(&object_directory, &receipt_directory)
        {
            return Err(invalid_input("paths.nested"));
        }
        Ok(Self {
            bundle_directory,
            backup_head,
            object_directory,
            receipt_directory,
            restore_head,
        })
    }

    /// Immutable bundle path for a typed digest.
    pub fn bundle_path(&self, bundle: &TypedId) -> Result<StoragePath, ClosureBackupError> {
        join_path(&self.bundle_directory, &object_key_segments(bundle))
    }

    /// Restored object path for its typed object ID in the selected bundle namespace.
    pub fn object_path(
        &self,
        bundle: &TypedId,
        object: &TypedId,
    ) -> Result<StoragePath, ClosureBackupError> {
        let mut segments = object_key_segments(bundle);
        segments.extend(object_key_segments(object));
        join_path(&self.object_directory, &segments)
    }

    /// Restored receipt path for its preimage occurrence in the selected bundle namespace.
    pub fn receipt_path(
        &self,
        bundle: &TypedId,
        key: &OccurrenceKey,
    ) -> Result<StoragePath, ClosureBackupError> {
        let mut segments = object_key_segments(bundle);
        segments.extend(occurrence_key_segments(key));
        join_path(&self.receipt_directory, &segments)
    }

    /// Mutable backup head path.
    pub const fn backup_head(&self) -> &StoragePath {
        &self.backup_head
    }

    /// Mutable restore head path.
    pub const fn restore_head(&self) -> &StoragePath {
        &self.restore_head
    }
}

/// Report for installing a backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInstallReport {
    /// Whether the immutable bundle object was newly created.
    pub bundle_created: bool,
    /// Backup-head publication receipt, or `None` when the exact head was already installed.
    pub head_receipt: Option<PublishReceipt>,
    /// Digest of the immutable bundle.
    pub bundle: TypedId,
}

/// Backup installation outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupInstallOutcome {
    /// The bundle was written and the backup head now selects it.
    Installed(BackupInstallReport),
    /// The exact same bundle and generation were already selected.
    AlreadyInstalled,
}

/// Report for a restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    /// Number of object items verified in the restore area.
    pub object_count: usize,
    /// Number of receipt items verified in the restore area.
    pub receipt_count: usize,
    /// Restore-head publication receipt, or `None` for an exact retry.
    pub head_receipt: Option<PublishReceipt>,
}

/// Restore outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// Restore completed and published its exclusive head.
    Restored(RestoreReport),
    /// The same restore had already completed and was revalidated exactly.
    AlreadyRestored(RestoreReport),
}

/// Read-only restore preflight facts for the currently selected backup.
///
/// The semantic object, receipt, tombstone and closure predicates are verified
/// before this value is returned. No restore object, receipt or head mutation
/// is performed while constructing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePreflight {
    /// Selected backup generation.
    pub generation: u64,
    /// Immutable backup bundle selected by the durable backup head.
    pub bundle: TypedId,
    /// Objects the exact restore must materialize.
    pub object_count: usize,
    /// Non-target receipts the exact restore must materialize.
    pub receipt_count: usize,
    /// Verified object-closure digest pinned into the restore head.
    pub object_closure: Vec<u8>,
}

/// Compare-and-publish closure backup storage primitive.
#[derive(Debug)]
pub struct ClosureBackupStore<S> {
    storage: S,
    paths: BackupPaths,
}

impl<S: StorageFs> ClosureBackupStore<S> {
    /// Constructs the primitive over caller-owned storage.
    pub const fn new(storage: S, paths: BackupPaths) -> Self {
        Self { storage, paths }
    }

    /// Borrows storage for test or adapter inspection.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutably borrows storage for test or adapter control.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the primitive and returns storage.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Installs a verified capsule as an immutable backup and advances the
    /// mutable backup head only to a newer committed generation.
    pub fn install_backup(
        &mut self,
        input: &ClosureVerificationInput<'_>,
        capsule_bytes: &[u8],
    ) -> Result<BackupInstallOutcome, ClosureBackupError> {
        verify_backup_closure(input, capsule_bytes)?;
        let bundle_bytes = encode_backup_bundle(input.pin, capsule_bytes)?;
        let bundle = typed_id_for(input.hasher, input.pin.native_hash, &bundle_bytes)?;
        let head = BackupHead {
            generation: input.pin.generation,
            bundle: bundle.clone(),
        };
        let head_bytes = head.encode()?;
        let head_path = self.paths.backup_head().clone();

        enum HeadUpdate {
            Create,
            Replace(pqvcs_server_foundation::storage::StorageObjectMetadata),
        }

        let metadata = match self.storage.stat(&head_path) {
            Ok(metadata) => Some(metadata),
            Err(StorageFailure::NotFound) => None,
            Err(error) => return Err(ClosureBackupError::Storage(error)),
        };
        let update = match metadata {
            None => HeadUpdate::Create,
            Some(metadata) => {
                let existing_bytes = self
                    .read_optional(&head_path, MAX_BACKUP_HEAD_BYTES)?
                    .ok_or(ClosureBackupError::Missing("backupHead"))?;
                let existing = BackupHead::decode(&existing_bytes)?;
                if existing == head {
                    let bundle_path = self.paths.bundle_path(&bundle)?;
                    let stored = self
                        .read_optional(&bundle_path, MAX_BACKUP_BUNDLE_BYTES)?
                        .ok_or(ClosureBackupError::Missing("bundle"))?;
                    if typed_id_for(input.hasher, bundle.alg, &stored)? != bundle {
                        return Err(ClosureBackupError::Corrupt("bundle.digest"));
                    }
                    let (stored_pin, stored_capsule) = decode_backup_bundle(&stored)?;
                    if stored_pin != *input.pin || stored_capsule != capsule_bytes {
                        return Err(ClosureBackupError::PinMismatch);
                    }
                    self.verify_exact_object(&head_path, &head_bytes)?;
                    self.storage
                        .sync_dir(&head_path.parent())
                        .map_err(ClosureBackupError::Storage)?;
                    return Ok(BackupInstallOutcome::AlreadyInstalled);
                }
                if existing.generation >= head.generation {
                    return Err(ClosureBackupError::BackupGenerationConflict);
                }
                HeadUpdate::Replace(metadata)
            }
        };

        // Only after the generation precondition is known to be admissible do
        // we create new durable bytes. A refused sideways/old pin therefore
        // leaves backup storage byte-for-byte unchanged.
        let bundle_path = self.paths.bundle_path(&bundle)?;
        let bundle_created = self.write_immutable(&bundle_path, &bundle_bytes)?;
        let receipt = match update {
            HeadUpdate::Create => self
                .storage
                .publish(&head_path, &head_bytes, PublishMode::NoReplace)
                .map_err(publication_error)?,
            HeadUpdate::Replace(metadata) => self
                .storage
                .publish(
                    &head_path,
                    &head_bytes,
                    PublishMode::ReplaceExpected {
                        generation: metadata.generation,
                        fence: metadata.fence,
                    },
                )
                .map_err(publication_error)?,
        };
        self.verify_exact_object(&head_path, &head_bytes)?;
        self.storage
            .sync_dir(&head_path.parent())
            .map_err(ClosureBackupError::Storage)?;

        Ok(BackupInstallOutcome::Installed(BackupInstallReport {
            bundle_created,
            head_receipt: Some(receipt),
            bundle,
        }))
    }

    /// Verifies the currently selected backup and returns the exact restore
    /// plan facts without performing any restore mutation.
    ///
    /// This is the semantic preflight used by operations automation. It reads
    /// the durable backup head, authenticates the selected immutable bundle,
    /// validates manifest pin equality and verifies object, receipt, tombstone
    /// and dependency closure through [`verify_backup_closure`]. The restore
    /// area is not created, replaced or synchronized.
    pub fn preflight_restore(
        &mut self,
        input: &ClosureVerificationInput<'_>,
    ) -> Result<RestorePreflight, ClosureBackupError> {
        let backup_head_path = self.paths.backup_head().clone();
        let backup_head_bytes = self
            .read_optional(&backup_head_path, MAX_BACKUP_HEAD_BYTES)?
            .ok_or(ClosureBackupError::Missing("backupHead"))?;
        let backup_head = BackupHead::decode(&backup_head_bytes)?;
        if backup_head.generation != input.pin.generation {
            return Err(ClosureBackupError::PinMismatch);
        }
        let bundle_path = self.paths.bundle_path(&backup_head.bundle)?;
        let bundle_bytes = self
            .read_optional(&bundle_path, MAX_BACKUP_BUNDLE_BYTES)?
            .ok_or(ClosureBackupError::Missing("bundle"))?;
        let bundle_check = typed_id_for(input.hasher, backup_head.bundle.alg, &bundle_bytes)?;
        if bundle_check != backup_head.bundle {
            return Err(ClosureBackupError::Corrupt("bundle.digest"));
        }
        let (stored_pin, capsule_bytes) = decode_backup_bundle(&bundle_bytes)?;
        if stored_pin != *input.pin {
            return Err(ClosureBackupError::PinMismatch);
        }
        let verified = verify_backup_closure(input, &capsule_bytes)?;
        Ok(RestorePreflight {
            generation: input.pin.generation,
            bundle: backup_head.bundle,
            object_count: verified.dictionary.objects.len(),
            receipt_count: verified.receipt_count,
            object_closure: input.pin.object_closure.clone(),
        })
    }

    /// Restores the currently selected backup into the exclusive restore area.
    pub fn restore_backup(
        &mut self,
        input: &ClosureVerificationInput<'_>,
    ) -> Result<RestoreOutcome, ClosureBackupError> {
        let backup_head_path = self.paths.backup_head().clone();
        let backup_head_bytes = self
            .read_optional(&backup_head_path, MAX_BACKUP_HEAD_BYTES)?
            .ok_or(ClosureBackupError::Missing("backupHead"))?;
        let backup_head = BackupHead::decode(&backup_head_bytes)?;
        if backup_head.generation != input.pin.generation {
            return Err(ClosureBackupError::PinMismatch);
        }
        let bundle_path = self.paths.bundle_path(&backup_head.bundle)?;
        let bundle_bytes = self
            .read_optional(&bundle_path, MAX_BACKUP_BUNDLE_BYTES)?
            .ok_or(ClosureBackupError::Missing("bundle"))?;
        let bundle_check = typed_id_for(input.hasher, backup_head.bundle.alg, &bundle_bytes)?;
        if bundle_check != backup_head.bundle {
            return Err(ClosureBackupError::Corrupt("bundle.digest"));
        }
        let (stored_pin, capsule_bytes) = decode_backup_bundle(&bundle_bytes)?;
        if stored_pin != *input.pin {
            return Err(ClosureBackupError::PinMismatch);
        }
        let verified = verify_backup_closure(input, &capsule_bytes)?;

        let restore_head = RestoreHead {
            generation: input.pin.generation,
            bundle: backup_head.bundle.clone(),
            object_closure: input.pin.object_closure.clone(),
        };
        let restore_head_bytes = restore_head.encode()?;
        let restore_head_path = self.paths.restore_head().clone();
        if let Some(existing_bytes) =
            self.read_optional(&restore_head_path, MAX_BACKUP_HEAD_BYTES)?
        {
            let existing_head = RestoreHead::decode(&existing_bytes)?;
            if existing_head != restore_head {
                return Err(ClosureBackupError::RestorePinConflict);
            }
            self.validate_materialized(&backup_head.bundle, &verified)?;
            self.verify_exact_object(&restore_head_path, &restore_head_bytes)?;
            self.storage
                .sync_dir(&restore_head_path.parent())
                .map_err(ClosureBackupError::Storage)?;
            return Ok(RestoreOutcome::AlreadyRestored(RestoreReport {
                object_count: verified.dictionary.objects.len(),
                receipt_count: verified.receipt_count,
                head_receipt: None,
            }));
        }

        for object in &verified.dictionary.objects {
            let encoded = object
                .encode()
                .map_err(|_| invalid_input("object.encode"))?;
            let path = self
                .paths
                .object_path(&backup_head.bundle, &object.original)?;
            self.write_immutable(&path, &encoded)?;
        }
        let object_dir = self.paths.object_directory.clone();
        self.storage
            .sync_dir(&object_dir)
            .map_err(ClosureBackupError::Storage)?;

        for item in &verified.dictionary.preimages {
            if item.form != PreimageForm::NonTargetReceipt {
                continue;
            }
            let encoded = item.encode().map_err(ClosureBackupError::Preimage)?;
            let path = self.paths.receipt_path(&backup_head.bundle, &item.key())?;
            self.write_immutable(&path, &encoded)?;
        }
        let receipt_dir = self.paths.receipt_directory.clone();
        self.storage
            .sync_dir(&receipt_dir)
            .map_err(ClosureBackupError::Storage)?;

        self.validate_materialized(&backup_head.bundle, &verified)?;
        let receipt = self
            .storage
            .publish(
                &restore_head_path,
                &restore_head_bytes,
                PublishMode::NoReplace,
            )
            .map_err(publication_error)?;
        self.verify_exact_object(&restore_head_path, &restore_head_bytes)?;
        self.storage
            .sync_dir(&restore_head_path.parent())
            .map_err(ClosureBackupError::Storage)?;
        Ok(RestoreOutcome::Restored(RestoreReport {
            object_count: verified.dictionary.objects.len(),
            receipt_count: verified.receipt_count,
            head_receipt: Some(receipt),
        }))
    }

    fn validate_materialized(
        &mut self,
        bundle: &TypedId,
        verified: &VerifiedBackup,
    ) -> Result<(), ClosureBackupError> {
        for object in &verified.dictionary.objects {
            let encoded = object
                .encode()
                .map_err(|_| invalid_input("object.encode"))?;
            let path = self.paths.object_path(bundle, &object.original)?;
            self.verify_exact_object(&path, &encoded)?;
        }
        for item in &verified.dictionary.preimages {
            if item.form == PreimageForm::NonTargetReceipt {
                let encoded = item.encode().map_err(ClosureBackupError::Preimage)?;
                let path = self.paths.receipt_path(bundle, &item.key())?;
                self.verify_exact_object(&path, &encoded)?;
            }
        }
        Ok(())
    }

    fn write_immutable(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<bool, ClosureBackupError> {
        let created = match self.storage.create_exclusive(path, bytes) {
            Ok(()) => true,
            Err(StorageFailure::AlreadyExists) => false,
            Err(error) => return Err(ClosureBackupError::Storage(error)),
        };
        self.verify_exact_object(path, bytes)?;
        self.storage
            .sync_dir(&path.parent())
            .map_err(ClosureBackupError::Storage)?;
        Ok(created)
    }

    fn verify_exact_object(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), ClosureBackupError> {
        let actual = self
            .read_optional(path, bytes.len().saturating_add(1))?
            .ok_or(ClosureBackupError::Missing("object"))?;
        if actual != bytes {
            return Err(ClosureBackupError::Corrupt("object.bytes"));
        }
        Ok(())
    }

    fn read_optional(
        &mut self,
        path: &StoragePath,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, ClosureBackupError> {
        use pqvcs_server_foundation::storage::{
            read_bounded_object, BoundedReadError, BoundedReadOptions, OutOfRangePolicy,
        };
        let chunk_bytes = READ_CHUNK_BYTES.min(max_bytes.saturating_add(1)).max(1);
        let mut options = BoundedReadOptions::new(chunk_bytes, Some(max_bytes));
        options.clamp_to_adapter_max = true;
        options.out_of_range = OutOfRangePolicy::EofAfterStart;
        match read_bounded_object(&mut self.storage, path, options) {
            Ok(output) => Ok(Some(output.bytes)),
            Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => Ok(None),
            Err(BoundedReadError::ZeroReadBound) => {
                Err(ClosureBackupError::Storage(StorageFailure::BoundsExceeded))
            }
            Err(BoundedReadError::SizeLimitExceeded { .. }) => {
                Err(ClosureBackupError::Corrupt("object.tooLarge"))
            }
            Err(
                BoundedReadError::ProtocolCountViolation { .. }
                | BoundedReadError::OffsetOverflow { .. },
            ) => Err(ClosureBackupError::Storage(StorageFailure::Corrupted)),
            Err(BoundedReadError::Storage(error)) => Err(ClosureBackupError::Storage(error)),
        }
    }
}

fn publication_error(error: StorageFailure) -> ClosureBackupError {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => ClosureBackupError::PublicationConflict(error),
        other => ClosureBackupError::Storage(other),
    }
}
