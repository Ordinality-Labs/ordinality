//! Merkle tiles and projected-entry materialization (M4 task 3.4).
//!
//! This module connects the projected-carrier rows from task 1.67 with the
//! offline storage harness from task 3.3. A form-1 proof preimage is the only
//! source of signed subject/package bytes. Materialization verifies that those
//! bytes are the exact bytes referenced by PB, emits the canonical projected
//! record `B(envelope/v2)||B(subjectPayload)||L(package)`, and uses the encoded
//! envelope as the Merkle leaf. The durable projection head then materializes
//! only references: tile digests and tail leaf hashes. It never carries a second
//! copy of a signed subject payload, detached package, or signature.
//!
//! Tiles are immutable only when full: 256 leaf hashes concatenated in leaf
//! order. Rebuilding is always over the exact caller-supplied cut `(size,root)`.
//! Fewer leaves are incomplete, extra leaves are unused input, a mutated leaf
//! fails the root or tile comparison, and a partial final tile remains in the
//! mutable head as hashes so a later generation can complete it. Publication of
//! the mutable head uses the storage generation and fence as mandatory
//! compare-and-publish preconditions; a stale generation is refused before any
//! tile or head write is attempted.
//!
//! The module is sans-I/O and hashing is injected. It does not verify signatures,
//! admission policy, or the journal group itself: those belong to their owners.

use std::fmt;

use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::rec_codec::{
    put_b, put_n, put_u64, HashAlg, Reader, RecordError, TypedId,
};
use pqvcs_server_foundation::storage::{
    read_bounded_object_with_scratch, BoundedReadError, BoundedReadOptions, CreateExclusiveOutcome,
    FenceToken, PublishMode, PublishReceipt, StorageFs, StoragePath,
};
use pqvcs_server_foundation::wire::{Reader as WireReader, WireError};
use pqvcs_server_identity::authority_event::{EventType, ProjectionBody};
use pqvcs_server_identity::endorsement::{Package, Role, MAX_PACKAGES, MAX_SIG_ALG_BYTES};
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;
use pqvcs_server_ops_core::envelope_v2::{self, NativeHash};
use pqvcs_server_proofs_core::projected_carrier::{
    admit, CarrierError, CarrierKind, EvidenceHasher, Offered, PrimarySlot,
};
use pqvcs_server_proofs_core::proof_preimage::{
    encoded_typed_id, NativeHasher, PreimageError, PreimageForm, PreimageItem,
};
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;

/// Number of leaf hashes in one immutable full tile.
pub const MERKLE_TILE_HASHES: usize = 256;
/// Design bound for one offline rebuild. Inputs are already materialized in memory.
pub const MAX_REBUILD_LEAVES: usize = 1_000_000;
/// Maximum bytes accepted for the mutable projection-head object.
pub const MAX_PROJECTION_HEAD_BYTES: usize = 524_288;
#[doc(hidden)]
pub const HEAD_TAG: &[u8] = b"pqvcs/projection-head/v1\0";
#[doc(hidden)]
pub const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

fn hash_alg(native: NativeHash) -> HashAlg {
    match native {
        NativeHash::Sha384 => HashAlg::Sha384,
        NativeHash::Sha512 => HashAlg::Sha512,
    }
}

fn native_hash(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    bytes: &[u8],
    field: &'static str,
) -> Result<Vec<u8>, ProjectionError> {
    let Some(digest) = hasher.hash(alg, bytes) else {
        return Err(ProjectionError::HashUnavailable(field));
    };
    if digest.len() == alg.width() {
        Ok(digest)
    } else {
        Err(ProjectionError::HashWidth {
            field,
            expected: alg.width(),
            actual: digest.len(),
        })
    }
}

/// Why projection materialization, tile rebuilding, or publication failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectionError {
    /// Caller input is internally inconsistent before storage is touched.
    InvalidInput(&'static str),
    /// The projected-carrier row refused the entry.
    Carrier(CarrierError),
    /// The proof-preimage shape or typed IDs are invalid.
    Preimage(PreimageError),
    /// The projected-head codec failed.
    HeadDecode(RecordError),
    /// The envelope decoder failed.
    Envelope(WireError),
    /// The injected hasher lacks the pinned native algorithm.
    HashUnavailable(&'static str),
    /// The injected hasher returned a wrong-width digest.
    HashWidth {
        /// Stable field being hashed.
        field: &'static str,
        /// Required width.
        expected: usize,
        /// Supplied width.
        actual: usize,
    },
    /// The form-1 payload is not the PB candidate payload.
    CandidateMismatch,
    /// The form-1 envelope is not the PB envelope digest.
    EnvelopeDigestMismatch,
    /// The payload does not start with the exact admitted subject tag.
    SubjectTagMismatch,
    /// Envelope fields do not match the projected position/scope.
    EnvelopeScopeMismatch(&'static str),
    /// The canonical evidence/package preimage does not match PB.
    EvidenceSetMismatch,
    /// The detached package list does not have the required primary shape.
    PackageShape,
    /// The envelope does not commit to the primary role-1 signature bytes.
    SignatureHashMismatch,
    /// A leaf hash or stored hash reference has the wrong width.
    MerkleHashWidth {
        /// Zero-based leaf position.
        index: u64,
    },
    /// The exact cut names more leaves than were supplied.
    CutIncomplete {
        /// Required leaf count.
        expected: u64,
        /// Supplied leaf count.
        actual: u64,
    },
    /// Leaves were supplied beyond the exact cut.
    CutTrailing {
        /// Required leaf count.
        expected: u64,
        /// Supplied leaf count.
        actual: u64,
    },
    /// The recomputed Merkle root differs from the exact cut.
    RootMismatch,
    /// An immutable tile is absent, mutated, truncated, or otherwise not exact.
    TileMismatch {
        /// Zero-based tile index.
        index: u64,
    },
    /// The mutable projection head is absent.
    MissingHead,
    /// Stored projection-head references are semantically inconsistent.
    InvalidHead(&'static str),
    /// The caller supplied a generation other than the current head generation.
    StaleGeneration {
        /// Generation supplied by the caller.
        expected: u64,
        /// Current generation observed before publication.
        actual: u64,
    },
    /// The caller supplied a fence other than the current head fence.
    StaleFence {
        /// Fence supplied by the caller.
        expected: u64,
        /// Current fence observed before publication.
        actual: u64,
    },
    /// A compare-and-publish precondition was lost after validation.
    PublicationConflict(StorageFailure),
    /// A storage operation failed.
    Storage(StorageFailure),
}

impl ProjectionError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR_PROJECTION_INVALID_INPUT",
            Self::Carrier(error) => error.code(),
            Self::Preimage(error) => error.code(),
            Self::HeadDecode(error) => error.kind.code(),
            Self::Envelope(_) => "ERR_PROJECTION_ENVELOPE_INVALID",
            Self::HashUnavailable(_) => "ERR_PROJECTION_HASH_UNAVAILABLE",
            Self::HashWidth { .. } => "ERR_PROJECTION_HASH_WIDTH",
            Self::CandidateMismatch => "ERR_PROJECTION_CANDIDATE_MISMATCH",
            Self::EnvelopeDigestMismatch => "ERR_PROJECTION_ENVELOPE_DIGEST_MISMATCH",
            Self::SubjectTagMismatch => "ERR_PROJECTION_SUBJECT_TAG_MISMATCH",
            Self::EnvelopeScopeMismatch(_) => "ERR_PROJECTION_ENVELOPE_SCOPE_MISMATCH",
            Self::EvidenceSetMismatch => "ERR_PROJECTION_EVIDENCE_SET_MISMATCH",
            Self::PackageShape => "ERR_PROJECTION_PACKAGE_SHAPE",
            Self::SignatureHashMismatch => "ERR_PROJECTION_SIGNATURE_HASH_MISMATCH",
            Self::MerkleHashWidth { .. } => "ERR_PROJECTION_MERKLE_HASH_WIDTH",
            Self::CutIncomplete { .. } => "ERR_PROJECTION_CUT_INCOMPLETE",
            Self::CutTrailing { .. } => "ERR_PROJECTION_CUT_TRAILING",
            Self::RootMismatch => "ERR_PROJECTION_ROOT_MISMATCH",
            Self::TileMismatch { .. } => "ERR_PROJECTION_TILE_MISMATCH",
            Self::MissingHead => "ERR_PROJECTION_HEAD_MISSING",
            Self::InvalidHead(_) => "ERR_PROJECTION_HEAD_INVALID",
            Self::StaleGeneration { .. } => "ERR_PROJECTION_STALE_GENERATION",
            Self::StaleFence { .. } => "ERR_PROJECTION_STALE_FENCE",
            Self::PublicationConflict(_) => "ERR_PROJECTION_PUBLICATION_CONFLICT",
            Self::Storage(failure) => failure.code(),
        }
    }
}

impl fmt::Display for ProjectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(field) => write!(f, "{}:{field}", self.code()),
            Self::Carrier(error) => write!(f, "{error}"),
            Self::Preimage(error) => write!(f, "{error}"),
            Self::HeadDecode(error) => write!(f, "{error}"),
            Self::Envelope(error) => write!(f, "envelope: {error}"),
            Self::HashUnavailable(field) => write!(f, "{}:{field}", self.code()),
            Self::HashWidth {
                field,
                expected,
                actual,
            } => write!(
                f,
                "{}:{field} expected {expected} actual {actual}",
                self.code()
            ),
            Self::EnvelopeScopeMismatch(field) => write!(f, "{}:{field}", self.code()),
            Self::MerkleHashWidth { index } => write!(f, "{} at leaf {index}", self.code()),
            Self::CutIncomplete { expected, actual } | Self::CutTrailing { expected, actual } => {
                write!(f, "{} expected {expected} actual {actual}", self.code())
            }
            Self::TileMismatch { index } => write!(f, "{} at tile {index}", self.code()),
            Self::InvalidHead(field) => write!(f, "{}:{field}", self.code()),
            Self::StaleGeneration { expected, actual } | Self::StaleFence { expected, actual } => {
                write!(f, "{} expected {expected} actual {actual}", self.code())
            }
            Self::PublicationConflict(failure) | Self::Storage(failure) => {
                write!(f, "{}:{failure}", self.code())
            }
            _ => f.write_str(self.code()),
        }
    }
}
impl std::error::Error for ProjectionError {}

fn typed_hash(
    hasher: &dyn NativeHasher,
    id: &TypedId,
    bytes: &[u8],
) -> Result<Vec<u8>, ProjectionError> {
    native_hash(hasher, id.alg, bytes, "subject")
}

fn encoded_evidence_ids(item: &PreimageItem) -> Result<Vec<Vec<u8>>, ProjectionError> {
    item.evidence
        .iter()
        .map(encoded_typed_id)
        .collect::<Result<Vec<_>, _>>()
        .map_err(ProjectionError::Preimage)
}

fn encode_evidence_preimage(
    encoded_ids: &[Vec<u8>],
    package_list: &[u8],
) -> Result<Vec<u8>, ProjectionError> {
    let mut out = Vec::new();
    put_n(&mut out, encoded_ids.len()).map_err(ProjectionError::HeadDecode)?;
    for id in encoded_ids {
        out.extend_from_slice(id);
    }
    out.extend_from_slice(package_list);
    Ok(out)
}

struct ExactEvidenceHasher<'a> {
    hasher: &'a dyn NativeHasher,
    alg: HashAlg,
    package_list: &'a [u8],
}

impl EvidenceHasher for ExactEvidenceHasher<'_> {
    fn evidence_set(&self, ids_sorted_unique: &[Vec<u8>]) -> Vec<u8> {
        let Ok(preimage) = encode_evidence_preimage(ids_sorted_unique, self.package_list) else {
            return Vec::new();
        };
        self.hasher.hash(self.alg, &preimage).unwrap_or_default()
    }
}

fn validate_projection_packages(packages: &[Package]) -> Result<(), ProjectionError> {
    if packages.len() > MAX_PACKAGES {
        return Err(ProjectionError::InvalidInput("packages.count"));
    }
    let mut previous: Option<(u64, [u8; 48])> = None;
    for package in packages {
        if package.sig_alg.is_empty() || package.sig.is_empty() {
            return Err(ProjectionError::InvalidInput("packages.empty"));
        }
        if package.sig_alg.len() > MAX_SIG_ALG_BYTES || package.sig.len() > MAX_SIGNATURE_BYTES {
            return Err(ProjectionError::InvalidInput("packages.length"));
        }
        let key = (package.role.code(), package.signer.to_array());
        if previous.is_some_and(|prior| prior >= key) {
            return Err(ProjectionError::InvalidInput("packages.order"));
        }
        previous = Some(key);
    }
    Ok(())
}

/// Encodes canonical projected-record `L(package)`.
///
/// This uses the approved M4 wire primitive `K = B(exactly 48 bytes)`. It is
/// deliberately separate from the older fixed-width endorsement boundary codec.
pub fn encode_projection_packages(packages: &[Package]) -> Result<Vec<u8>, ProjectionError> {
    validate_projection_packages(packages)?;
    let mut out = Vec::new();
    put_n(&mut out, packages.len()).map_err(ProjectionError::HeadDecode)?;
    for package in packages {
        put_u64(&mut out, package.role.code());
        put_b(&mut out, package.signer.as_bytes()).map_err(ProjectionError::HeadDecode)?;
        put_b(&mut out, &package.sig_alg).map_err(ProjectionError::HeadDecode)?;
        put_b(&mut out, &package.sig).map_err(ProjectionError::HeadDecode)?;
    }
    Ok(out)
}

/// Decodes canonical projected-record `L(package)`, requiring exact consumption.
pub fn decode_projection_packages(bytes: &[u8]) -> Result<Vec<Package>, ProjectionError> {
    let mut reader = WireReader::new(bytes);
    let count = reader
        .count(68, "packages")
        .map_err(|_| ProjectionError::InvalidInput("packages.countWire"))?;
    if count > MAX_PACKAGES {
        return Err(ProjectionError::InvalidInput("packages.count"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let role_code = reader
            .u("package.role")
            .map_err(|_| ProjectionError::InvalidInput("packages.roleWire"))?;
        let role =
            Role::from_code(role_code).ok_or(ProjectionError::InvalidInput("packages.role"))?;
        let signer = pqvcs_server_foundation::id::Digest48::from_array(
            reader
                .k("package.signer")
                .map_err(|_| ProjectionError::InvalidInput("packages.signerWire"))?,
        );
        let sig_alg = reader
            .b("package.sigAlg")
            .map_err(|_| ProjectionError::InvalidInput("packages.sigAlgWire"))?
            .to_vec();
        let sig = reader
            .b("package.sig")
            .map_err(|_| ProjectionError::InvalidInput("packages.sigWire"))?
            .to_vec();
        out.push(Package {
            role,
            signer,
            sig_alg,
            sig,
        });
    }
    if reader.finish().is_err() {
        return Err(ProjectionError::InvalidInput("packages.trailing"));
    }
    validate_projection_packages(&out)?;
    Ok(out)
}

/// Encodes the canonical projected record `B(envelope)||B(subjectPayload)||L(package)`.
pub fn encode_projected_record(
    envelope: &[u8],
    subject_payload: &[u8],
    packages: &[Package],
) -> Result<Vec<u8>, ProjectionError> {
    let mut out = Vec::new();
    put_b(&mut out, envelope).map_err(ProjectionError::HeadDecode)?;
    put_b(&mut out, subject_payload).map_err(ProjectionError::HeadDecode)?;
    out.extend_from_slice(&encode_projection_packages(packages)?);
    Ok(out)
}

/// Input for one exact projected-entry materialization.
#[derive(Debug, Clone, Copy)]
pub struct ProjectionInput<'a> {
    /// Authority-event type carrying PB.
    pub event: EventType,
    /// Authority domain containing the event.
    pub domain: [u8; 16],
    /// Exact subject tag admitted for the event.
    pub subject_tag: &'a [u8],
    /// Projection body decoded from the authority event.
    pub pb: &'a ProjectionBody,
    /// Projection log on which the entry is offered.
    pub carrier: CarrierKind,
    /// Expected next zero-based projection index.
    pub expected_index: u64,
    /// Form-1 preimage carrying the exact payload, envelope and packages.
    pub preimage: &'a PreimageItem,
}

/// A verified materialized projected record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedRecord {
    /// Projected-log index.
    pub index: u64,
    /// Projection carrier.
    pub carrier: CarrierKind,
    /// Canonical `B(envelope)||B(subjectPayload)||L(package)` projected record.
    pub frame_payload: Vec<u8>,
    /// Exact encoded envelope. This is the Merkle leaf preimage.
    pub envelope: Vec<u8>,
    /// Native hash of the encoded envelope.
    pub envelope_digest: Vec<u8>,
    /// Previous-envelope hash carried by this envelope.
    pub prev_entry_hash: Vec<u8>,
    /// Typed subject-payload ID.
    pub subject: TypedId,
    /// RFC 9162 leaf hash `H(0x00||envelope)`.
    pub leaf_hash: Vec<u8>,
}

fn first_role(
    packages: &[pqvcs_server_identity::endorsement::Package],
    role: Role,
) -> Option<&pqvcs_server_identity::endorsement::Package> {
    packages.iter().find(|package| package.role == role)
}

fn check_package_shape(
    slot: PrimarySlot,
    item: &PreimageItem,
    actor: [u8; 48],
    envelope_signature_hash: &[u8],
    alg: HashAlg,
    hasher: &dyn NativeHasher,
) -> Result<(), ProjectionError> {
    let role1_count = item
        .packages
        .iter()
        .filter(|package| package.role == Role::OriginalSubject)
        .count();
    let role9_count = item
        .packages
        .iter()
        .filter(|package| package.role == Role::ScopedArtifactPromotion)
        .count();
    let role1 = first_role(&item.packages, Role::OriginalSubject);
    let shape_ok = match slot {
        PrimarySlot::Generated => item.packages.is_empty(),
        PrimarySlot::Role1Signer => role1_count == 1,
        PrimarySlot::Role1PlusRole9 => role1_count == 1 && role9_count == 1,
    };
    if !shape_ok {
        return Err(ProjectionError::PackageShape);
    }
    if slot == PrimarySlot::Role1PlusRole9 {
        let Some(primary) = role1 else {
            return Err(ProjectionError::PackageShape);
        };
        let Some(promotion) = first_role(&item.packages, Role::ScopedArtifactPromotion) else {
            return Err(ProjectionError::PackageShape);
        };
        if promotion.signer != primary.signer || promotion.sig_alg != primary.sig_alg {
            return Err(ProjectionError::PackageShape);
        }
    }
    match slot {
        PrimarySlot::Generated => {
            if envelope_signature_hash.is_empty() {
                Ok(())
            } else {
                Err(ProjectionError::SignatureHashMismatch)
            }
        }
        PrimarySlot::Role1Signer | PrimarySlot::Role1PlusRole9 => {
            let Some(primary) = role1 else {
                return Err(ProjectionError::PackageShape);
            };
            if primary.signer.to_array() != actor {
                return Err(ProjectionError::PackageShape);
            }
            let expected = native_hash(hasher, alg, &primary.sig, "signature")?;
            if expected == envelope_signature_hash {
                Ok(())
            } else {
                Err(ProjectionError::SignatureHashMismatch)
            }
        }
    }
}

/// Materializes one form-1 projected entry after exact reference validation.
///
/// No state is mutated. The returned record owns the one canonical projected
/// representation; durable heads built by this module retain only its hashes
/// and references rather than another copy of the signed bytes.
pub fn materialize_projection(
    input: ProjectionInput<'_>,
    native: NativeHash,
    hasher: &dyn NativeHasher,
) -> Result<ProjectedRecord, ProjectionError> {
    let item = input.preimage;
    if item.form != PreimageForm::ProjectedEntry {
        return Err(ProjectionError::InvalidInput("preimage.form"));
    }
    item.validate().map_err(ProjectionError::Preimage)?;
    let alg = hash_alg(native);
    if item.subject.alg != alg {
        return Err(ProjectionError::InvalidInput("subject.alg"));
    }
    if !item.payload.starts_with(input.subject_tag) {
        return Err(ProjectionError::SubjectTagMismatch);
    }

    let encoded_ids = encoded_evidence_ids(item)?;
    let package_list = encode_projection_packages(&item.packages)?;
    let evidence_hasher = ExactEvidenceHasher {
        hasher,
        alg,
        package_list: &package_list,
    };
    let offered = Offered::new(
        input.event,
        input.subject_tag,
        input.pb,
        input.carrier,
        &encoded_ids,
    );
    admit(input.expected_index, &offered, &evidence_hasher).map_err(ProjectionError::Carrier)?;
    let row = pqvcs_server_proofs_core::projected_carrier::dispatch(input.event, input.subject_tag)
        .map_err(ProjectionError::Carrier)?;

    let payload_digest = typed_hash(hasher, &item.subject, &item.payload)?;
    if payload_digest != item.subject.digest || payload_digest != input.pb.candidate {
        return Err(ProjectionError::CandidateMismatch);
    }
    let envelope_digest = native_hash(hasher, alg, &item.envelope, "envelope")?;
    if envelope_digest != input.pb.envelope_digest {
        return Err(ProjectionError::EnvelopeDigestMismatch);
    }
    let envelope =
        envelope_v2::decode(&item.envelope, native).map_err(ProjectionError::Envelope)?;
    if envelope.index != input.pb.repo_index || envelope.index != input.expected_index {
        return Err(ProjectionError::EnvelopeScopeMismatch("index"));
    }
    if envelope.seq != item.seq {
        return Err(ProjectionError::EnvelopeScopeMismatch("seq"));
    }
    if envelope.domain != input.domain {
        return Err(ProjectionError::EnvelopeScopeMismatch("domain"));
    }
    if envelope.journal != input.pb.journal_log {
        return Err(ProjectionError::EnvelopeScopeMismatch("journal"));
    }
    if envelope.repo != input.pb.repo {
        return Err(ProjectionError::EnvelopeScopeMismatch("repo"));
    }
    if envelope.entry_id != input.pb.candidate {
        return Err(ProjectionError::EnvelopeScopeMismatch("entryID"));
    }
    if envelope.identity_size != input.pb.identity_size
        || envelope.identity_root != input.pb.identity_root
    {
        return Err(ProjectionError::EnvelopeScopeMismatch("identity"));
    }
    check_package_shape(
        row.slot,
        item,
        input.pb.actor,
        &envelope.signature_hash,
        alg,
        hasher,
    )?;

    let frame_payload = encode_projected_record(&item.envelope, &item.payload, &item.packages)?;

    let mut leaf_preimage = Vec::with_capacity(item.envelope.len().saturating_add(1));
    leaf_preimage.push(LEAF_PREFIX);
    leaf_preimage.extend_from_slice(&item.envelope);
    let leaf_hash = native_hash(hasher, alg, &leaf_preimage, "merkleLeaf")?;

    Ok(ProjectedRecord {
        index: input.expected_index,
        carrier: input.carrier,
        frame_payload,
        envelope: item.envelope.clone(),
        envelope_digest,
        prev_entry_hash: envelope.prev_entry_hash,
        subject: item.subject.clone(),
        leaf_hash,
    })
}

/// An exact Merkle cut: tree size and root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafCut {
    /// Number of leaves in the exact prefix.
    pub size: u64,
    /// Native-width RFC 9162 root over those leaves.
    pub root: Vec<u8>,
}

/// One full immutable tile and its content reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleTile {
    /// Zero-based tile index.
    pub index: u64,
    /// Zero-based index of the first leaf in the tile.
    pub first_leaf: u64,
    /// Exact concatenated leaf hashes.
    pub bytes: Vec<u8>,
    /// Native hash of `bytes`.
    pub digest: Vec<u8>,
}

/// A durable reference to a full immutable tile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileReference {
    /// Zero-based tile index.
    pub index: u64,
    /// Native hash of the exact tile bytes.
    pub digest: Vec<u8>,
}

/// The mutable projection head. It contains only references and hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionHead {
    /// Exact cut size.
    pub cut_size: u64,
    /// Exact cut root.
    pub cut_root: Vec<u8>,
    /// Contiguous full-tile references starting at tile zero.
    pub tiles: Vec<TileReference>,
    /// Leaf hashes in the partial final tile; empty when the cut is tile-aligned.
    pub tail_hashes: Vec<Vec<u8>>,
}

/// Result of rebuilding an exact Merkle cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuiltMerkle {
    /// Verified exact cut.
    pub cut: LeafCut,
    /// Full immutable tiles.
    pub tiles: Vec<MerkleTile>,
    /// Partial-tile hashes not yet immutable.
    pub tail_hashes: Vec<Vec<u8>>,
    /// Reference-only projection head.
    pub head: ProjectionHead,
}

fn node_hash(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    left: &[u8],
    right: &[u8],
) -> Result<Vec<u8>, ProjectionError> {
    let mut input = Vec::with_capacity(left.len().saturating_add(right.len()).saturating_add(1));
    input.push(NODE_PREFIX);
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    native_hash(hasher, alg, &input, "merkleNode")
}

fn split_point(n: usize) -> usize {
    let mut k = 1usize;
    while k.saturating_mul(2) < n {
        k = k.saturating_mul(2);
    }
    k
}

#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
fn mth(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaf_hashes: &[Vec<u8>],
) -> Result<Vec<u8>, ProjectionError> {
    if leaf_hashes.is_empty() {
        return native_hash(hasher, alg, &[], "merkleEmpty");
    }
    if leaf_hashes.len() == 1 {
        return Ok(leaf_hashes[0].clone());
    }
    let split = split_point(leaf_hashes.len());
    let left = mth(hasher, alg, &leaf_hashes[..split])?;
    let right = mth(hasher, alg, &leaf_hashes[split..])?;
    node_hash(hasher, alg, &left, &right)
}

/// Computes the RFC 9162 root over already hashed leaves.
pub fn merkle_root_from_leaf_hashes(
    hasher: &dyn NativeHasher,
    native: NativeHash,
    leaf_hashes: &[Vec<u8>],
) -> Result<Vec<u8>, ProjectionError> {
    let alg = hash_alg(native);
    if leaf_hashes.len() > MAX_REBUILD_LEAVES {
        return Err(ProjectionError::InvalidInput("leaves.bound"));
    }
    for (index, hash) in leaf_hashes.iter().enumerate() {
        if hash.len() != alg.width() {
            return Err(ProjectionError::MerkleHashWidth {
                index: u64::try_from(index).unwrap_or(u64::MAX),
            });
        }
    }
    mth(hasher, alg, leaf_hashes)
}

fn validate_record_chain(
    records: &[ProjectedRecord],
    native: NativeHash,
    hasher: &dyn NativeHasher,
) -> Result<(), ProjectionError> {
    let alg = hash_alg(native);
    let width = native.width();
    let mut previous: Option<&ProjectedRecord> = None;
    for (position, record) in records.iter().enumerate() {
        let position_u64 = u64::try_from(position).unwrap_or(u64::MAX);
        if record.index != position_u64 {
            return Err(ProjectionError::InvalidInput("record.index"));
        }
        let encoded_envelope =
            envelope_v2::decode(&record.envelope, native).map_err(ProjectionError::Envelope)?;
        if encoded_envelope.index != position_u64 {
            return Err(ProjectionError::InvalidInput("envelope.index"));
        }
        if record.envelope_digest.len() != width || record.leaf_hash.len() != width {
            return Err(ProjectionError::MerkleHashWidth {
                index: position_u64,
            });
        }
        let envelope_digest = native_hash(hasher, alg, &record.envelope, "envelope.rebuild")?;
        let mut leaf_preimage = Vec::with_capacity(record.envelope.len().saturating_add(1));
        leaf_preimage.push(LEAF_PREFIX);
        leaf_preimage.extend_from_slice(&record.envelope);
        let leaf_hash = native_hash(hasher, alg, &leaf_preimage, "merkleLeaf.rebuild")?;
        if envelope_digest != record.envelope_digest || leaf_hash != record.leaf_hash {
            return Err(ProjectionError::InvalidInput("record.hash"));
        }
        if let Some(prev) = previous {
            if encoded_envelope.prev_entry_hash != prev.envelope_digest {
                return Err(ProjectionError::InvalidInput("envelope.prevEntryHash"));
            }
        } else if encoded_envelope
            .prev_entry_hash
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(ProjectionError::InvalidInput("envelope.prevEntryHash"));
        }
        if encoded_envelope.prev_entry_hash != record.prev_entry_hash {
            return Err(ProjectionError::InvalidInput("record.prevEntryHash"));
        }
        previous = Some(record);
    }
    Ok(())
}

/// Rebuilds and verifies full immutable tiles for the exact cut.
///
/// The input records must be the complete ordered prefix `[0,cut.size)`. The
/// function never trusts a stored tile or head; all tile bytes are recomputed
/// from the verified leaf hashes and compared with the exact cut root.
#[allow(clippy::arithmetic_side_effects)]
pub fn rebuild_verified_tiles(
    records: &[ProjectedRecord],
    cut: &LeafCut,
    native: NativeHash,
    hasher: &dyn NativeHasher,
) -> Result<RebuiltMerkle, ProjectionError> {
    let alg = hash_alg(native);
    if cut.root.len() != alg.width() {
        return Err(ProjectionError::InvalidInput("cut.rootWidth"));
    }
    let actual = u64::try_from(records.len()).unwrap_or(u64::MAX);
    if actual < cut.size {
        return Err(ProjectionError::CutIncomplete {
            expected: cut.size,
            actual,
        });
    }
    if actual > cut.size {
        return Err(ProjectionError::CutTrailing {
            expected: cut.size,
            actual,
        });
    }
    validate_record_chain(records, native, hasher)?;
    let leaf_hashes: Vec<Vec<u8>> = records
        .iter()
        .map(|record| record.leaf_hash.clone())
        .collect();
    let root = merkle_root_from_leaf_hashes(hasher, native, &leaf_hashes)?;
    if root != cut.root {
        return Err(ProjectionError::RootMismatch);
    }

    let full_tiles = cut.size / (MERKLE_TILE_HASHES as u64);
    let tail_len = cut.size % (MERKLE_TILE_HASHES as u64);
    let full_len =
        usize::try_from(full_tiles).map_err(|_| ProjectionError::InvalidInput("tiles.bound"))?;
    let mut tiles = Vec::with_capacity(full_len);
    for tile_index in 0..full_len {
        let first = tile_index.saturating_mul(MERKLE_TILE_HASHES);
        let end = first.saturating_add(MERKLE_TILE_HASHES);
        let mut bytes = Vec::with_capacity(MERKLE_TILE_HASHES.saturating_mul(alg.width()));
        for hash in leaf_hashes
            .get(first..end)
            .ok_or(ProjectionError::InvalidInput("tile.range"))?
        {
            bytes.extend_from_slice(hash);
        }
        let digest = native_hash(hasher, alg, &bytes, "tile")?;
        tiles.push(MerkleTile {
            index: u64::try_from(tile_index).unwrap_or(u64::MAX),
            first_leaf: u64::try_from(first).unwrap_or(u64::MAX),
            bytes,
            digest,
        });
    }
    let tail_start = full_len.saturating_mul(MERKLE_TILE_HASHES);
    let tail_hashes = leaf_hashes
        .get(tail_start..)
        .ok_or(ProjectionError::InvalidInput("tail.range"))?
        .to_vec();
    if u64::try_from(tail_hashes.len()).unwrap_or(u64::MAX) != tail_len {
        return Err(ProjectionError::InvalidInput("tail.count"));
    }
    let references = tiles
        .iter()
        .map(|tile| TileReference {
            index: tile.index,
            digest: tile.digest.clone(),
        })
        .collect();
    let head = ProjectionHead {
        cut_size: cut.size,
        cut_root: cut.root.clone(),
        tiles: references,
        tail_hashes: tail_hashes.clone(),
    };
    Ok(RebuiltMerkle {
        cut: cut.clone(),
        tiles,
        tail_hashes,
        head,
    })
}

impl ProjectionHead {
    /// Canonical reference-only bytes of the mutable head.
    pub fn encode(&self) -> Result<Vec<u8>, ProjectionError> {
        let mut out = Vec::new();
        out.extend_from_slice(HEAD_TAG);
        put_u64(&mut out, self.cut_size);
        put_b(&mut out, &self.cut_root).map_err(ProjectionError::HeadDecode)?;
        put_n(&mut out, self.tiles.len()).map_err(ProjectionError::HeadDecode)?;
        for tile in &self.tiles {
            put_u64(&mut out, tile.index);
            put_b(&mut out, &tile.digest).map_err(ProjectionError::HeadDecode)?;
        }
        put_n(&mut out, self.tail_hashes.len()).map_err(ProjectionError::HeadDecode)?;
        for hash in &self.tail_hashes {
            put_b(&mut out, hash).map_err(ProjectionError::HeadDecode)?;
        }
        Ok(out)
    }

    /// Decodes and semantically validates a mutable head for `native`.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn decode(bytes: &[u8], native: NativeHash) -> Result<Self, ProjectionError> {
        if bytes.len() > MAX_PROJECTION_HEAD_BYTES {
            return Err(ProjectionError::InvalidHead("bytes"));
        }
        let mut r = Reader::new(bytes);
        r.tag(HEAD_TAG).map_err(ProjectionError::HeadDecode)?;
        let cut_size = r.u64().map_err(ProjectionError::HeadDecode)?;
        let cut_root = r.b().map_err(ProjectionError::HeadDecode)?.bytes.to_vec();
        let width = native.width();
        let tile_entry_min = 8usize.saturating_add(4).saturating_add(width);
        let tile_count = r
            .count(tile_entry_min)
            .map_err(ProjectionError::HeadDecode)?;
        if u64::try_from(tile_count).unwrap_or(u64::MAX) != cut_size / (MERKLE_TILE_HASHES as u64) {
            return Err(ProjectionError::InvalidHead("tiles.cut"));
        }
        let mut tiles = Vec::with_capacity(tile_count);
        for position in 0..tile_count {
            let index = r.u64().map_err(ProjectionError::HeadDecode)?;
            if index != u64::try_from(position).unwrap_or(u64::MAX) {
                return Err(ProjectionError::InvalidHead("tiles.index"));
            }
            let digest = r.b().map_err(ProjectionError::HeadDecode)?.bytes.to_vec();
            tiles.push(TileReference { index, digest });
        }
        let tail_entry_min = 4usize.saturating_add(width);
        let tail_count = r
            .count(tail_entry_min)
            .map_err(ProjectionError::HeadDecode)?;
        if u64::try_from(tail_count).unwrap_or(u64::MAX) != cut_size % (MERKLE_TILE_HASHES as u64) {
            return Err(ProjectionError::InvalidHead("tail.cut"));
        }
        let mut tail_hashes = Vec::with_capacity(tail_count);
        for _ in 0..tail_count {
            tail_hashes.push(r.b().map_err(ProjectionError::HeadDecode)?.bytes.to_vec());
        }
        r.finish().map_err(ProjectionError::HeadDecode)?;
        if cut_root.len() != width {
            return Err(ProjectionError::InvalidHead("cutRoot.width"));
        }
        if tiles.iter().any(|tile| tile.digest.len() != width)
            || tail_hashes.iter().any(|hash| hash.len() != width)
        {
            return Err(ProjectionError::InvalidHead("hash.width"));
        }
        Ok(Self {
            cut_size,
            cut_root,
            tiles,
            tail_hashes,
        })
    }
}

/// Object paths used by the projection publisher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionPaths {
    head: StoragePath,
    tile_directory: StoragePath,
}

impl ProjectionPaths {
    /// Constructs distinct paths. `tile_directory` may be the storage root.
    pub fn new(head: StoragePath, tile_directory: StoragePath) -> Result<Self, ProjectionError> {
        if head.is_root() || head == tile_directory {
            return Err(ProjectionError::InvalidInput("paths.alias"));
        }
        Ok(Self {
            head,
            tile_directory,
        })
    }

    /// Mutable projection-head path.
    pub const fn head(&self) -> &StoragePath {
        &self.head
    }

    /// Immutable tile object path for `digest`.
    pub fn tile_path(&self, digest: &[u8]) -> Result<StoragePath, ProjectionError> {
        let mut bytes = self.tile_directory.as_bytes();
        if !bytes.is_empty() {
            bytes.push(b'/');
        }
        bytes.extend_from_slice(&lower_hex(digest));
        StoragePath::parse(&bytes).map_err(|_| ProjectionError::InvalidInput("paths.tile"))
    }
}

/// Publication precondition for the mutable projection head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionPublishMode {
    /// Publish the first head only when no object exists.
    Initialize,
    /// Replace the current head only if both generation and fence still match.
    ReplaceExpected {
        /// Expected current generation.
        generation: u64,
        /// Expected current fence.
        fence: FenceToken,
    },
}

/// Report for a successful publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionPublishReport {
    /// Reference-only head now durable.
    pub head: ProjectionHead,
    /// Number of tile objects newly created; existing exact tiles are reused.
    pub tiles_created: u64,
    /// Head publication receipt, or `None` for exact retry of an already-published head.
    pub receipt: Option<PublishReceipt>,
}

/// Publication outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectionPublishOutcome {
    /// The head was newly published at this generation.
    Published(ProjectionPublishReport),
    /// The exact head was already present and every immutable tile was revalidated.
    AlreadyPublished(ProjectionHead),
}

struct CurrentHead {
    bytes: Vec<u8>,
    generation: u64,
    fence: FenceToken,
}

/// Offline publisher for exact-cut Merkle tiles and reference-only heads.
#[derive(Debug)]
pub struct ProjectionInstaller<S> {
    storage: S,
    paths: ProjectionPaths,
    native: NativeHash,
}

impl<S: FloorStorageFs> ProjectionInstaller<S> {
    /// Constructs the publisher for one pinned native hash.
    pub const fn new(storage: S, paths: ProjectionPaths, native: NativeHash) -> Self {
        Self {
            storage,
            paths,
            native,
        }
    }

    /// Borrows storage for test or adapter inspection.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutably borrows storage for test or adapter control.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the installer and returns storage.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Publishes immutable tiles and the mutable reference-only head at `cut`.
    ///
    /// Validation and stale-generation checks complete before the first write.
    /// Immutable tile bytes are no-replace objects; existing objects are winners
    /// only when byte- and digest-exact. The head is then compare-and-published,
    /// re-read byte-for-byte, and its parent synchronized. Exact retry of the
    /// same head revalidates all tiles and synchronizes the head parent without
    /// creating a new generation.
    pub fn publish_exact_cut(
        &mut self,
        records: &[ProjectedRecord],
        cut: &LeafCut,
        mode: ProjectionPublishMode,
        hasher: &dyn NativeHasher,
    ) -> Result<ProjectionPublishOutcome, ProjectionError> {
        let rebuilt = rebuild_verified_tiles(records, cut, self.native, hasher)?;
        let head_bytes = rebuilt.head.encode()?;
        let current = self.read_current_head()?;

        if let ProjectionPublishMode::ReplaceExpected { generation, fence } = mode {
            let Some(existing) = &current else {
                return Err(ProjectionError::MissingHead);
            };
            if generation != existing.generation {
                return Err(ProjectionError::StaleGeneration {
                    expected: generation,
                    actual: existing.generation,
                });
            }
            if fence != existing.fence {
                return Err(ProjectionError::StaleFence {
                    expected: fence.get(),
                    actual: existing.fence.get(),
                });
            }
        }

        if let Some(current) = &current
            && current.bytes == head_bytes
        {
            let _tiles_created = self.ensure_tiles(&rebuilt.tiles)?;
            let head_path = self.paths.head().clone();
            self.storage
                .sync_dir(&head_path.parent())
                .map_err(ProjectionError::Storage)?;
            return Ok(ProjectionPublishOutcome::AlreadyPublished(rebuilt.head));
        }

        let publish_mode = match (mode, &current) {
            (ProjectionPublishMode::Initialize, None) => PublishMode::NoReplace,
            (ProjectionPublishMode::Initialize, Some(_)) => {
                return Err(ProjectionError::PublicationConflict(
                    StorageFailure::AlreadyExists,
                ))
            }
            (ProjectionPublishMode::ReplaceExpected { .. }, None) => {
                return Err(ProjectionError::MissingHead)
            }
            (ProjectionPublishMode::ReplaceExpected { generation, fence }, Some(_)) => {
                PublishMode::ReplaceExpected { generation, fence }
            }
        };

        let tiles_created = self.ensure_tiles(&rebuilt.tiles)?;
        let receipt = self
            .storage
            .publish(self.paths.head(), &head_bytes, publish_mode)
            .map_err(publication_error)?;
        let head_path = self.paths.head().clone();
        self.verify_exact_object(&head_path, &head_bytes)?;
        self.storage
            .sync_dir(&head_path.parent())
            .map_err(ProjectionError::Storage)?;
        Ok(ProjectionPublishOutcome::Published(
            ProjectionPublishReport {
                head: rebuilt.head,
                tiles_created,
                receipt: Some(receipt),
            },
        ))
    }

    fn read_current_head(&mut self) -> Result<Option<CurrentHead>, ProjectionError> {
        let metadata = match self.storage.object_metadata(self.paths.head()) {
            Ok(metadata) => metadata,
            Err(StorageFailure::NotFound) => return Ok(None),
            Err(error) => return Err(ProjectionError::Storage(error)),
        };
        let Some(bytes) = read_object_limited(
            &mut self.storage,
            self.paths.head(),
            MAX_PROJECTION_HEAD_BYTES,
            &mut Vec::new(),
        )?
        else {
            return Err(ProjectionError::InvalidHead("read"));
        };
        let _validated = ProjectionHead::decode(&bytes, self.native)?;
        Ok(Some(CurrentHead {
            bytes,
            generation: metadata.0,
            fence: metadata.1,
        }))
    }

    fn ensure_tiles(&mut self, tiles: &[MerkleTile]) -> Result<u64, ProjectionError> {
        if tiles.is_empty() {
            return Ok(0);
        }
        let paths = tiles
            .iter()
            .map(|tile| self.paths.tile_path(&tile.digest))
            .collect::<Result<Vec<_>, _>>()?;
        let batch: Vec<_> = paths
            .iter()
            .zip(tiles)
            .map(|(path, tile)| (path, tile.bytes.as_slice()))
            .collect();
        let outcomes = self
            .storage
            .create_exclusive_batch(&batch)
            .map_err(ProjectionError::Storage)?;
        if outcomes.len() != tiles.len() {
            let err = BackendError::new(BackendErrorKind::ProtocolViolation);
            return Err(ProjectionError::Storage(StorageFailure::Backend(err)));
        }
        let created = outcomes
            .into_iter()
            .filter(|outcome| *outcome == CreateExclusiveOutcome::Created)
            .count();
        self.storage
            .sync_dir(&self.paths.tile_directory)
            .map_err(ProjectionError::Storage)?;
        let mut scratch = Vec::new();
        for (tile, path) in tiles.iter().zip(&paths) {
            let limit = tile.bytes.len().saturating_add(1);
            let actual = read_object_limited(&mut self.storage, path, limit, &mut scratch)?;
            if actual.as_deref() != Some(tile.bytes.as_slice()) {
                return Err(ProjectionError::TileMismatch { index: tile.index });
            }
        }
        Ok(u64::try_from(created).unwrap_or(u64::MAX))
    }

    fn verify_exact_object(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), ProjectionError> {
        let limit = bytes.len().saturating_add(1);
        let actual = read_object_limited(&mut self.storage, path, limit, &mut Vec::new())?;
        (actual.as_deref() == Some(bytes))
            .then_some(())
            .ok_or(ProjectionError::Storage(StorageFailure::Corrupted))
    }
}

fn publication_error(error: StorageFailure) -> ProjectionError {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => ProjectionError::PublicationConflict(error),
        other => ProjectionError::Storage(other),
    }
}

fn read_object_limited<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    limit: usize,
    scratch: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, ProjectionError> {
    let mut options = BoundedReadOptions::new(limit.clamp(1, 65_536), Some(limit));
    options.clamp_to_adapter_max = true;
    options.stop_on_short_read = true;
    match read_bounded_object_with_scratch(storage, path, options, scratch) {
        Ok(output) => Ok(Some(output.bytes)),
        Err(BoundedReadError::NotFoundAtStart) => Ok(None),
        Err(BoundedReadError::NotFoundMidRead) => {
            Err(ProjectionError::Storage(StorageFailure::NotFound))
        }
        Err(BoundedReadError::ZeroReadBound | BoundedReadError::OffsetOverflow { .. }) => {
            Err(ProjectionError::Storage(StorageFailure::BoundsExceeded))
        }
        Err(
            BoundedReadError::SizeLimitExceeded { .. }
            | BoundedReadError::ProtocolCountViolation { .. },
        ) => Err(ProjectionError::Storage(StorageFailure::Corrupted)),
        Err(BoundedReadError::Storage(error)) => Err(ProjectionError::Storage(error)),
    }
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
