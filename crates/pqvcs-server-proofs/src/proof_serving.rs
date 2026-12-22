//! Publication proof and fork serving (M4 task 4.3).
//!
//! This module is the sans-I/O serving core for the publication evidence
//! produced by tasks 4.1 and 4.2. It implements the ordering required by
//! requirements 4.6 and 14.3: the caller's entitlement is evaluated before
//! any head, note, index or leaf object is read; only a principal with full
//! domain-audit entitlement may receive a complete contiguous publication
//! suffix; and an ordinary writer receives the closed
//! [`ProofServingError::ProtectedProofUnavailable`] outcome rather than a
//! partial proof that would disclose neighboring native headers. This is the
//! protected complete-proof primitive: partial permitted evidence and the
//! `Incomplete` label required by offline export are composed by the later
//! bundle/export layer, which can make that limitation explicit without this
//! module guessing per-object ACLs or narrowing a required proof.
//!
//! Serving is exact rather than adaptive. A missing immutable leaf is
//! [`ProofServingError::LeafMissing`] (silence), while bytes that decode as a
//! checkpoint for another publication position are
//! [`ProofServingError::WrongLeafPosition`]. Those outcomes are deliberately
//! distinct. Suffix and boundary leaves are decoded, scope-checked and
//! signature-checked through injected verifiers. Their hashes are combined with
//! the immutable interior subtree objects written by the pair publisher, folded
//! into the RFC 9162 SHA-256 publication tree, and compared with the advertised
//! head and witnessed covering note before any
//! proof item is emitted. A wrong or inconsistent object is never replaced by
//! an unprotected fallback.
//!
//! The response uses the section-9/10 item types defined by task 2.17. Every
//! served leaf receives an inclusion proof under the selected note. Additional
//! positions before a warm boundary are proved under the prior note, positions
//! at or after it under the covering note, and exactly one extension proof is
//! emitted for a prior/covering pair. The module performs no filesystem,
//! network or wall-clock I/O; all storage access goes through [`StorageFs`]
//! and all cryptography is injected.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest;

use crate::native_role_paths::NativeHeadSignatureVerifier;
use crate::note_time::{parse_publication_note, NoteSignatureVerifier, ParsedPublicationNote};
use crate::proof_preimage::NativeHasher;
use crate::publication_pair::{PublicationHead, PublicationPaths, MAX_PUBLICATION_LEAF_BYTES};
use crate::publication_roles::{
    PublicationConsistency, PublicationLeafItem, PublicationPath, PublicationProofBody,
    PublicationProofItem, PublicationProofRole, MAX_PUBLICATION_LEAVES,
    MAX_PUBLICATION_PROOF_NODES, PUBLICATION_DIGEST_BYTES,
};
use crate::strict_heads::StrictWitnessSignatureVerifier;
use crate::witness_quorum::{
    validate_strict_items, StrictTarget, WitnessQuorumPaths, WitnessQuorumPins,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{
    put_b, HashAlg, Reader, RecordError, RecordErrorKind, TypedId,
};
use pqvcs_server_foundation::storage::{StorageFs, StoragePath};
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointV2};
use pqvcs_server_identity::identity_replay::KeyIdDerivation;

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;
const STRICT_BUNDLE_TAG: &[u8] = b"pqvcs/witness-quorum/strict/v1\0";
const MAX_NOTE_BYTES: usize = pqvcs_server_foundation::rec_codec::MAX_RECORD_BYTES;
const MAX_STRICT_ITEMS: usize = 1024;
const MAX_STRICT_BUNDLE_BYTES: usize = 16_777_216;

fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, bytes).as_ref().to_vec()
}

fn leaf_hash(payload: &[u8]) -> Vec<u8> {
    let mut preimage = Vec::with_capacity(payload.len().saturating_add(1));
    preimage.push(LEAF_PREFIX);
    preimage.extend_from_slice(payload);
    sha256(&preimage)
}

fn node_hash(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut preimage = Vec::with_capacity(left.len().saturating_add(right.len()).saturating_add(1));
    preimage.push(NODE_PREFIX);
    preimage.extend_from_slice(left);
    preimage.extend_from_slice(right);
    sha256(&preimage)
}

#[cfg(test)]
fn split_point(n: usize) -> usize {
    let mut k = 1usize;
    while k.saturating_mul(2) < n {
        k = k.saturating_mul(2);
    }
    k
}

/// Incremental RFC 9162 SHA-256 tree used to regenerate serving proofs.
///
/// The layout caches every complete aligned subtree, mirroring the kernel's
/// Merkle implementation but using the publication tree's fixed SHA-256 hash.
#[cfg(test)]
#[derive(Debug, Clone, Default)]
struct PublicationTree {
    levels: Vec<Vec<Vec<u8>>>,
}

#[cfg(test)]
impl PublicationTree {
    fn push(&mut self, hash: Vec<u8>) {
        let mut hash = hash;
        let mut level_index = 0usize;
        loop {
            if self.levels.len() <= level_index {
                self.levels.push(Vec::new());
            }
            let Some(level) = self.levels.get_mut(level_index) else {
                return;
            };
            level.push(hash);
            let Some([left, right]) = level.last_chunk::<2>() else {
                return;
            };
            if !level.len().is_multiple_of(2) {
                return;
            }
            hash = node_hash(left, right);
            level_index = level_index.saturating_add(1);
        }
    }

    fn complete(&self, start: usize, width: usize) -> Option<&Vec<u8>> {
        if !width.is_power_of_two() || !start.is_multiple_of(width) {
            return None;
        }
        let level = usize::try_from(width.trailing_zeros()).ok()?;
        self.levels.get(level)?.get(start.checked_div(width)?)
    }

    fn mth(&self, start: usize, width: usize) -> Vec<u8> {
        if width == 0 {
            return sha256(&[]);
        }
        if let Some(cached) = self.complete(start, width) {
            return cached.clone();
        }
        if width == 1 {
            return sha256(&[]);
        }
        let split = split_point(width);
        node_hash(
            &self.mth(start, split),
            &self.mth(start.saturating_add(split), width.saturating_sub(split)),
        )
    }

    fn root(&self, size: u64) -> Result<Vec<u8>, ProofServingError> {
        let width = usize::try_from(size).map_err(|_| ProofServingError::Internal)?;
        if width > self.len() {
            return Err(ProofServingError::Internal);
        }
        Ok(self.mth(0, width))
    }

    fn len(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    fn inclusion_path(&self, index: usize, start: usize, width: usize, out: &mut Vec<Vec<u8>>) {
        if width <= 1 {
            return;
        }
        let split = split_point(width);
        let right_start = start.saturating_add(split);
        let right_width = width.saturating_sub(split);
        if index < split {
            self.inclusion_path(index, start, split, out);
            out.push(self.mth(right_start, right_width));
        } else {
            self.inclusion_path(index.saturating_sub(split), right_start, right_width, out);
            out.push(self.mth(start, split));
        }
    }

    fn inclusion_proof(&self, index: u64, size: u64) -> Result<Vec<Vec<u8>>, ProofServingError> {
        if index >= size {
            return Err(ProofServingError::InvalidInput("proof.index"));
        }
        let index = usize::try_from(index).map_err(|_| ProofServingError::Internal)?;
        let size = usize::try_from(size).map_err(|_| ProofServingError::Internal)?;
        if size > self.len() {
            return Err(ProofServingError::Internal);
        }
        let mut out = Vec::new();
        self.inclusion_path(index, 0, size, &mut out);
        if out.len() > MAX_PUBLICATION_PROOF_NODES {
            return Err(ProofServingError::ProofBudgetExceeded("inclusionNodes"));
        }
        Ok(out)
    }

    fn consistency_subproof(
        &self,
        old: usize,
        start: usize,
        width: usize,
        complete: bool,
        out: &mut Vec<Vec<u8>>,
    ) {
        if old == width {
            if !complete {
                out.push(self.mth(start, width));
            }
            return;
        }
        if old == 0 || old > width {
            return;
        }
        let split = split_point(width);
        let right_start = start.saturating_add(split);
        let right_width = width.saturating_sub(split);
        if old <= split {
            self.consistency_subproof(old, start, split, complete, out);
            out.push(self.mth(right_start, right_width));
        } else {
            self.consistency_subproof(
                old.saturating_sub(split),
                right_start,
                right_width,
                false,
                out,
            );
            out.push(self.mth(start, split));
        }
    }

    fn consistency_proof(
        &self,
        old_size: u64,
        new_size: u64,
    ) -> Result<Vec<Vec<u8>>, ProofServingError> {
        if old_size == 0 || old_size > new_size {
            return Err(ProofServingError::InvalidInput("proof.consistency"));
        }
        if old_size == new_size {
            return Ok(Vec::new());
        }
        let old = usize::try_from(old_size).map_err(|_| ProofServingError::Internal)?;
        let new = usize::try_from(new_size).map_err(|_| ProofServingError::Internal)?;
        if new > self.len() {
            return Err(ProofServingError::Internal);
        }
        let mut out = Vec::new();
        self.consistency_subproof(old, 0, new, true, &mut out);
        if out.len() > MAX_PUBLICATION_PROOF_NODES {
            return Err(ProofServingError::ProofBudgetExceeded("consistencyNodes"));
        }
        Ok(out)
    }
}

fn split_point_u64(n: u64) -> u64 {
    let mut k = 1u64;
    while k.saturating_mul(2) < n {
        k = k.saturating_mul(2);
    }
    k
}

/// Caller entitlement for a protected publication-proof export.
///
/// The value is the result of the authenticated route's authorization check,
/// not a client assertion. This core evaluates it before opening any storage
/// object. Only full domain-audit entitlement can produce a complete suffix;
/// every other principal receives the uniform protected-unavailable refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProofServingEntitlement {
    /// Principal is authorized for every native header in the domain suffix.
    FullDomainAudit,
    /// Principal is not authorized for the complete contiguous suffix.
    OrdinaryWriter,
}

/// A client's independently verified warm publication pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PriorPublicationNotePin {
    /// Tree size of the exact prior signed note.
    pub tree_size: u64,
    /// SHA-256 digest of the exact unsigned note body.
    pub note_digest: [u8; PUBLICATION_DIGEST_BYTES],
}

/// Proof-export request after route authentication and authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationProofRequest {
    /// Authorization outcome established before this module is called.
    pub entitlement: ProofServingEntitlement,
    /// Warm prior publication pin; absent requests the cold suffix from zero.
    pub prior: Option<PriorPublicationNotePin>,
    /// Additional positions outside the served suffix needed by other proof roles.
    pub additional_positions: BTreeSet<u64>,
}

/// Detached checkpoint signature bytes for one exact payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointSignature {
    /// Signature algorithm bytes.
    pub algorithm: Vec<u8>,
    /// Signature bytes.
    pub signature: Vec<u8>,
}

/// Read-only source of detached native checkpoint signatures.
///
/// Implementations look up signatures by the decoded checkpoint and exact
/// payload. Returning `None` is silence and is never treated as an empty or
/// invalid signature.
pub trait CheckpointSignatureSource: fmt::Debug {
    /// Returns the detached signature for one exact checkpoint payload.
    fn checkpoint_signature(
        &self,
        checkpoint: &CheckpointV2,
        payload: &[u8],
    ) -> Option<CheckpointSignature>;
}

impl<F> CheckpointSignatureSource for F
where
    F: Fn(&CheckpointV2, &[u8]) -> Option<CheckpointSignature> + fmt::Debug,
{
    fn checkpoint_signature(
        &self,
        checkpoint: &CheckpointV2,
        payload: &[u8],
    ) -> Option<CheckpointSignature> {
        self(checkpoint, payload)
    }
}

/// Exact signed note and any strict evidence stored under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedPublicationNote {
    /// Publication tree size named by the note.
    pub tree_size: u64,
    /// SHA-256 digest of the unsigned note body.
    pub note_digest: [u8; PUBLICATION_DIGEST_BYTES],
    /// Exact complete signed-note bytes.
    pub signed_note: Vec<u8>,
    /// Exact detached strict witness items, empty when strict evidence is absent.
    pub strict_items: Vec<Vec<u8>>,
}

/// Complete exact publication proof serving response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationProofResponse {
    /// First position in the contiguous suffix.
    pub start_position: u64,
    /// Covering publication tree size.
    pub covering_size: u64,
    /// Signed note covering the complete response.
    pub covering_note: ServedPublicationNote,
    /// Signed prior note when this is a warm extension.
    pub prior_note: Option<ServedPublicationNote>,
    /// Section-9 contiguous authorized suffix items.
    pub leaves: Vec<PublicationLeafItem>,
    /// Section-10 inclusion and extension proof items.
    pub proofs: Vec<PublicationProofItem>,
}

/// Exact pair of conflicting signed notes, ordered as fork evidence requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictingSignedNotes {
    /// Lexicographically smaller complete signed note.
    pub left: Vec<u8>,
    /// Lexicographically larger complete signed note.
    pub right: Vec<u8>,
}

/// Result of comparing an externally observed note with durable serving state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservedNoteComparison {
    /// Stored and observed notes bind the same unsigned note body bytes.
    Consistent {
        /// Whether the complete signed-note encodings are byte-identical.
        exact_bytes: bool,
    },
    /// No stored note exists at the observed tree size. This is silence, not fork evidence.
    Unavailable,
    /// Both sides are valid same-size notes with incompatible roots.
    Fork(ConflictingSignedNotes),
}

/// Why proof or fork serving was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofServingError {
    /// Configuration is internally inconsistent.
    InvalidConfig(&'static str),
    /// Caller input is malformed or outside the requested proof boundary.
    InvalidInput(&'static str),
    /// The caller lacks complete contiguous-suffix authority. This outcome is
    /// intentionally free of object IDs, positions and neighboring scope facts.
    ProtectedProofUnavailable,
    /// The advertised publication head is absent.
    HeadUnavailable,
    /// The advertised head is malformed or inconsistent.
    InvalidHead(&'static str),
    /// A signed note is absent at a promised tree size.
    NoteUnavailable {
        /// Promised publication tree size.
        tree_size: u64,
    },
    /// A stored or observed note is malformed, unqualified or outside the pinned scope.
    InvalidNote {
        /// Tree size being read or compared.
        tree_size: u64,
        /// Stable field or predicate name.
        field: &'static str,
    },
    /// A note exists at the promised size but is not the exact pinned note body.
    WrongNoteDigest {
        /// Promised publication tree size.
        tree_size: u64,
    },
    /// Strict evidence required by policy is absent at a tree size.
    StrictEvidenceUnavailable {
        /// Promised publication tree size.
        tree_size: u64,
    },
    /// Strict evidence bytes are malformed.
    InvalidStrictEvidence {
        /// Tree size whose bundle failed.
        tree_size: u64,
    },
    /// No bytes exist at a promised immutable leaf position. This is silence.
    LeafMissing {
        /// Promised zero-based publication position.
        position: u64,
    },
    /// Bytes at the promised immutable leaf position decode for another position.
    WrongLeafPosition {
        /// Position named by the immutable object path.
        promised: u64,
        /// Position inside the decoded checkpoint bytes.
        actual: u64,
    },
    /// Bytes at a leaf are malformed or outside the pinned publication scope.
    InvalidLeaf {
        /// Zero-based publication position.
        position: u64,
        /// Stable field or predicate name.
        field: &'static str,
    },
    /// The detached native signature for a leaf is absent.
    LeafSignatureMissing {
        /// Zero-based publication position.
        position: u64,
    },
    /// The detached native signature for a leaf does not verify.
    InvalidLeafSignature {
        /// Zero-based publication position.
        position: u64,
    },
    /// Stored adjacent signed leaves contradict one another.
    LeafContradiction {
        /// Position of the dependent leaf that names the contradiction.
        position: u64,
    },
    /// Recomputed leaf-chain root does not match the advertised or witnessed root.
    InconsistentRoot {
        /// Tree size whose root mismatch was detected.
        tree_size: u64,
    },
    /// Immutable interior subtree evidence required for bounded serving is absent.
    SubtreeUnavailable {
        /// First leaf position in the aligned power-of-two subtree.
        start: u64,
        /// Number of leaves in the aligned power-of-two subtree.
        width: u64,
    },
    /// A deterministic proof-serving budget was exceeded.
    ProofBudgetExceeded(&'static str),
    /// Storage failed after authorization.
    Storage(StorageFailure),
    /// Internal checked-state invariant failed.
    Internal,
}

impl ProofServingError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "ERR_PROOF_SERVING_CONFIG",
            Self::InvalidInput(_) => "ERR_PROOF_SERVING_INPUT",
            Self::ProtectedProofUnavailable => "ERR_PROTECTED_PROOF_UNAVAILABLE",
            Self::HeadUnavailable => "ERR_PROOF_SERVING_HEAD_UNAVAILABLE",
            Self::InvalidHead(_) => "ERR_PROOF_SERVING_INVALID_HEAD",
            Self::NoteUnavailable { .. } => "ERR_PROOF_SERVING_NOTE_UNAVAILABLE",
            Self::InvalidNote { .. } => "ERR_PROOF_SERVING_INVALID_NOTE",
            Self::WrongNoteDigest { .. } => "ERR_PROOF_SERVING_WRONG_NOTE",
            Self::StrictEvidenceUnavailable { .. } => "ERR_PROOF_SERVING_STRICT_UNAVAILABLE",
            Self::InvalidStrictEvidence { .. } => "ERR_PROOF_SERVING_INVALID_STRICT",
            Self::LeafMissing { .. } => "ERR_PROOF_SERVING_LEAF_MISSING",
            Self::WrongLeafPosition { .. } => "ERR_PROOF_SERVING_WRONG_LEAF_POSITION",
            Self::InvalidLeaf { .. } => "ERR_PROOF_SERVING_INVALID_LEAF",
            Self::LeafSignatureMissing { .. } => "ERR_PROOF_SERVING_SIGNATURE_MISSING",
            Self::InvalidLeafSignature { .. } => "ERR_PROOF_SERVING_INVALID_SIGNATURE",
            Self::LeafContradiction { .. } => "ERR_PROOF_SERVING_LEAF_CONTRADICTION",
            Self::InconsistentRoot { .. } => "ERR_PROOF_SERVING_INCONSISTENT_ROOT",
            Self::SubtreeUnavailable { .. } => "ERR_PROOF_SERVING_SUBTREE_UNAVAILABLE",
            Self::ProofBudgetExceeded(_) => "ERR_PROOF_BUDGET_EXCEEDED",
            Self::Storage(error) => error.code(),
            Self::Internal => "ERR_INTERNAL",
        }
    }

    /// Adapter HTTP status mapping for this boundary.
    pub fn http_status(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::ProtectedProofUnavailable
            | Self::HeadUnavailable
            | Self::NoteUnavailable { .. }
            | Self::StrictEvidenceUnavailable { .. }
            | Self::LeafMissing { .. }
            | Self::LeafSignatureMissing { .. }
            | Self::SubtreeUnavailable { .. } => 503,
            Self::ProofBudgetExceeded(_) => 413,
            Self::Storage(_) => 503,
            _ => 500,
        }
    }
}

impl fmt::Display for ProofServingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}
impl Error for ProofServingError {}

fn invalid_note(tree_size: u64, field: &'static str) -> ProofServingError {
    ProofServingError::InvalidNote { tree_size, field }
}

fn invalid_leaf(position: u64, field: &'static str) -> ProofServingError {
    ProofServingError::InvalidLeaf { position, field }
}

fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    limit: usize,
) -> Result<Option<Vec<u8>>, ProofServingError> {
    let mut out = Vec::new();
    loop {
        let width = 8192usize.min(storage.max_read_bytes());
        if width == 0 {
            return Err(ProofServingError::Storage(StorageFailure::BoundsExceeded));
        }
        let mut chunk = vec![0u8; width];
        let offset = u64::try_from(out.len())
            .map_err(|_| ProofServingError::Storage(StorageFailure::BoundsExceeded))?;
        let read = match storage.read_at(path, offset, &mut chunk) {
            Ok(read) => read,
            Err(StorageFailure::NotFound) if out.is_empty() => return Ok(None),
            Err(error) => return Err(ProofServingError::Storage(error)),
        };
        if read == 0 {
            return Ok(Some(out));
        }
        if read > chunk.len() || out.len().checked_add(read).is_none_or(|len| len > limit) {
            return Err(ProofServingError::Storage(StorageFailure::Corrupted));
        }
        let Some(part) = chunk.get(..read) else {
            return Err(ProofServingError::Storage(StorageFailure::Corrupted));
        };
        out.extend_from_slice(part);
    }
}

fn digest32_list(
    values: Vec<Vec<u8>>,
) -> Result<Vec<[u8; PUBLICATION_DIGEST_BYTES]>, ProofServingError> {
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let mut digest = [0u8; PUBLICATION_DIGEST_BYTES];
        if value.len() != PUBLICATION_DIGEST_BYTES {
            return Err(ProofServingError::Internal);
        }
        digest.copy_from_slice(&value);
        out.push(digest);
    }
    Ok(out)
}

fn encode_signed_checkpoint(
    payload: &[u8],
    signature: &CheckpointSignature,
) -> Result<Vec<u8>, ProofServingError> {
    let mut out = Vec::new();
    put_b(&mut out, payload).map_err(|_| ProofServingError::Internal)?;
    put_b(&mut out, &signature.algorithm).map_err(|_| ProofServingError::Internal)?;
    put_b(&mut out, &signature.signature).map_err(|_| ProofServingError::Internal)?;
    Ok(out)
}

fn decode_strict_bundle(bytes: &[u8], tree_size: u64) -> Result<Vec<Vec<u8>>, ProofServingError> {
    let mut r = Reader::new(bytes);
    let mut decode = || -> Result<Vec<Vec<u8>>, RecordError> {
        r.tag(STRICT_BUNDLE_TAG)?;
        r.u64_in(&[1])?;
        let count = r.count(4)?;
        if count > MAX_STRICT_ITEMS {
            return Err(r.error_here(RecordErrorKind::Malformed));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(r.b()?.bytes.to_vec());
        }
        r.finish()?;
        if out.is_empty() {
            return Err(r.error_here(RecordErrorKind::InvalidValue));
        }
        Ok(out)
    };
    decode().map_err(|_| ProofServingError::InvalidStrictEvidence { tree_size })
}

fn paths_overlap(left: &StoragePath, right: &StoragePath) -> bool {
    let left: Vec<_> = left.segments().collect();
    let right: Vec<_> = right.segments().collect();
    let common = left.len().min(right.len());
    let (Some(left_prefix), Some(right_prefix)) = (left.get(..common), right.get(..common)) else {
        return false;
    };
    left_prefix == right_prefix
}

fn validate_path_isolation(
    publication_paths: &PublicationPaths,
    quorum_paths: &WitnessQuorumPaths,
) -> Result<(), ProofServingError> {
    let leaf0 = publication_paths
        .leaf_path(0)
        .map_err(|_| ProofServingError::InvalidConfig("leafPath"))?;
    let note0 = quorum_paths
        .note_path(0)
        .map_err(|_| ProofServingError::InvalidConfig("notePath"))?;
    let strict0 = quorum_paths
        .strict_path(0)
        .map_err(|_| ProofServingError::InvalidConfig("strictPath"))?;
    let leaf_dir = leaf0.parent();
    let note_dir = note0.parent();
    let strict_dir = strict0.parent();
    let files = [
        publication_paths.state(),
        publication_paths.head(),
        quorum_paths.state(),
    ];
    if paths_overlap(&leaf_dir, &note_dir)
        || paths_overlap(&leaf_dir, &strict_dir)
        || paths_overlap(&note_dir, &strict_dir)
    {
        return Err(ProofServingError::InvalidConfig("paths"));
    }
    for (index, file) in files.iter().enumerate() {
        for other in files.iter().skip(index.saturating_add(1)) {
            if paths_overlap(file, other) {
                return Err(ProofServingError::InvalidConfig("paths"));
            }
        }
        if paths_overlap(file, &leaf_dir)
            || paths_overlap(file, &note_dir)
            || paths_overlap(file, &strict_dir)
        {
            return Err(ProofServingError::InvalidConfig("paths"));
        }
    }
    Ok(())
}

#[derive(Debug)]
struct LoadedLeaf {
    checkpoint: CheckpointV2,
    payload: Vec<u8>,
    signature: CheckpointSignature,
}

type LoadedLeaves = (BTreeMap<u64, Vec<u8>>, BTreeMap<u64, LoadedLeaf>);

/// Sans-I/O publication proof and fork server.
#[derive(Debug)]
pub struct ProofServingServer<S> {
    storage: S,
    publication_paths: PublicationPaths,
    quorum_paths: WitnessQuorumPaths,
    pins: WitnessQuorumPins,
    max_leaves: u64,
}

impl<S: StorageFs> ProofServingServer<S> {
    /// Creates a server after validating the single trust-boundary pin.
    pub fn new(
        storage: S,
        publication_paths: PublicationPaths,
        quorum_paths: WitnessQuorumPaths,
        pins: WitnessQuorumPins,
    ) -> Result<Self, ProofServingError> {
        pins.validate()
            .map_err(|_| ProofServingError::InvalidConfig("pins"))?;
        validate_path_isolation(&publication_paths, &quorum_paths)?;
        Ok(Self {
            storage,
            publication_paths,
            quorum_paths,
            pins,
            max_leaves: MAX_PUBLICATION_LEAVES,
        })
    }

    /// Mutably borrows storage for deterministic fault control in simulations.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the server and returns storage.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Sets a smaller deterministic leaf budget for profile tests.
    pub fn set_max_leaves(&mut self, max_leaves: u64) -> Result<(), ProofServingError> {
        if max_leaves == 0 || max_leaves > MAX_PUBLICATION_LEAVES {
            return Err(ProofServingError::InvalidConfig("maxLeaves"));
        }
        self.max_leaves = max_leaves;
        Ok(())
    }

    fn strict_required(&self) -> bool {
        self.pins.publication.profiles.contains(Profile::Strict)
    }

    fn verify_note_quorum(
        &self,
        note: &ParsedPublicationNote,
        signed_note: &[u8],
        verifier: &dyn NoteSignatureVerifier,
    ) -> Result<(), ProofServingError> {
        let Some(keys) = verifier.verify_note_signers(&note.note_text, signed_note) else {
            return Err(invalid_note(note.tree_size, "signature"));
        };
        let mut seen_keys = BTreeSet::new();
        for key in keys {
            if !seen_keys.insert(key.clone()) {
                return Err(invalid_note(note.tree_size, "duplicateSignerKey"));
            }
            let known = key == self.pins.publisher_note_key
                || self
                    .pins
                    .roster
                    .operators
                    .iter()
                    .any(|operator| operator.note_keys.iter().any(|pinned| pinned == &key));
            if !known {
                return Err(invalid_note(note.tree_size, "unknownSigner"));
            }
        }
        if !seen_keys.contains(&self.pins.publisher_note_key) {
            return Err(invalid_note(note.tree_size, "publisher"));
        }
        let mut operators = BTreeSet::new();
        for operator in &self.pins.roster.operators {
            if operator
                .note_keys
                .iter()
                .all(|pinned| seen_keys.contains(pinned))
            {
                operators.insert(operator.id);
            }
        }
        let seen = u64::try_from(operators.len()).unwrap_or(u64::MAX);
        if seen < self.pins.roster.q {
            return Err(invalid_note(note.tree_size, "quorum"));
        }
        Ok(())
    }

    fn parse_note(
        &self,
        signed_note: &[u8],
        expected_size: u64,
        verifier: &dyn NoteSignatureVerifier,
    ) -> Result<ParsedPublicationNote, ProofServingError> {
        if signed_note.is_empty() || signed_note.len() > MAX_NOTE_BYTES {
            return Err(invalid_note(expected_size, "bytes"));
        }
        let note = parse_publication_note(signed_note, 0)
            .map_err(|_| invalid_note(expected_size, "parse"))?;
        if note.tree_size != expected_size {
            return Err(invalid_note(expected_size, "treeSize"));
        }
        if note.origin != self.pins.publication.origin {
            return Err(invalid_note(expected_size, "origin"));
        }
        self.verify_note_quorum(&note, signed_note, verifier)?;
        Ok(note)
    }

    fn read_note(
        &mut self,
        tree_size: u64,
        verifier: &dyn NoteSignatureVerifier,
    ) -> Result<(ParsedPublicationNote, ServedPublicationNote), ProofServingError> {
        let path = self
            .quorum_paths
            .note_path(tree_size)
            .map_err(|_| ProofServingError::InvalidConfig("notePath"))?;
        let Some(bytes) = read_object(&mut self.storage, &path, MAX_NOTE_BYTES)? else {
            return Err(ProofServingError::NoteUnavailable { tree_size });
        };
        let note = self.parse_note(&bytes, tree_size, verifier)?;
        let strict_items = if self.strict_required() {
            let strict_path = self
                .quorum_paths
                .strict_path(tree_size)
                .map_err(|_| ProofServingError::InvalidConfig("strictPath"))?;
            let Some(bundle) =
                read_object(&mut self.storage, &strict_path, MAX_STRICT_BUNDLE_BYTES)?
            else {
                return Err(ProofServingError::StrictEvidenceUnavailable { tree_size });
            };
            decode_strict_bundle(&bundle, tree_size)?
        } else {
            Vec::new()
        };
        let note_digest = note.digest32;
        Ok((
            note,
            ServedPublicationNote {
                tree_size,
                note_digest,
                signed_note: bytes,
                strict_items,
            },
        ))
    }

    fn decode_leaf_checkpoint(
        &self,
        payload: &[u8],
        position: u64,
    ) -> Result<CheckpointV2, ProofServingError> {
        if payload.is_empty() || payload.len() > MAX_PUBLICATION_LEAF_BYTES {
            return Err(invalid_leaf(position, "bytes"));
        }
        let profiles = &self.pins.publication.profiles;
        if let Ok(checkpoint) =
            checkpoint_v2::decode(payload, profiles, &self.pins.publication.identity)
        {
            return Ok(checkpoint);
        }
        if let Ok(checkpoint) =
            checkpoint_v2::decode(payload, profiles, &self.pins.publication.dependent)
        {
            return Ok(checkpoint);
        }
        Err(invalid_leaf(position, "checkpoint"))
    }

    fn hash_payload(
        &self,
        payload: &[u8],
        position: u64,
        native: &dyn NativeHasher,
    ) -> Result<Vec<u8>, ProofServingError> {
        let alg = match self.pins.publication.native {
            pqvcs_server_ops::envelope_v2::NativeHash::Sha384 => HashAlg::Sha384,
            pqvcs_server_ops::envelope_v2::NativeHash::Sha512 => HashAlg::Sha512,
        };
        let digest = native
            .hash(alg, payload)
            .ok_or_else(|| invalid_leaf(position, "hashUnavailable"))?;
        if digest.len() != alg.width() {
            return Err(invalid_leaf(position, "hashWidth"));
        }
        Ok(digest)
    }

    fn load_leaves(
        &mut self,
        sequence_start: u64,
        covering_size: u64,
        native: &dyn NativeHasher,
        signatures: &dyn CheckpointSignatureSource,
        signature_verifier: &dyn NativeHeadSignatureVerifier,
    ) -> Result<LoadedLeaves, ProofServingError> {
        let mut leaf_hashes = BTreeMap::new();
        let mut leaves = BTreeMap::new();
        let mut previous_payload_hash: Option<Vec<u8>> = None;
        let mut previous_checkpoint: Option<CheckpointV2> = None;
        let mut previous_by_log: BTreeMap<[u8; 16], CheckpointV2> = BTreeMap::new();
        for position in sequence_start..covering_size {
            let path = self
                .publication_paths
                .leaf_path(position)
                .map_err(|_| ProofServingError::InvalidConfig("leafPath"))?;
            let Some(payload) = read_object(&mut self.storage, &path, MAX_PUBLICATION_LEAF_BYTES)?
            else {
                return Err(ProofServingError::LeafMissing { position });
            };
            let checkpoint = self.decode_leaf_checkpoint(&payload, position)?;
            if checkpoint.publication_position != position {
                return Err(ProofServingError::WrongLeafPosition {
                    promised: position,
                    actual: checkpoint.publication_position,
                });
            }
            if checkpoint.origin != self.pins.publication.origin {
                return Err(invalid_leaf(position, "origin"));
            }
            if checkpoint.domain != self.pins.publication.identity.domain {
                return Err(invalid_leaf(position, "domain"));
            }
            let expected_native = match self.pins.publication.native {
                pqvcs_server_ops::envelope_v2::NativeHash::Sha384 => HashAlg::Sha384,
                pqvcs_server_ops::envelope_v2::NativeHash::Sha512 => HashAlg::Sha512,
            };
            if checkpoint.native_hash != expected_native.name() {
                return Err(invalid_leaf(position, "nativeHash"));
            }
            let payload_hash = self.hash_payload(&payload, position, native)?;
            let expected_kind = if position % 2 == 0 {
                checkpoint_v2::CheckpointKind::Identity
            } else {
                checkpoint_v2::CheckpointKind::AuthorityJournal
            };
            if checkpoint.kind != expected_kind {
                return Err(invalid_leaf(position, "pairOrder"));
            }
            if checkpoint.kind == checkpoint_v2::CheckpointKind::Identity {
                if checkpoint.size != checkpoint.identity_size
                    || checkpoint.native_root != checkpoint.identity_root
                {
                    return Err(invalid_leaf(position, "identityBinding"));
                }
            } else {
                if checkpoint.size != checkpoint.cut_size
                    || checkpoint.native_root != checkpoint.cut_root
                {
                    return Err(invalid_leaf(position, "journalBinding"));
                }
                let Some(previous_hash) = &previous_payload_hash else {
                    return Err(invalid_leaf(position, "anchorMissing"));
                };
                if checkpoint.anchor_payload_hash != *previous_hash {
                    return Err(ProofServingError::LeafContradiction { position });
                }
                let Some(anchor) = &previous_checkpoint else {
                    return Err(invalid_leaf(position, "anchorMissing"));
                };
                if anchor.kind != checkpoint_v2::CheckpointKind::Identity
                    || anchor.cut_size != checkpoint.cut_size
                    || anchor.cut_root != checkpoint.cut_root
                    || anchor.identity_size != checkpoint.identity_size
                    || anchor.identity_root != checkpoint.identity_root
                {
                    return Err(invalid_leaf(position, "pairFields"));
                }
                if anchor.checkpoint_ms > checkpoint.checkpoint_ms
                    || anchor.covered_through_ms != checkpoint.covered_through_ms
                    || checkpoint.covered_through_ms > checkpoint.checkpoint_ms
                {
                    return Err(invalid_leaf(position, "time"));
                }
            }
            if let Some(previous) = previous_by_log.get(&checkpoint.log) {
                checkpoint_v2::check_successor(previous, &checkpoint)
                    .map_err(|_| invalid_leaf(position, "successor"))?;
            }
            previous_by_log.insert(checkpoint.log, checkpoint.clone());
            let Some(signature) = signatures.checkpoint_signature(&checkpoint, &payload) else {
                return Err(ProofServingError::LeafSignatureMissing { position });
            };
            match signature_verifier.verify_checkpoint_signature(
                &checkpoint,
                &payload,
                &signature.algorithm,
                &signature.signature,
            ) {
                Some(true) => {}
                _ => return Err(ProofServingError::InvalidLeafSignature { position }),
            }
            leaf_hashes.insert(position, leaf_hash(&payload));
            previous_payload_hash = Some(payload_hash);
            previous_checkpoint = Some(checkpoint.clone());
            leaves.insert(
                position,
                LoadedLeaf {
                    checkpoint,
                    payload,
                    signature,
                },
            );
        }
        Ok((leaf_hashes, leaves))
    }

    fn sparse_mth(
        &mut self,
        start: u64,
        width: u64,
        leaf_hashes: &BTreeMap<u64, Vec<u8>>,
        proof_positions: &BTreeSet<u64>,
        memo: &mut BTreeMap<(u64, u64), Vec<u8>>,
    ) -> Result<Vec<u8>, ProofServingError> {
        if width == 0 {
            return Ok(sha256(&[]));
        }
        if let Some(cached) = memo.get(&(start, width)) {
            return Ok(cached.clone());
        }
        if width == 1 {
            let hash = if let Some(hash) = leaf_hashes.get(&start) {
                hash.clone()
            } else {
                let path = self
                    .publication_paths
                    .leaf_path(start)
                    .map_err(|_| ProofServingError::InvalidConfig("leafPath"))?;
                let Some(payload) =
                    read_object(&mut self.storage, &path, MAX_PUBLICATION_LEAF_BYTES)?
                else {
                    return Err(ProofServingError::LeafMissing { position: start });
                };
                leaf_hash(&payload)
            };
            memo.insert((start, width), hash.clone());
            return Ok(hash);
        }
        let end = start
            .checked_add(width)
            .ok_or(ProofServingError::Internal)?;
        if width.is_power_of_two() {
            let contains_proof_position = proof_positions.range(start..end).next().is_some();
            let loaded = leaf_hashes.range(start..end).count();
            let fully_loaded = u64::try_from(loaded).ok() == Some(width);
            if !contains_proof_position && !fully_loaded {
                let path = self
                    .publication_paths
                    .subtree_path(start, width)
                    .map_err(|_| ProofServingError::InvalidConfig("subtreePath"))?;
                let Some(bytes) = read_object(&mut self.storage, &path, 33)? else {
                    return Err(ProofServingError::SubtreeUnavailable { start, width });
                };
                if bytes.len() != PUBLICATION_DIGEST_BYTES {
                    return Err(ProofServingError::Storage(StorageFailure::Corrupted));
                }
                memo.insert((start, width), bytes.clone());
                return Ok(bytes);
            }
        }
        let split = split_point_u64(width);
        let right_start = start
            .checked_add(split)
            .ok_or(ProofServingError::Internal)?;
        let right_width = width
            .checked_sub(split)
            .ok_or(ProofServingError::Internal)?;
        let left = self.sparse_mth(start, split, leaf_hashes, proof_positions, memo)?;
        let right =
            self.sparse_mth(right_start, right_width, leaf_hashes, proof_positions, memo)?;
        let hash = node_hash(&left, &right);
        memo.insert((start, width), hash.clone());
        Ok(hash)
    }

    #[allow(clippy::too_many_arguments)]
    fn sparse_inclusion_path(
        &mut self,
        index: u64,
        start: u64,
        width: u64,
        leaf_hashes: &BTreeMap<u64, Vec<u8>>,
        proof_positions: &BTreeSet<u64>,
        memo: &mut BTreeMap<(u64, u64), Vec<u8>>,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), ProofServingError> {
        if width <= 1 {
            return Ok(());
        }
        let split = split_point_u64(width);
        let right_start = start
            .checked_add(split)
            .ok_or(ProofServingError::Internal)?;
        let right_width = width
            .checked_sub(split)
            .ok_or(ProofServingError::Internal)?;
        if index < split {
            self.sparse_inclusion_path(
                index,
                start,
                split,
                leaf_hashes,
                proof_positions,
                memo,
                out,
            )?;
            out.push(self.sparse_mth(
                right_start,
                right_width,
                leaf_hashes,
                proof_positions,
                memo,
            )?);
        } else {
            self.sparse_inclusion_path(
                index
                    .checked_sub(split)
                    .ok_or(ProofServingError::Internal)?,
                right_start,
                right_width,
                leaf_hashes,
                proof_positions,
                memo,
                out,
            )?;
            out.push(self.sparse_mth(start, split, leaf_hashes, proof_positions, memo)?);
        }
        Ok(())
    }

    fn sparse_inclusion_proof(
        &mut self,
        index: u64,
        size: u64,
        leaf_hashes: &BTreeMap<u64, Vec<u8>>,
        proof_positions: &BTreeSet<u64>,
        memo: &mut BTreeMap<(u64, u64), Vec<u8>>,
    ) -> Result<Vec<Vec<u8>>, ProofServingError> {
        if index >= size {
            return Err(ProofServingError::InvalidInput("proof.index"));
        }
        let mut out = Vec::new();
        self.sparse_inclusion_path(index, 0, size, leaf_hashes, proof_positions, memo, &mut out)?;
        if out.len() > MAX_PUBLICATION_PROOF_NODES {
            return Err(ProofServingError::ProofBudgetExceeded("inclusionNodes"));
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn sparse_consistency_subproof(
        &mut self,
        old: u64,
        start: u64,
        width: u64,
        complete: bool,
        leaf_hashes: &BTreeMap<u64, Vec<u8>>,
        proof_positions: &BTreeSet<u64>,
        memo: &mut BTreeMap<(u64, u64), Vec<u8>>,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), ProofServingError> {
        if old == width {
            if !complete {
                out.push(self.sparse_mth(start, width, leaf_hashes, proof_positions, memo)?);
            }
            return Ok(());
        }
        if old == 0 || old > width {
            return Ok(());
        }
        let split = split_point_u64(width);
        let right_start = start
            .checked_add(split)
            .ok_or(ProofServingError::Internal)?;
        let right_width = width
            .checked_sub(split)
            .ok_or(ProofServingError::Internal)?;
        if old <= split {
            self.sparse_consistency_subproof(
                old,
                start,
                split,
                complete,
                leaf_hashes,
                proof_positions,
                memo,
                out,
            )?;
            out.push(self.sparse_mth(
                right_start,
                right_width,
                leaf_hashes,
                proof_positions,
                memo,
            )?);
        } else {
            self.sparse_consistency_subproof(
                old.checked_sub(split).ok_or(ProofServingError::Internal)?,
                right_start,
                right_width,
                false,
                leaf_hashes,
                proof_positions,
                memo,
                out,
            )?;
            out.push(self.sparse_mth(start, split, leaf_hashes, proof_positions, memo)?);
        }
        Ok(())
    }

    fn sparse_consistency_proof(
        &mut self,
        old_size: u64,
        new_size: u64,
        leaf_hashes: &BTreeMap<u64, Vec<u8>>,
        proof_positions: &BTreeSet<u64>,
        memo: &mut BTreeMap<(u64, u64), Vec<u8>>,
    ) -> Result<Vec<Vec<u8>>, ProofServingError> {
        if old_size == 0 || old_size > new_size {
            return Err(ProofServingError::InvalidInput("proof.consistency"));
        }
        if old_size == new_size {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        self.sparse_consistency_subproof(
            old_size,
            0,
            new_size,
            true,
            leaf_hashes,
            proof_positions,
            memo,
            &mut out,
        )?;
        if out.len() > MAX_PUBLICATION_PROOF_NODES {
            return Err(ProofServingError::ProofBudgetExceeded("consistencyNodes"));
        }
        Ok(out)
    }

    fn native_algorithm(&self) -> HashAlg {
        match self.pins.publication.native {
            pqvcs_server_ops::envelope_v2::NativeHash::Sha384 => HashAlg::Sha384,
            pqvcs_server_ops::envelope_v2::NativeHash::Sha512 => HashAlg::Sha512,
        }
    }

    fn validate_note_strict(
        &mut self,
        note: &ParsedPublicationNote,
        served: &ServedPublicationNote,
        leaves: &BTreeMap<u64, LoadedLeaf>,
        native: &dyn NativeHasher,
        keys: &dyn KeyIdDerivation,
        strict_signatures: &dyn StrictWitnessSignatureVerifier,
    ) -> Result<(), ProofServingError> {
        if served.strict_items.is_empty() {
            return Err(ProofServingError::InvalidStrictEvidence {
                tree_size: note.tree_size,
            });
        }
        let alg = self.native_algorithm();
        let anchor_position =
            note.tree_size
                .checked_sub(2)
                .ok_or(ProofServingError::InvalidStrictEvidence {
                    tree_size: note.tree_size,
                })?;
        let dependent_position =
            note.tree_size
                .checked_sub(1)
                .ok_or(ProofServingError::InvalidStrictEvidence {
                    tree_size: note.tree_size,
                })?;
        let mut targets = Vec::new();
        for position in [anchor_position, dependent_position] {
            let Some(leaf) = leaves.get(&position) else {
                return Err(ProofServingError::InvalidStrictEvidence {
                    tree_size: note.tree_size,
                });
            };
            let digest = native.hash(alg, &leaf.payload).ok_or(
                ProofServingError::InvalidStrictEvidence {
                    tree_size: note.tree_size,
                },
            )?;
            if digest.len() != alg.width() {
                return Err(ProofServingError::InvalidStrictEvidence {
                    tree_size: note.tree_size,
                });
            }
            targets.push(StrictTarget {
                checkpoint: leaf.checkpoint.clone(),
                payload_id: TypedId { alg, digest },
                position,
            });
        }
        let target_refs: Vec<&StrictTarget> = targets.iter().collect();
        let item_refs: Vec<&[u8]> = served.strict_items.iter().map(Vec::as_slice).collect();
        validate_strict_items(
            &self.pins,
            &item_refs,
            note,
            &target_refs,
            native,
            keys,
            strict_signatures,
        )
        .map(|_| ())
        .map_err(|_| ProofServingError::InvalidStrictEvidence {
            tree_size: note.tree_size,
        })
    }

    fn make_inclusion_item(
        &self,
        position: u64,
        size: u64,
        note_digest: [u8; PUBLICATION_DIGEST_BYTES],
        proof: Vec<Vec<u8>>,
    ) -> Result<PublicationProofItem, ProofServingError> {
        Ok(PublicationProofItem {
            role: PublicationProofRole::Leaf,
            origin: self.pins.publication.origin.clone(),
            publication_log: self.pins.roster.log,
            old_note_digest: Vec::new(),
            new_note_digest: note_digest,
            proof: PublicationProofBody::Inclusion(PublicationPath {
                log: self.pins.roster.log,
                index: position,
                size,
                siblings: digest32_list(proof)?,
            }),
        })
    }

    /// Serves the complete contiguous proof for the current advertised head.
    ///
    /// Authorization is the first operation in this method. No object stat or
    /// read occurs when the entitlement is not full domain audit.
    #[allow(clippy::too_many_arguments)]
    pub fn serve_publication_proof(
        &mut self,
        request: &PublicationProofRequest,
        note_verifier: &dyn NoteSignatureVerifier,
        native: &dyn NativeHasher,
        signatures: &dyn CheckpointSignatureSource,
        signature_verifier: &dyn NativeHeadSignatureVerifier,
        strict_keys: &dyn KeyIdDerivation,
        strict_signatures: &dyn StrictWitnessSignatureVerifier,
    ) -> Result<PublicationProofResponse, ProofServingError> {
        if request.entitlement != ProofServingEntitlement::FullDomainAudit {
            return Err(ProofServingError::ProtectedProofUnavailable);
        }
        if request.additional_positions.len()
            > usize::try_from(self.max_leaves).unwrap_or(usize::MAX)
        {
            return Err(ProofServingError::ProofBudgetExceeded("positions"));
        }

        let Some(head_bytes) = read_object(
            &mut self.storage,
            self.publication_paths.head(),
            crate::publication_pair::MAX_PUBLICATION_HEAD_BYTES,
        )?
        else {
            return Err(ProofServingError::HeadUnavailable);
        };
        let head = PublicationHead::decode(&head_bytes, &self.pins.publication)
            .map_err(|_| ProofServingError::InvalidHead("decode"))?;
        if head.tree_size == 0 {
            return Err(ProofServingError::InvalidHead("empty"));
        }
        if head.tree_size % 2 != 0 {
            return Err(ProofServingError::InvalidHead("pairCount"));
        }
        if request
            .additional_positions
            .iter()
            .any(|position| *position >= head.tree_size)
        {
            return Err(ProofServingError::InvalidInput("additional.position"));
        }
        let (covering_note, covering_served) = self.read_note(head.tree_size, note_verifier)?;
        if covering_note.root != head.tree_root.as_slice() {
            return Err(ProofServingError::InconsistentRoot {
                tree_size: head.tree_size,
            });
        }

        let start = request.prior.map_or(0, |prior| prior.tree_size);
        if start > head.tree_size {
            return Err(ProofServingError::InvalidInput("prior.treeSize"));
        }
        let mut prior_pair = None;
        if let Some(pin) = request.prior {
            if pin.tree_size == 0 || pin.tree_size % 2 != 0 {
                return Err(ProofServingError::InvalidInput("prior.treeSize"));
            }
            let (prior_note, prior_served) = self.read_note(pin.tree_size, note_verifier)?;
            if prior_note.digest32 != pin.note_digest {
                return Err(ProofServingError::WrongNoteDigest {
                    tree_size: pin.tree_size,
                });
            }
            prior_pair = Some((prior_note, prior_served));
        }
        let suffix_len = head
            .tree_size
            .checked_sub(start)
            .ok_or(ProofServingError::InvalidInput("prior.treeSize"))?;
        if suffix_len > self.max_leaves {
            return Err(ProofServingError::ProofBudgetExceeded("leaves"));
        }

        let mut proof_positions = BTreeSet::new();
        for position in start..head.tree_size {
            proof_positions.insert(position);
        }
        for position in &request.additional_positions {
            if *position >= head.tree_size {
                return Err(ProofServingError::InvalidInput("additional.position"));
            }
            proof_positions.insert(*position);
        }
        let extension_count = usize::from(prior_pair.is_some());
        let proof_count = proof_positions
            .len()
            .checked_add(extension_count)
            .ok_or(ProofServingError::ProofBudgetExceeded("proofItems"))?;
        if proof_count > usize::try_from(self.max_leaves).unwrap_or(usize::MAX) {
            return Err(ProofServingError::ProofBudgetExceeded("proofItems"));
        }

        let sequence_start = if start == 0 || head.tree_size <= self.max_leaves {
            0
        } else {
            start.checked_sub(2).ok_or(ProofServingError::Internal)?
        };
        let (leaf_hashes, leaves) = self.load_leaves(
            sequence_start,
            head.tree_size,
            native,
            signatures,
            signature_verifier,
        )?;
        for (position, expected) in [
            (head.anchor_position, &head.anchor_payload_id),
            (head.dependent_position, &head.dependent_payload_id),
        ] {
            let Some(leaf) = leaves.get(&position) else {
                return Err(ProofServingError::Internal);
            };
            let actual = self.hash_payload(&leaf.payload, position, native)?;
            if actual != expected.digest {
                return Err(invalid_leaf(position, "headPayloadId"));
            }
        }
        let expected_anchor = head
            .tree_size
            .checked_sub(2)
            .ok_or(ProofServingError::InvalidHead("positions"))?;
        let expected_dependent = head
            .tree_size
            .checked_sub(1)
            .ok_or(ProofServingError::InvalidHead("positions"))?;
        if head.anchor_position != expected_anchor || head.dependent_position != expected_dependent
        {
            return Err(ProofServingError::InvalidHead("positions"));
        }
        let Some(anchor) = leaves.get(&head.anchor_position) else {
            return Err(ProofServingError::Internal);
        };
        let checkpoint = &anchor.checkpoint;
        let native_alg = self.native_algorithm();
        if head.identity_size != checkpoint.identity_size
            || head.identity_root.alg != native_alg
            || head.identity_root.digest != checkpoint.identity_root.1
            || head.cut_size != checkpoint.cut_size
            || head.cut_root.alg != native_alg
            || head.cut_root.digest != checkpoint.cut_root.1
            || head.heartbeat_serial != checkpoint.heartbeat_serial
            || head.checkpoint_ms != checkpoint.checkpoint_ms
            || head.covered_through_ms != checkpoint.covered_through_ms
        {
            return Err(ProofServingError::InvalidHead("checkpointFields"));
        }
        let mut root_memo = BTreeMap::new();
        if let Some((prior, _)) = &prior_pair {
            let computed_prior = self.sparse_mth(
                0,
                prior.tree_size,
                &leaf_hashes,
                &proof_positions,
                &mut root_memo,
            )?;
            if computed_prior != prior.root {
                return Err(ProofServingError::InconsistentRoot {
                    tree_size: prior.tree_size,
                });
            }
        }
        let computed_root = self.sparse_mth(
            0,
            head.tree_size,
            &leaf_hashes,
            &proof_positions,
            &mut root_memo,
        )?;
        if computed_root != head.tree_root || computed_root != covering_note.root {
            return Err(ProofServingError::InconsistentRoot {
                tree_size: head.tree_size,
            });
        }
        if self.strict_required() {
            self.validate_note_strict(
                &covering_note,
                &covering_served,
                &leaves,
                native,
                strict_keys,
                strict_signatures,
            )?;
            if let Some((prior, prior_served)) = &prior_pair {
                self.validate_note_strict(
                    prior,
                    prior_served,
                    &leaves,
                    native,
                    strict_keys,
                    strict_signatures,
                )?;
            }
        }

        let mut proofs = Vec::new();
        for position in proof_positions.iter().copied() {
            let before_prior = prior_pair
                .as_ref()
                .is_some_and(|(prior, _)| position < prior.tree_size);
            let (note_size, note_digest) = if before_prior {
                let Some((prior, _)) = &prior_pair else {
                    return Err(ProofServingError::Internal);
                };
                (prior.tree_size, prior.digest32)
            } else {
                (covering_note.tree_size, covering_note.digest32)
            };
            let proof = self.sparse_inclusion_proof(
                position,
                note_size,
                &leaf_hashes,
                &proof_positions,
                &mut root_memo,
            )?;
            proofs.push(self.make_inclusion_item(position, note_size, note_digest, proof)?);
        }
        if let Some((prior, _)) = &prior_pair {
            let consistency = self.sparse_consistency_proof(
                prior.tree_size,
                covering_note.tree_size,
                &leaf_hashes,
                &proof_positions,
                &mut root_memo,
            )?;
            proofs.push(PublicationProofItem {
                role: PublicationProofRole::Extension,
                origin: self.pins.publication.origin.clone(),
                publication_log: self.pins.roster.log,
                old_note_digest: prior.digest32.to_vec(),
                new_note_digest: covering_note.digest32,
                proof: PublicationProofBody::Extension(PublicationConsistency {
                    log: self.pins.roster.log,
                    old_size: prior.tree_size,
                    new_size: covering_note.tree_size,
                    nodes: digest32_list(consistency)?,
                }),
            });
        }

        let mut served_leaves = Vec::new();
        for position in start..head.tree_size {
            let Some(leaf) = leaves.get(&position) else {
                return Err(ProofServingError::Internal);
            };
            let signed_checkpoint = encode_signed_checkpoint(&leaf.payload, &leaf.signature)?;
            served_leaves.push(PublicationLeafItem {
                position,
                signed_checkpoint,
                checkpoint_payload: leaf.payload.clone(),
                signature_algorithm: leaf.signature.algorithm.clone(),
                signature: leaf.signature.signature.clone(),
            });
            if leaf.checkpoint.publication_position != position {
                return Err(ProofServingError::Internal);
            }
        }

        Ok(PublicationProofResponse {
            start_position: start,
            covering_size: head.tree_size,
            covering_note: covering_served,
            prior_note: prior_pair.map(|(_, served)| served),
            leaves: served_leaves,
            proofs,
        })
    }

    /// Compares an externally observed signed note with durable evidence.
    ///
    /// Authorization is again evaluated before storage. A missing local note is
    /// `Unavailable`; only two valid same-size notes with incompatible roots
    /// produce the exact ordered pair needed by `fork-evidence/v1` kind 2.
    pub fn compare_observed_note(
        &mut self,
        entitlement: ProofServingEntitlement,
        observed_signed_note: &[u8],
        note_verifier: &dyn NoteSignatureVerifier,
    ) -> Result<ObservedNoteComparison, ProofServingError> {
        if entitlement != ProofServingEntitlement::FullDomainAudit {
            return Err(ProofServingError::ProtectedProofUnavailable);
        }
        let observed = parse_publication_note(observed_signed_note, 0)
            .map_err(|_| invalid_note(0, "parse"))?;
        let tree_size = observed.tree_size;
        self.parse_note(observed_signed_note, tree_size, note_verifier)?;
        let path = self
            .quorum_paths
            .note_path(tree_size)
            .map_err(|_| ProofServingError::InvalidConfig("notePath"))?;
        let Some(stored) = read_object(&mut self.storage, &path, MAX_NOTE_BYTES)? else {
            return Ok(ObservedNoteComparison::Unavailable);
        };
        let stored_note = self.parse_note(&stored, tree_size, note_verifier)?;
        if stored_note.note_text == observed.note_text {
            return Ok(ObservedNoteComparison::Consistent {
                exact_bytes: stored == observed_signed_note,
            });
        }
        if stored_note.root == observed.root {
            return Ok(ObservedNoteComparison::Consistent { exact_bytes: false });
        }
        let (left, right) = if stored.as_slice() < observed_signed_note {
            (stored, observed_signed_note.to_vec())
        } else {
            (observed_signed_note.to_vec(), stored)
        };
        Ok(ObservedNoteComparison::Fork(ConflictingSignedNotes {
            left,
            right,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Feature: m4-server-core, Property AT-18: RFC 9162 publication proof generation vectors

    fn hashes(count: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|index| leaf_hash(&[u8::try_from(index).unwrap_or(0)]))
            .collect()
    }

    fn tree(count: usize) -> PublicationTree {
        let mut tree = PublicationTree::default();
        for hash in hashes(count) {
            tree.push(hash);
        }
        tree
    }

    fn verify_inclusion(
        leaf: &[u8],
        index: u64,
        size: u64,
        proof: &[Vec<u8>],
        root: &[u8],
    ) -> bool {
        let mut f = index;
        let mut s = size.saturating_sub(1);
        let mut r = leaf.to_vec();
        for p in proof {
            if s == 0 {
                return false;
            }
            if !f.is_multiple_of(2) || f == s {
                r = node_hash(p, &r);
                while f.is_multiple_of(2) && f != 0 {
                    f /= 2;
                    s /= 2;
                }
            } else {
                r = node_hash(&r, p);
            }
            f /= 2;
            s /= 2;
        }
        s == 0 && r == root
    }

    #[test]
    fn inclusion_proofs_verify_for_small_trees() {
        for size in 1..20usize {
            let tree = tree(size);
            let root = tree.root(size as u64).expect("root");
            for index in 0..size {
                let proof = tree
                    .inclusion_proof(index as u64, size as u64)
                    .expect("proof");
                assert!(verify_inclusion(
                    &hashes(size)[index],
                    index as u64,
                    size as u64,
                    &proof,
                    &root
                ));
            }
        }
    }

    fn verify_consistency(
        old_size: u64,
        new_size: u64,
        old_root: &[u8],
        new_root: &[u8],
        proof: &[Vec<u8>],
    ) -> bool {
        if old_size == 0 || old_size > new_size {
            return false;
        }
        if old_size == new_size {
            return proof.is_empty() && old_root == new_root;
        }
        let mut path: Vec<&[u8]> = Vec::new();
        if old_size.is_power_of_two() {
            path.push(old_root);
        }
        path.extend(proof.iter().map(Vec::as_slice));
        let mut f = old_size - 1;
        let mut s = new_size - 1;
        while !f.is_multiple_of(2) {
            f /= 2;
            s /= 2;
        }
        let Some((seed, rest)) = path.split_first() else {
            return false;
        };
        let mut fr = seed.to_vec();
        let mut sr = fr.clone();
        for c in rest {
            if s == 0 {
                return false;
            }
            if !f.is_multiple_of(2) || f == s {
                fr = node_hash(c, &fr);
                sr = node_hash(c, &sr);
                while f.is_multiple_of(2) && f != 0 {
                    f /= 2;
                    s /= 2;
                }
            } else {
                sr = node_hash(&sr, c);
            }
            f /= 2;
            s /= 2;
        }
        s == 0 && fr == old_root && sr == new_root
    }

    #[test]
    fn consistency_proofs_verify_for_small_trees() {
        for size in 1..20usize {
            let tree = tree(size);
            for old in 1..=size {
                let proof = tree
                    .consistency_proof(old as u64, size as u64)
                    .expect("proof");
                assert!(verify_consistency(
                    old as u64,
                    size as u64,
                    &tree.root(old as u64).expect("old root"),
                    &tree.root(size as u64).expect("new root"),
                    &proof,
                ));
            }
        }
        let tree = tree(10);
        assert!(tree.consistency_proof(4, 4).expect("same").is_empty());
        assert!(!tree.consistency_proof(4, 10).expect("extension").is_empty());
        assert!(tree.consistency_proof(0, 10).is_err());
    }

    #[test]
    fn strict_bundle_decode_requires_exact_shape() {
        let mut bytes = Vec::from(STRICT_BUNDLE_TAG);
        pqvcs_server_foundation::rec_codec::put_u64(&mut bytes, 1);
        pqvcs_server_foundation::rec_codec::put_n(&mut bytes, 1).expect("count");
        put_b(&mut bytes, b"item").expect("item");
        assert_eq!(
            decode_strict_bundle(&bytes, 2).expect("bundle"),
            vec![b"item".to_vec()]
        );
        assert!(decode_strict_bundle(&bytes[..bytes.len().saturating_sub(1)], 2).is_err());
    }
}
