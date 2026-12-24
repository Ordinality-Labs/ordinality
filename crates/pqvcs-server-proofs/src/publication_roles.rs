//! Kind-2 proof capsule publication roles: sections 9 and 10 (task 2.25).
//!
//! Section 9 carries the contiguous origin-specific publication suffix:
//!
//! ```text
//! item = U(pos) || B(S(checkpoint/v2 payload))
//! ```
//!
//! Section 10 carries named-note proofs:
//!
//! ```text
//! item = U(role) || B(origin) || D(pubLog) || B(oldNoteBodyDigest)
//!        || B(newNoteBodyDigest) || B(Path or Cons)
//! role 1 = leaf inclusion, role 2 = note-to-note extension
//! Path = D(log) || U(index) || U(size) || L(B(sibling_digest))
//! Cons = D(log) || U(oldSize) || U(newSize) || L(B(sibling_digest))
//! ```
//!
//! Publication proofs use the origin-pinned SHA-256/RFC-9162 tree with 32-byte
//! nodes; the leaf preimage is the exact unsigned checkpoint payload, never
//! its signature wrapper. Native checkpoint payloads still use the domain's
//! pinned native hash. Inclusion and consistency endpoints are named by the
//! SHA-256 digest of the canonical unsigned note body already verified in
//! section 8. A proof that names no verified note, a payload not present at
//! its proved position, or a proof outside the required census is invalid;
//! missing authoritative material is incomplete.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aws_lc_rs::digest;

use crate::external_pin::PinFile;
use crate::native_role_paths::{
    CheckpointUsageVerifier, NativeHeadSignatureVerifier, VerifiedNativeRolePaths,
};
use crate::note_time::{ParsedPublicationNote, VerifiedNoteTime, VerifiedPublicationNote};
use crate::proof_preimage::NativeHasher;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, HashAlg, RecordError, TypedId};
use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind};
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointKind, CheckpointPin, CheckpointV2};
use pqvcs_server_identity::endorsement::MAX_SIG_ALG_BYTES;
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;
use pqvcs_wire::capsule::Capsule;

/// Section type carrying the contiguous publication suffix.
pub const PUBLICATION_SUFFIX_SECTION: u64 = 9;
/// Section type carrying leaf and extension proofs.
pub const PUBLICATION_PROOF_SECTION: u64 = 10;
/// Digest width of the publication tree and of note-body names.
pub const PUBLICATION_DIGEST_BYTES: usize = 32;
/// Largest number of newly checked publication positions in one bundle.
pub const MAX_PUBLICATION_LEAVES: u64 = 65_536;
/// Largest number of nodes in one publication proof.
pub const MAX_PUBLICATION_PROOF_NODES: usize = 64;

fn malformed(field: &'static str) -> PublicationRoleError {
    PublicationRoleError::new(PublicationRoleErrorKind::Malformed, field, 0)
}

fn invalid(field: &'static str) -> PublicationRoleError {
    PublicationRoleError::new(PublicationRoleErrorKind::InvalidValue, field, 0)
}

fn incomplete(field: &'static str) -> PublicationRoleError {
    PublicationRoleError::new(PublicationRoleErrorKind::Incomplete, field, 0)
}

fn scope(field: &'static str) -> PublicationRoleError {
    PublicationRoleError::new(PublicationRoleErrorKind::ScopeMismatch, field, 0)
}

fn monotone(field: &'static str) -> PublicationRoleError {
    PublicationRoleError::new(PublicationRoleErrorKind::MonotonicityViolation, field, 0)
}

fn lift_wire(error: WireError) -> PublicationRoleError {
    let kind = match error.kind {
        WireErrorKind::UnknownRecord => PublicationRoleErrorKind::UnknownRecord,
        WireErrorKind::NotEnabled => PublicationRoleErrorKind::NotEnabled,
        WireErrorKind::Truncated => PublicationRoleErrorKind::Truncated,
        WireErrorKind::TrailingBytes => PublicationRoleErrorKind::TrailingBytes,
        WireErrorKind::Malformed => PublicationRoleErrorKind::Malformed,
        WireErrorKind::InvalidValue => PublicationRoleErrorKind::InvalidValue,
        WireErrorKind::ScopeMismatch => PublicationRoleErrorKind::ScopeMismatch,
        WireErrorKind::MonotonicityViolation => PublicationRoleErrorKind::MonotonicityViolation,
        WireErrorKind::NonAdjacentSeal => PublicationRoleErrorKind::ScopeMismatch,
    };
    PublicationRoleError::new(kind, error.field, error.offset)
}

/// Coarse publication-role error category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationRoleErrorKind {
    /// Unknown record or enum value.
    UnknownRecord,
    /// Known but not enabled.
    NotEnabled,
    /// Input ended early.
    Truncated,
    /// Extra bytes followed a complete record.
    TrailingBytes,
    /// Framing invalid.
    Malformed,
    /// Well-framed bytes invalid for this record.
    InvalidValue,
    /// Bytes valid elsewhere do not belong to this scope.
    ScopeMismatch,
    /// A monotone chain regressed or skipped a position.
    MonotonicityViolation,
    /// Required authoritative input is missing.
    Incomplete,
}

/// Publication-role verification failure with a stable machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationRoleError {
    /// Error category.
    pub kind: PublicationRoleErrorKind,
    /// Decisive field.
    pub field: &'static str,
    /// Byte offset when one is authenticated by the codec; zero otherwise.
    pub offset: usize,
}

impl PublicationRoleError {
    fn new(kind: PublicationRoleErrorKind, field: &'static str, offset: usize) -> Self {
        Self {
            kind,
            field,
            offset,
        }
    }

    /// Stable uppercase machine-readable error code.
    pub const fn code(&self) -> &'static str {
        match self.kind {
            PublicationRoleErrorKind::UnknownRecord => "ERR_PUBLICATION_ROLE_UNKNOWN_RECORD",
            PublicationRoleErrorKind::NotEnabled => "ERR_PUBLICATION_ROLE_NOT_ENABLED",
            PublicationRoleErrorKind::Truncated => "ERR_PUBLICATION_ROLE_TRUNCATED",
            PublicationRoleErrorKind::TrailingBytes => "ERR_PUBLICATION_ROLE_TRAILING_BYTES",
            PublicationRoleErrorKind::Malformed => "ERR_PUBLICATION_ROLE_MALFORMED",
            PublicationRoleErrorKind::InvalidValue => "ERR_PUBLICATION_ROLE_INVALID_VALUE",
            PublicationRoleErrorKind::ScopeMismatch => "ERR_PUBLICATION_ROLE_SCOPE_MISMATCH",
            PublicationRoleErrorKind::MonotonicityViolation => {
                "ERR_PUBLICATION_ROLE_MONOTONICITY_VIOLATION"
            }
            PublicationRoleErrorKind::Incomplete => "ERR_PUBLICATION_ROLE_INCOMPLETE",
        }
    }
}

impl fmt::Display for PublicationRoleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "publication role error in {} at byte {} ({})",
            self.field,
            self.offset,
            self.code()
        )
    }
}

impl std::error::Error for PublicationRoleError {}

impl From<WireError> for PublicationRoleError {
    fn from(value: WireError) -> Self {
        lift_wire(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SignedCheckpointBytes {
    payload: Vec<u8>,
    algorithm: Vec<u8>,
    signature: Vec<u8>,
}

fn decode_signed_checkpoint(
    bytes: &[u8],
    base: usize,
) -> Result<SignedCheckpointBytes, PublicationRoleError> {
    let mut r = Reader::nested(bytes, base);
    let payload = r.b("signedHead.checkpointPayload")?;
    if payload.is_empty() || payload.len() > checkpoint_v2::MAX_BYTES {
        return Err(malformed("signedHead.checkpointPayload"));
    }
    let algorithm = r.b("signedHead.sigAlg")?;
    if algorithm.is_empty() || algorithm.len() > MAX_SIG_ALG_BYTES {
        return Err(malformed("signedHead.sigAlg"));
    }
    let signature = r.b("signedHead.sig")?;
    if signature.is_empty() || signature.len() > MAX_SIGNATURE_BYTES {
        return Err(malformed("signedHead.sig"));
    }
    r.finish()?;
    Ok(SignedCheckpointBytes {
        payload: payload.to_vec(),
        algorithm: algorithm.to_vec(),
        signature: signature.to_vec(),
    })
}

/// A decoded section-9 publication-suffix item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationLeafItem {
    /// Publication position.
    pub position: u64,
    /// Exact `S(checkpointPayload)` bytes.
    pub signed_checkpoint: Vec<u8>,
    /// Exact unsigned checkpoint payload.
    pub checkpoint_payload: Vec<u8>,
    /// Signature algorithm bytes.
    pub signature_algorithm: Vec<u8>,
    /// Signature bytes.
    pub signature: Vec<u8>,
}

impl PublicationLeafItem {
    /// Decodes one exact section-9 item.
    pub fn decode(bytes: &[u8]) -> Result<Self, PublicationRoleError> {
        let mut r = Reader::new(bytes);
        let position = r.u("pos")?;
        let signed = r.b("signedCheckpoint")?;
        let signed_base = r.last_content();
        if signed.is_empty() {
            return Err(malformed("signedCheckpoint"));
        }
        r.finish()?;
        let signed = signed.to_vec();
        let decoded = decode_signed_checkpoint(&signed, signed_base)?;
        Ok(Self {
            position,
            signed_checkpoint: signed,
            checkpoint_payload: decoded.payload,
            signature_algorithm: decoded.algorithm,
            signature: decoded.signature,
        })
    }

    /// Canonical encoding of one section-9 item.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        put_u64(&mut out, self.position);
        put_b(&mut out, &self.signed_checkpoint)?;
        Ok(out)
    }
}

/// RFC-9162 inclusion path over the publication tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationPath {
    /// Publication log.
    pub log: [u8; 16],
    /// Zero-based leaf index.
    pub index: u64,
    /// Tree size under which the proof is made.
    pub size: u64,
    /// Leaf-to-root sibling digests.
    pub siblings: Vec<[u8; PUBLICATION_DIGEST_BYTES]>,
}

/// RFC-9162 consistency proof over the publication tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationConsistency {
    /// Publication log.
    pub log: [u8; 16],
    /// Old tree size.
    pub old_size: u64,
    /// New tree size.
    pub new_size: u64,
    /// Consistency nodes in RFC-9162 order.
    pub nodes: Vec<[u8; PUBLICATION_DIGEST_BYTES]>,
}

/// The proof body selected by the section-10 role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicationProofBody {
    /// Role 1 leaf inclusion.
    Inclusion(PublicationPath),
    /// Role 2 note-to-note extension.
    Extension(PublicationConsistency),
}

/// Publication proof role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PublicationProofRole {
    /// 1: leaf inclusion under a named note.
    Leaf,
    /// 2: consistency from one named note to another.
    Extension,
}

impl PublicationProofRole {
    fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Leaf),
            2 => Some(Self::Extension),
            _ => None,
        }
    }

    const fn wire(self) -> u64 {
        match self {
            Self::Leaf => 1,
            Self::Extension => 2,
        }
    }
}

/// A decoded section-10 publication proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationProofItem {
    /// Role.
    pub role: PublicationProofRole,
    /// Publication origin.
    pub origin: Vec<u8>,
    /// Publication log.
    pub publication_log: [u8; 16],
    /// SHA-256 digest of the old unsigned note body; empty for inclusion.
    pub old_note_digest: Vec<u8>,
    /// SHA-256 digest of the new/covering unsigned note body.
    pub new_note_digest: [u8; PUBLICATION_DIGEST_BYTES],
    /// Path or consistency proof.
    pub proof: PublicationProofBody,
}

fn decode_digest32_list(
    r: &mut Reader<'_>,
    field: &'static str,
) -> Result<Vec<[u8; PUBLICATION_DIGEST_BYTES]>, PublicationRoleError> {
    let count = r.count(4, field)?;
    if count > MAX_PUBLICATION_PROOF_NODES {
        return Err(invalid(field));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let bytes = r.fixed(PUBLICATION_DIGEST_BYTES, field)?;
        let mut digest = [0u8; PUBLICATION_DIGEST_BYTES];
        digest.copy_from_slice(bytes);
        out.push(digest);
    }
    Ok(out)
}

fn decode_path(bytes: &[u8], base: usize) -> Result<PublicationPath, PublicationRoleError> {
    let mut r = Reader::nested(bytes, base);
    let log = r.d("path.log")?;
    let index = r.u("path.index")?;
    let size = r.u("path.size")?;
    let siblings = decode_digest32_list(&mut r, "path.sibling")?;
    r.finish()?;
    Ok(PublicationPath {
        log,
        index,
        size,
        siblings,
    })
}

fn decode_consistency(
    bytes: &[u8],
    base: usize,
) -> Result<PublicationConsistency, PublicationRoleError> {
    let mut r = Reader::nested(bytes, base);
    let log = r.d("cons.log")?;
    let old_size = r.u("cons.oldSize")?;
    let new_size = r.u("cons.newSize")?;
    let nodes = decode_digest32_list(&mut r, "cons.node")?;
    r.finish()?;
    Ok(PublicationConsistency {
        log,
        old_size,
        new_size,
        nodes,
    })
}

fn encode_path(path: &PublicationPath) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::new();
    put_b(&mut out, &path.log)?;
    put_u64(&mut out, path.index);
    put_u64(&mut out, path.size);
    put_n(&mut out, path.siblings.len())?;
    for node in &path.siblings {
        put_b(&mut out, node)?;
    }
    Ok(out)
}

fn encode_consistency(cons: &PublicationConsistency) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::new();
    put_b(&mut out, &cons.log)?;
    put_u64(&mut out, cons.old_size);
    put_u64(&mut out, cons.new_size);
    put_n(&mut out, cons.nodes.len())?;
    for node in &cons.nodes {
        put_b(&mut out, node)?;
    }
    Ok(out)
}

impl PublicationProofItem {
    /// Decodes one exact section-10 item.
    pub fn decode(bytes: &[u8]) -> Result<Self, PublicationRoleError> {
        let mut r = Reader::new(bytes);
        let raw_role = r.u("role")?;
        let role = PublicationProofRole::from_u64(raw_role).ok_or_else(|| invalid("role"))?;
        let origin = r.b("origin")?;
        if origin.is_empty() {
            return Err(invalid("origin"));
        }
        let publication_log = r.d("pubLog")?;
        let old_note_digest = r.b("oldNoteBodyDigest")?;
        let new_note_digest = r.fixed(PUBLICATION_DIGEST_BYTES, "newNoteBodyDigest")?;
        let proof_bytes = r.b("proof")?;
        let proof_base = r.last_content();
        r.finish()?;
        let proof = match role {
            PublicationProofRole::Leaf => {
                if !old_note_digest.is_empty() {
                    return Err(invalid("oldNoteBodyDigest"));
                }
                PublicationProofBody::Inclusion(decode_path(proof_bytes, proof_base)?)
            }
            PublicationProofRole::Extension => {
                if old_note_digest.len() != PUBLICATION_DIGEST_BYTES {
                    return Err(malformed("oldNoteBodyDigest"));
                }
                PublicationProofBody::Extension(decode_consistency(proof_bytes, proof_base)?)
            }
        };
        let mut digest = [0u8; PUBLICATION_DIGEST_BYTES];
        digest.copy_from_slice(new_note_digest);
        Ok(Self {
            role,
            origin: origin.to_vec(),
            publication_log,
            old_note_digest: old_note_digest.to_vec(),
            new_note_digest: digest,
            proof,
        })
    }

    /// Canonical encoding of one section-10 item.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        put_u64(&mut out, self.role.wire());
        put_b(&mut out, &self.origin)?;
        put_b(&mut out, &self.publication_log)?;
        put_b(&mut out, &self.old_note_digest)?;
        put_b(&mut out, &self.new_note_digest)?;
        match &self.proof {
            PublicationProofBody::Inclusion(path) => put_b(&mut out, &encode_path(path)?)?,
            PublicationProofBody::Extension(cons) => put_b(&mut out, &encode_consistency(cons)?)?,
        }
        Ok(out)
    }
}

/// An externally authorized native log whose checkpoints may appear in the
/// publication suffix. Repo and artifact pins also name their repository ID
/// for the certificate-usage oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizedPublicationLog {
    /// Checkpoint pin for this native log.
    pub pin: CheckpointPin,
    /// Repository/account scope for repo or artifact logs; `None` otherwise.
    pub repo: Option<[u8; 16]>,
}

/// An additional leaf inclusion requirement under an exact named note. The
/// mandatory census already includes every section-9 position and every
/// section-3 native head; this input names transition or historical positions
/// needed by other verifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct NamedLeafNeed {
    /// Publication position to prove.
    pub position: u64,
    /// SHA-256 digest of the exact note body under which it must be proved.
    pub note_digest: [u8; PUBLICATION_DIGEST_BYTES],
}

/// An additional note-to-note extension requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct NamedExtensionNeed {
    /// SHA-256 digest of the old unsigned note body.
    pub old_note_digest: [u8; PUBLICATION_DIGEST_BYTES],
    /// SHA-256 digest of the new unsigned note body.
    pub new_note_digest: [u8; PUBLICATION_DIGEST_BYTES],
}

/// Inputs for section 9/10 verification.
pub struct PublicationRoleInput<'a> {
    /// Parsed kind-2 capsule.
    pub capsule: &'a Capsule<'a>,
    /// Independently installed external pin.
    pub pin: &'a PinFile,
    /// Enabled wire profiles.
    pub profiles: &'a ProfileSet,
    /// Authorized native logs in this domain.
    pub logs: &'a [AuthorizedPublicationLog],
    /// Domain native hasher.
    pub hasher: &'a dyn NativeHasher,
    /// Native checkpoint usage oracle.
    pub usage: &'a dyn CheckpointUsageVerifier,
    /// Native checkpoint signature oracle.
    pub signatures: &'a dyn NativeHeadSignatureVerifier,
    /// Already verified section-3/4 native roles.
    pub native_heads: &'a VerifiedNativeRolePaths,
    /// Exact output from verification of the trusted prior publication note.
    ///
    /// Warm extensions must carry this complete census forward: absence of a
    /// log in its `log_states` is the evidence that the log is genuinely new
    /// in the suffix. Cold verification must pass `None`.
    pub prior_publication: Option<&'a VerifiedPublicationRoles>,
    /// Already verified section-8 notes.
    pub notes: &'a VerifiedNoteTime,
    /// Additional exact leaf-position requirements.
    pub additional_leaf_needs: &'a [NamedLeafNeed],
    /// Additional exact note-extension requirements.
    pub additional_extension_needs: &'a [NamedExtensionNeed],
}

impl fmt::Debug for PublicationRoleInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicationRoleInput")
            .field("capsule", &self.capsule)
            .field("pin", &self.pin)
            .field("profiles", &self.profiles)
            .field("logs", &self.logs)
            .field("native_heads", &self.native_heads)
            .field("prior_publication", &self.prior_publication)
            .field("notes", &self.notes)
            .field("additional_leaf_needs", &self.additional_leaf_needs)
            .field(
                "additional_extension_needs",
                &self.additional_extension_needs,
            )
            .finish_non_exhaustive()
    }
}

/// One verified publication leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPublicationLeaf {
    /// Publication position.
    pub position: u64,
    /// Exact unsigned checkpoint payload.
    pub checkpoint_payload: Vec<u8>,
    /// Native typed ID of the unsigned checkpoint payload.
    pub payload_id: TypedId,
    /// Decoded checkpoint.
    pub checkpoint: CheckpointV2,
    /// Exact signed checkpoint wrapper.
    pub signed_checkpoint: Vec<u8>,
}

/// Verified publication suffix and proof census.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPublicationRoles {
    /// First checked publication position (zero cold, prior tree size warm).
    pub first_position: u64,
    /// One past the final position covered by the checked suffix.
    pub covering_size: u64,
    /// Digest of the verified covering note body.
    pub covering_note_digest: [u8; PUBLICATION_DIGEST_BYTES],
    /// Digest of the verified prior note body when a warm pin is extended.
    pub prior_note_digest: Option<[u8; PUBLICATION_DIGEST_BYTES]>,
    /// New contiguous leaves in ascending publication position.
    pub leaves: Vec<VerifiedPublicationLeaf>,
    /// Leaf inclusion keys consumed by section 10, `(position,noteDigest)`.
    pub leaf_proofs: BTreeSet<(u64, [u8; PUBLICATION_DIGEST_BYTES])>,
    /// Note extension pairs consumed by section 10.
    pub extension_proofs: BTreeSet<(
        [u8; PUBLICATION_DIGEST_BYTES],
        [u8; PUBLICATION_DIGEST_BYTES],
    )>,
    /// Number of adjacent dependent/identity checkpoint pairs.
    pub dependent_pairs: u64,
    /// Greatest journal cut committed by the checked suffix.
    pub max_cut: Option<u64>,
    /// Exact checkpoint payload identities of every validated section-3 native
    /// head whose publication coverage was required for this output.
    pub native_head_payloads: BTreeSet<TypedId>,
    /// Latest authenticated checkpoint state for every native log present in
    /// the publication prefix through `covering_size`.
    ///
    /// Successful verification makes this a complete census: cold starts from
    /// the empty prefix and warm starts from the required `prior_publication`
    /// census, then folds in every verified boundary head and suffix leaf.
    pub log_states: BTreeMap<([u8; 16], CheckpointKind), CheckpointV2>,
}

fn sha256_concat(parts: &[&[u8]]) -> [u8; PUBLICATION_DIGEST_BYTES] {
    let len = parts
        .iter()
        .fold(0usize, |acc, part| acc.saturating_add(part.len()));
    let mut input = Vec::with_capacity(len);
    for part in parts {
        input.extend_from_slice(part);
    }
    let digest = digest::digest(&digest::SHA256, &input);
    let mut out = [0u8; PUBLICATION_DIGEST_BYTES];
    out.copy_from_slice(digest.as_ref());
    out
}

fn publication_leaf_hash(payload: &[u8]) -> [u8; PUBLICATION_DIGEST_BYTES] {
    sha256_concat(&[&[0u8], payload])
}

fn publication_node_hash(
    left: &[u8; PUBLICATION_DIGEST_BYTES],
    right: &[u8; PUBLICATION_DIGEST_BYTES],
) -> [u8; PUBLICATION_DIGEST_BYTES] {
    sha256_concat(&[&[1u8], left, right])
}

fn verify_inclusion_math(
    leaf: [u8; PUBLICATION_DIGEST_BYTES],
    index: u64,
    size: u64,
    siblings: &[[u8; PUBLICATION_DIGEST_BYTES]],
    root: &[u8; PUBLICATION_DIGEST_BYTES],
) -> Result<(), PublicationRoleError> {
    if index >= size {
        return Err(monotone("path.index"));
    }
    let mut result = leaf;
    let mut idx = index;
    let mut remaining = size.saturating_sub(1);
    for sibling in siblings {
        if remaining == 0 {
            return Err(invalid("path.sibling"));
        }
        if idx % 2 == 1 || idx == remaining {
            result = publication_node_hash(sibling, &result);
            while idx.is_multiple_of(2) && idx != 0 {
                idx >>= 1;
                remaining >>= 1;
            }
        } else {
            result = publication_node_hash(&result, sibling);
        }
        idx >>= 1;
        remaining >>= 1;
    }
    if idx != 0 || remaining != 0 {
        return Err(invalid("path.sibling"));
    }
    if result == *root {
        Ok(())
    } else {
        Err(scope("path.root"))
    }
}

fn verify_consistency_math(
    old_size: u64,
    new_size: u64,
    old_root: &[u8; PUBLICATION_DIGEST_BYTES],
    new_root: &[u8; PUBLICATION_DIGEST_BYTES],
    proof: &[[u8; PUBLICATION_DIGEST_BYTES]],
) -> Result<(), PublicationRoleError> {
    if old_size == 0 {
        return Err(invalid("cons.oldSize"));
    }
    if old_size > new_size {
        return Err(monotone("cons.oldSize"));
    }
    if old_size == new_size {
        if !proof.is_empty() {
            return Err(invalid("cons.node"));
        }
        return if old_root == new_root {
            Ok(())
        } else {
            Err(scope("cons.root"))
        };
    }

    let mut path = Vec::with_capacity(proof.len().saturating_add(1));
    if old_size.is_power_of_two() {
        path.push(*old_root);
    }
    path.extend_from_slice(proof);
    let mut f = old_size.saturating_sub(1);
    let mut s = new_size.saturating_sub(1);
    while !f.is_multiple_of(2) {
        f >>= 1;
        s >>= 1;
    }
    let Some((seed, rest)) = path.split_first() else {
        return Err(invalid("cons.node"));
    };
    let mut fr = *seed;
    let mut sr = fr;
    for node in rest {
        if s == 0 {
            return Err(invalid("cons.node"));
        }
        if !f.is_multiple_of(2) || f == s {
            fr = publication_node_hash(node, &fr);
            sr = publication_node_hash(node, &sr);
            while f.is_multiple_of(2) && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = publication_node_hash(&sr, node);
        }
        f >>= 1;
        s >>= 1;
    }
    if s != 0 {
        return Err(invalid("cons.node"));
    }
    if fr == *old_root && sr == *new_root {
        Ok(())
    } else {
        Err(scope("cons.root"))
    }
}

fn pin_hash_alg(pin: &PinFile) -> Result<HashAlg, PublicationRoleError> {
    match pin.native_hash.as_slice() {
        b"sha384" => Ok(HashAlg::Sha384),
        b"sha512" => Ok(HashAlg::Sha512),
        _ => Err(scope("nativeHash")),
    }
}

fn native_payload_id(
    input: &PublicationRoleInput<'_>,
    algorithm: HashAlg,
    payload: &[u8],
) -> Result<TypedId, PublicationRoleError> {
    let digest = input.hasher.hash(algorithm, payload).ok_or_else(|| {
        PublicationRoleError::new(PublicationRoleErrorKind::NotEnabled, "nativeHash", 0)
    })?;
    if digest.len() != algorithm.width() {
        return Err(invalid("nativeHash"));
    }
    Ok(TypedId {
        alg: algorithm,
        digest,
    })
}

fn insert_note<'a>(
    map: &mut BTreeMap<[u8; PUBLICATION_DIGEST_BYTES], &'a ParsedPublicationNote>,
    note: &'a VerifiedPublicationNote,
) -> Result<(), PublicationRoleError> {
    match map.get(&note.note.digest32) {
        None => {
            map.insert(note.note.digest32, &note.note);
            Ok(())
        }
        Some(existing) if existing.note_text == note.note.note_text => Ok(()),
        Some(_) => Err(scope("noteBodyDigest")),
    }
}

fn note_map(
    notes: &VerifiedNoteTime,
) -> Result<BTreeMap<[u8; PUBLICATION_DIGEST_BYTES], &ParsedPublicationNote>, PublicationRoleError>
{
    let mut out = BTreeMap::new();
    insert_note(&mut out, &notes.covering_note)?;
    if let Some(prior) = &notes.prior_note {
        insert_note(&mut out, prior)?;
    }
    for transition in &notes.transition_notes {
        insert_note(&mut out, &transition.note)?;
    }
    Ok(out)
}

fn validate_log_pins(
    logs: &[AuthorizedPublicationLog],
    domain: [u8; 16],
) -> Result<(), PublicationRoleError> {
    let mut seen = BTreeSet::new();
    for log in logs {
        if log.pin.domain != domain {
            return Err(scope("domain"));
        }
        if !seen.insert((log.pin.log, log.pin.kind)) {
            return Err(invalid("logPin"));
        }
        match log.pin.kind {
            CheckpointKind::Identity | CheckpointKind::AuthorityJournal => {
                if log.repo.is_some() {
                    return Err(invalid("repo"));
                }
            }
            CheckpointKind::Repo | CheckpointKind::Artifact => {
                if log.repo.is_none() {
                    return Err(incomplete("repo"));
                }
            }
        }
    }
    Ok(())
}

fn decode_checkpoint_for_logs<'a>(
    payload: &[u8],
    input: &'a PublicationRoleInput<'_>,
) -> Result<(&'a AuthorizedPublicationLog, CheckpointV2), PublicationRoleError> {
    let mut first_error = None;
    for log in input.logs {
        match checkpoint_v2::decode(payload, input.profiles, &log.pin) {
            Ok(checkpoint) => return Ok((log, checkpoint)),
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    if input.logs.is_empty() {
        Err(incomplete("logPin"))
    } else if let Some(error) = first_error {
        Err(lift_wire(error))
    } else {
        Err(incomplete("logPin"))
    }
}

fn validate_native_checkpoint(
    position: u64,
    leaf: &PublicationLeafItem,
    input: &PublicationRoleInput<'_>,
    algorithm: HashAlg,
) -> Result<(CheckpointV2, TypedId), PublicationRoleError> {
    let (authorized, checkpoint) = decode_checkpoint_for_logs(&leaf.checkpoint_payload, input)?;
    if checkpoint.publication_position != position {
        return Err(scope("publicationPosition"));
    }
    if checkpoint.origin != input.pin.origin {
        return Err(scope("origin"));
    }
    if checkpoint.native_hash != input.pin.native_hash {
        return Err(scope("nativeHash"));
    }
    if checkpoint.header.algorithm != leaf.signature_algorithm {
        return Err(scope("signedHead.sigAlg"));
    }
    let Some(valid) = input.signatures.verify_checkpoint_signature(
        &checkpoint,
        &leaf.checkpoint_payload,
        &leaf.signature_algorithm,
        &leaf.signature,
    ) else {
        return Err(PublicationRoleError::new(
            PublicationRoleErrorKind::NotEnabled,
            "signedHead.sigAlg",
            0,
        ));
    };
    if !valid {
        return Err(scope("signedHead.sig"));
    }
    let Some(usage_position) = checkpoint.cut_size.checked_sub(1) else {
        return Err(incomplete("cutSize"));
    };
    input
        .usage
        .verify_usage_at(&checkpoint, authorized.repo, usage_position)
        .map_err(|_| scope("cert"))?;
    let payload_id = native_payload_id(input, algorithm, &leaf.checkpoint_payload)?;
    Ok((checkpoint, payload_id))
}

struct AdjacentPredecessor<'a> {
    position: u64,
    checkpoint: &'a CheckpointV2,
    payload_hash: &'a [u8],
}

fn validate_pair(
    previous: Option<AdjacentPredecessor<'_>>,
    checkpoint: &CheckpointV2,
) -> Result<bool, PublicationRoleError> {
    if checkpoint.kind == CheckpointKind::Identity {
        return Ok(false);
    }
    let Some(previous) = previous else {
        return Err(incomplete("identityAnchor"));
    };
    if previous.checkpoint.kind != CheckpointKind::Identity {
        return Err(scope("identityAnchor"));
    }
    if checkpoint.anchor_index != previous.position {
        return Err(scope("anchorIndex"));
    }
    if checkpoint.anchor_payload_hash != previous.payload_hash {
        return Err(scope("anchorPayloadHash"));
    }
    let anchor = previous.checkpoint;
    if anchor.origin != checkpoint.origin
        || anchor.native_hash != checkpoint.native_hash
        || anchor.cut_size != checkpoint.cut_size
        || anchor.cut_root != checkpoint.cut_root
        || anchor.identity_size != checkpoint.identity_size
        || anchor.identity_root != checkpoint.identity_root
    {
        return Err(scope("checkpointPair"));
    }
    if checkpoint.identity_size != anchor.size || checkpoint.identity_root != anchor.native_root {
        return Err(scope("identityAnchor"));
    }
    Ok(true)
}

fn all_native_heads<'a>(
    input: &'a PublicationRoleInput<'a>,
) -> Vec<&'a crate::native_role_paths::VerifiedNativeHead> {
    let mut out = vec![
        &input.native_heads.target_cover,
        &input.native_heads.target_anchor,
        &input.native_heads.journal_cover,
        &input.native_heads.journal_anchor,
    ];
    if let Some(head) = &input.native_heads.prior_target {
        out.push(head);
    }
    if let Some(head) = &input.native_heads.prior_journal {
        out.push(head);
    }
    for head in &input.native_heads.historical_heads {
        out.push(head);
    }
    out
}

fn decode_head_payload(
    head: &crate::native_role_paths::VerifiedNativeHead,
) -> Result<(Vec<u8>, Vec<u8>), PublicationRoleError> {
    let signed = decode_signed_checkpoint(&head.signed_head, 0)?;
    Ok((signed.payload, head.signed_head.clone()))
}

type PublicationLogStates = BTreeMap<([u8; 16], CheckpointKind), CheckpointV2>;

fn seed_boundary_state(
    by_log: &mut PublicationLogStates,
    checkpoint: &CheckpointV2,
) -> Result<(), PublicationRoleError> {
    let key = (checkpoint.log, checkpoint.kind);
    let Some(existing) = by_log.get(&key) else {
        by_log.insert(key, checkpoint.clone());
        return Ok(());
    };
    if existing == checkpoint {
        return Ok(());
    }
    if existing.publication_position < checkpoint.publication_position {
        checkpoint_v2::check_successor(existing, checkpoint).map_err(lift_wire)?;
        by_log.insert(key, checkpoint.clone());
    } else if checkpoint.publication_position < existing.publication_position {
        checkpoint_v2::check_successor(checkpoint, existing).map_err(lift_wire)?;
    } else {
        return Err(scope("publicationPosition"));
    }
    Ok(())
}

fn validate_suffix(
    input: &PublicationRoleInput<'_>,
    algorithm: HashAlg,
    start: u64,
    end: u64,
) -> Result<(Vec<VerifiedPublicationLeaf>, PublicationLogStates), PublicationRoleError> {
    let section = input
        .capsule
        .section(PUBLICATION_SUFFIX_SECTION)
        .ok_or_else(|| incomplete("section.9"))?;
    if end < start {
        return Err(monotone("publicationSize"));
    }
    let expected_count = end.saturating_sub(start);
    if expected_count > MAX_PUBLICATION_LEAVES {
        return Err(incomplete("publicationBudget"));
    }
    let actual_count = u64::try_from(section.items.len()).unwrap_or(u64::MAX);
    if actual_count < expected_count {
        return Err(incomplete("publicationSuffix"));
    }
    if actual_count > expected_count {
        return Err(invalid("publicationSuffix"));
    }

    let mut leaves: Vec<VerifiedPublicationLeaf> = Vec::with_capacity(section.items.len());
    let mut by_log: PublicationLogStates = BTreeMap::new();
    let mut native_heads_at = BTreeMap::new();
    for head in all_native_heads(input) {
        let position = head.checkpoint.publication_position;
        if let Some(existing) = native_heads_at.insert(position, head) {
            if existing.signed_head != head.signed_head {
                return Err(scope("signedNativeHead"));
            }
        }
    }

    // A warm verification starts from the complete checkpoint census produced
    // when the prior publication note was verified. That census is the only
    // evidence which distinguishes a pre-existing log from a genuinely new
    // one; never treat an absent prior census as an empty one.
    if let Some(prior_publication) = input.prior_publication {
        for ((log, kind), checkpoint) in &prior_publication.log_states {
            if checkpoint.log != *log
                || checkpoint.kind != *kind
                || checkpoint.domain != input.pin.domain
                || checkpoint.origin != input.pin.origin
                || checkpoint.native_hash != input.pin.native_hash
            {
                return Err(scope("priorPublication"));
            }
            if checkpoint.publication_position >= start {
                return Err(scope("priorPublicationPosition"));
            }
            by_log.insert((*log, *kind), checkpoint.clone());
        }
    }

    // Fold any section-3 heads before the boundary into that census. They are
    // proved under the prior note by section 10, so the newest consistent
    // checkpoint for each log becomes the monotone baseline for the suffix.
    let mut boundary_heads = all_native_heads(input);
    boundary_heads.sort_by_key(|head| head.checkpoint.publication_position);
    for head in boundary_heads {
        if head.checkpoint.publication_position >= start {
            continue;
        }
        seed_boundary_state(&mut by_log, &head.checkpoint)?;
    }
    let mut last_anchor = by_log
        .values()
        .filter(|checkpoint| checkpoint.kind == CheckpointKind::Identity)
        .max_by_key(|checkpoint| checkpoint.publication_position)
        .cloned();

    for (ordinal, item_bytes) in section.items.iter().enumerate() {
        let expected_position = start.saturating_add(u64::try_from(ordinal).unwrap_or(u64::MAX));
        let item = PublicationLeafItem::decode(item_bytes)?;
        if item.position != expected_position {
            return Err(monotone("pos"));
        }
        let (checkpoint, payload_id) =
            validate_native_checkpoint(expected_position, &item, input, algorithm)?;
        let key = (checkpoint.log, checkpoint.kind);
        if let Some(previous_for_log) = by_log.get(&key) {
            checkpoint_v2::check_successor(previous_for_log, &checkpoint).map_err(lift_wire)?;
        }
        if checkpoint.kind == CheckpointKind::Identity {
            if let Some(anchor) = &last_anchor {
                checkpoint_v2::check_successor(anchor, &checkpoint).map_err(lift_wire)?;
                if anchor.identity_size == checkpoint.identity_size
                    && anchor.identity_root != checkpoint.identity_root
                {
                    return Err(scope("identityRoot"));
                }
            }
            last_anchor = Some(checkpoint.clone());
        }
        let previous = if let Some(leaf) = leaves.last() {
            Some(AdjacentPredecessor {
                position: leaf.position,
                checkpoint: &leaf.checkpoint,
                payload_hash: &leaf.payload_id.digest,
            })
        } else {
            expected_position
                .checked_sub(1)
                .and_then(|position| native_heads_at.get(&position))
                .map(|head| AdjacentPredecessor {
                    position: head.checkpoint.publication_position,
                    checkpoint: &head.checkpoint,
                    payload_hash: &head.payload_id.digest,
                })
        };
        validate_pair(previous, &checkpoint)?;
        if let Some(head) = native_heads_at.get(&expected_position) {
            if head.signed_head != item.signed_checkpoint {
                return Err(scope("signedNativeHead"));
            }
        }
        by_log.insert(key, checkpoint.clone());
        leaves.push(VerifiedPublicationLeaf {
            position: expected_position,
            checkpoint_payload: item.checkpoint_payload,
            payload_id,
            checkpoint,
            signed_checkpoint: item.signed_checkpoint,
        });
    }
    Ok((leaves, by_log))
}

fn note_for_position(
    position: u64,
    covering: &ParsedPublicationNote,
    prior: Option<&ParsedPublicationNote>,
) -> Result<[u8; PUBLICATION_DIGEST_BYTES], PublicationRoleError> {
    if let Some(prior) = prior {
        if position < prior.tree_size {
            return Ok(prior.digest32);
        }
    }
    if position < covering.tree_size {
        Ok(covering.digest32)
    } else {
        Err(incomplete("publicationCoverage"))
    }
}

type LeafProofNeeds = BTreeSet<(u64, [u8; PUBLICATION_DIGEST_BYTES])>;
type ExtensionProofNeeds = BTreeSet<(
    [u8; PUBLICATION_DIGEST_BYTES],
    [u8; PUBLICATION_DIGEST_BYTES],
)>;
type LeafSources = BTreeMap<u64, (Vec<u8>, Vec<u8>)>;

fn required_census(
    input: &PublicationRoleInput<'_>,
    leaves: &[VerifiedPublicationLeaf],
    notes: &BTreeMap<[u8; PUBLICATION_DIGEST_BYTES], &ParsedPublicationNote>,
) -> Result<(LeafProofNeeds, ExtensionProofNeeds), PublicationRoleError> {
    let covering = &input.notes.covering_note.note;
    let prior = input.notes.prior_note.as_ref().map(|note| &note.note);
    let mut leaf_needs = LeafProofNeeds::new();
    let mut extension_needs = ExtensionProofNeeds::new();

    for leaf in leaves {
        leaf_needs.insert((leaf.position, covering.digest32));
    }
    for head in all_native_heads(input) {
        let position = head.checkpoint.publication_position;
        let note_digest = note_for_position(position, covering, prior)?;
        leaf_needs.insert((position, note_digest));
    }
    if let Some(prior) = prior {
        extension_needs.insert((prior.digest32, covering.digest32));
    }
    for need in input.additional_leaf_needs {
        let note = notes
            .get(&need.note_digest)
            .ok_or_else(|| invalid("newNoteBodyDigest"))?;
        if need.position >= note.tree_size {
            return Err(incomplete("publicationCoverage"));
        }
        leaf_needs.insert((need.position, need.note_digest));
    }
    for need in input.additional_extension_needs {
        if !notes.contains_key(&need.old_note_digest) || !notes.contains_key(&need.new_note_digest)
        {
            return Err(invalid("noteBodyDigest"));
        }
        extension_needs.insert((need.old_note_digest, need.new_note_digest));
    }
    Ok((leaf_needs, extension_needs))
}

fn leaf_sources(
    input: &PublicationRoleInput<'_>,
    leaves: &[VerifiedPublicationLeaf],
) -> Result<LeafSources, PublicationRoleError> {
    let mut out = LeafSources::new();
    for leaf in leaves {
        out.insert(
            leaf.position,
            (
                leaf.checkpoint_payload.clone(),
                leaf.signed_checkpoint.clone(),
            ),
        );
    }
    for head in all_native_heads(input) {
        let position = head.checkpoint.publication_position;
        let (payload, signed) = decode_head_payload(head)?;
        match out.get(&position) {
            Some((existing_payload, existing_signed)) => {
                if *existing_payload != payload || *existing_signed != signed {
                    return Err(scope("signedNativeHead"));
                }
            }
            None => {
                out.insert(position, (payload, signed));
            }
        }
    }
    Ok(out)
}

fn verify_proof_item(
    item_bytes: &[u8],
    input: &PublicationRoleInput<'_>,
    notes: &BTreeMap<[u8; PUBLICATION_DIGEST_BYTES], &ParsedPublicationNote>,
    sources: &LeafSources,
    leaf_needs: &mut BTreeSet<(u64, [u8; PUBLICATION_DIGEST_BYTES])>,
    extension_needs: &mut BTreeSet<(
        [u8; PUBLICATION_DIGEST_BYTES],
        [u8; PUBLICATION_DIGEST_BYTES],
    )>,
) -> Result<(), PublicationRoleError> {
    let item = PublicationProofItem::decode(item_bytes)?;
    if item.origin != input.pin.origin {
        return Err(scope("origin"));
    }
    if item.publication_log != input.notes.roster.log {
        return Err(scope("pubLog"));
    }
    let new_note = notes
        .get(&item.new_note_digest)
        .ok_or_else(|| invalid("newNoteBodyDigest"))?;
    if new_note.origin != input.pin.origin {
        return Err(scope("origin"));
    }
    match &item.proof {
        PublicationProofBody::Inclusion(path) => {
            if path.log != input.notes.roster.log {
                return Err(scope("path.log"));
            }
            if path.size != new_note.tree_size {
                return Err(scope("path.size"));
            }
            let key = (path.index, item.new_note_digest);
            if !leaf_needs.contains(&key) {
                return Err(invalid("unusedProof"));
            }
            let Some((payload, _)) = sources.get(&path.index) else {
                return Err(incomplete("checkpointPayload"));
            };
            let leaf_hash = publication_leaf_hash(payload);
            verify_inclusion_math(
                leaf_hash,
                path.index,
                path.size,
                &path.siblings,
                &new_note.root,
            )?;
            if !leaf_needs.remove(&key) {
                return Err(invalid("unusedProof"));
            }
        }
        PublicationProofBody::Extension(cons) => {
            let mut old_digest = [0u8; PUBLICATION_DIGEST_BYTES];
            if item.old_note_digest.len() != PUBLICATION_DIGEST_BYTES {
                return Err(malformed("oldNoteBodyDigest"));
            }
            old_digest.copy_from_slice(&item.old_note_digest);
            let old_note = notes
                .get(&old_digest)
                .ok_or_else(|| invalid("oldNoteBodyDigest"))?;
            if old_note.origin != input.pin.origin {
                return Err(scope("origin"));
            }
            if cons.log != input.notes.roster.log {
                return Err(scope("cons.log"));
            }
            if cons.old_size != old_note.tree_size || cons.new_size != new_note.tree_size {
                return Err(scope("cons.size"));
            }
            verify_consistency_math(
                cons.old_size,
                cons.new_size,
                &old_note.root,
                &new_note.root,
                &cons.nodes,
            )?;
            let key = (old_digest, item.new_note_digest);
            if !extension_needs.remove(&key) {
                return Err(invalid("unusedProof"));
            }
        }
    }
    Ok(())
}

fn validate_prior_publication(
    prior: Option<&ParsedPublicationNote>,
    prior_publication: Option<&VerifiedPublicationRoles>,
) -> Result<(), PublicationRoleError> {
    match (prior, prior_publication) {
        (Some(note), Some(verified)) => {
            if verified.covering_note_digest != note.digest32
                || verified.covering_size != note.tree_size
            {
                return Err(scope("priorPublication"));
            }
            Ok(())
        }
        (Some(_), None) => Err(incomplete("priorPublication")),
        (None, Some(_)) => Err(invalid("priorPublication")),
        (None, None) => Ok(()),
    }
}

/// Verifies sections 9 and 10 after sections 3/4 and 8 have passed.
pub fn verify_publication_roles(
    input: &PublicationRoleInput<'_>,
) -> Result<VerifiedPublicationRoles, PublicationRoleError> {
    if input.capsule.manifest.domain != input.pin.domain {
        return Err(scope("domain"));
    }
    if input.notes.roster.origin != input.pin.origin {
        return Err(scope("origin"));
    }
    validate_log_pins(input.logs, input.pin.domain)?;
    let algorithm = pin_hash_alg(input.pin)?;
    let notes = note_map(input.notes)?;
    let covering = &input.notes.covering_note.note;
    let prior = input.notes.prior_note.as_ref().map(|note| &note.note);
    let start = prior.map_or(0, |note| note.tree_size);
    let end = covering.tree_size;
    validate_prior_publication(prior, input.prior_publication)?;
    let (leaves, log_states) = validate_suffix(input, algorithm, start, end)?;
    let sources = leaf_sources(input, &leaves)?;
    let (mut leaf_needs, mut extension_needs) = required_census(input, &leaves, &notes)?;
    let required_leaf_proofs = leaf_needs.clone();
    let required_extension_proofs = extension_needs.clone();

    let proof_section = input
        .capsule
        .section(PUBLICATION_PROOF_SECTION)
        .ok_or_else(|| incomplete("section.10"))?;
    for item in &proof_section.items {
        verify_proof_item(
            item,
            input,
            &notes,
            &sources,
            &mut leaf_needs,
            &mut extension_needs,
        )?;
    }
    if !leaf_needs.is_empty() {
        return Err(incomplete("leafProof"));
    }
    if !extension_needs.is_empty() {
        return Err(incomplete("extensionProof"));
    }

    let dependent_pairs = leaves
        .iter()
        .filter(|leaf| leaf.checkpoint.kind != CheckpointKind::Identity)
        .count();
    let max_cut = leaves.iter().map(|leaf| leaf.checkpoint.cut_size).max();
    let native_head_payloads = all_native_heads(input)
        .into_iter()
        .map(|head| head.payload_id.clone())
        .collect();
    Ok(VerifiedPublicationRoles {
        first_position: start,
        covering_size: end,
        covering_note_digest: covering.digest32,
        prior_note_digest: prior.map(|note| note.digest32),
        leaves,
        leaf_proofs: required_leaf_proofs,
        extension_proofs: required_extension_proofs,
        dependent_pairs: u64::try_from(dependent_pairs).unwrap_or(u64::MAX),
        max_cut,
        native_head_payloads,
        log_states,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }

    fn leaf_hash32(payload: &[u8]) -> [u8; 32] {
        let mut input = vec![0u8];
        input.extend_from_slice(payload);
        sha256(&input)
    }

    fn node_hash32(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut input = vec![1u8];
        input.extend_from_slice(left);
        input.extend_from_slice(right);
        sha256(&input)
    }

    fn split_point(n: usize) -> usize {
        let mut k = 1;
        while k * 2 < n {
            k *= 2;
        }
        k
    }

    fn mth32(leaves: &[[u8; 32]], start: usize, len: usize) -> [u8; 32] {
        assert!(len > 0);
        if len == 1 {
            return leaves[start];
        }
        let k = split_point(len);
        node_hash32(&mth32(leaves, start, k), &mth32(leaves, start + k, len - k))
    }

    fn inclusion_rec(
        leaves: &[[u8; 32]],
        index: usize,
        start: usize,
        len: usize,
        out: &mut Vec<[u8; 32]>,
    ) {
        if len <= 1 {
            return;
        }
        let k = split_point(len);
        if index < k {
            inclusion_rec(leaves, index, start, k, out);
            out.push(mth32(leaves, start + k, len - k));
        } else {
            inclusion_rec(leaves, index - k, start + k, len - k, out);
            out.push(mth32(leaves, start, k));
        }
    }

    fn inclusion32(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        inclusion_rec(leaves, index, 0, leaves.len(), &mut out);
        out
    }

    #[test]
    fn at18_inclusion_path_rejects_sibling_after_root() {
        let leaf = leaf_hash32(b"single-leaf");
        let extra = [0x77u8; 32];
        let overlong_root = node_hash32(&extra, &leaf);
        let err = verify_inclusion_math(leaf, 0, 1, &[extra], &overlong_root).unwrap_err();
        assert_eq!(
            (err.kind, err.field),
            (PublicationRoleErrorKind::InvalidValue, "path.sibling")
        );
    }

    #[test]
    fn at18_valid_unbalanced_inclusion_path_still_verifies() {
        let payloads: [&[u8]; 3] = [b"a", b"bb", b"ccc"];
        let leaves: Vec<[u8; 32]> = payloads
            .iter()
            .map(|payload| leaf_hash32(payload))
            .collect();
        let root = mth32(&leaves, 0, leaves.len());
        let proof = inclusion32(&leaves, 2);
        verify_inclusion_math(leaves[2], 2, leaves.len() as u64, &proof, &root).unwrap();
    }
}
