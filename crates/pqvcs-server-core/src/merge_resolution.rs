//! `merge-resolution/v1` wire records (approved wire table 1.24).
//!
//! A merge resolution is the signed object referenced by change/evidence form 3
//! for one conflicted path. Its complete payload is
//!
//! ```text
//! tag(pqvcs/merge-resolution/v1) || SH || CTX || ID(conflict) || B(path)
//! || U(mode) || B(objectDigest)
//! ```
//!
//! `U` is a big-endian `u64`, `N` a big-endian `u32`, `B(x)` is `N(len)||x`,
//! `D` is a 16-byte `B`, `ID` is `B("sha384"|"sha512")||B(digest)`, `SH` is
//! `B(profile)||B(algorithm)||L(B(48-byte component Key_ID))`, and `CTX` is
//! `D(domain)||D(journal)||B(repo)||D(targetLog)||U(policyEpoch)`. This record
//! always belongs to a repository merge, so `ctx.repo` is exactly the 16 raw
//! repository bytes and never the empty domain-operation encoding.
//!
//! Modes are the merge-conflict modes: 0 absent/empty, 1 blob, 2 executable,
//! 3 symlink, 4 gitlink and 5 directory. Because mode 0 names the absence of a
//! chosen object, its digest is empty; every other mode has a nonempty digest.
//! The digest width is not a separate wire degree of freedom: it is pinned by
//! the verifier's recomputation of the chosen object. `path` uses the merge
//! approved W3 wire form: at most 4,096 bytes, with nonempty `/`-separated
//! segments of 1 through 255 ASCII letters, digits, `.`, `_` or `-`, excluding
//! `.` and `..` segments.
//!
//! The pure codec does not recompute merges, load trees, resolve policy or
//! verify signatures. [`Expect`] therefore pins the complete context, the prior
//! conflict fingerprint, the conflicted path and the independently recomputed
//! chosen result. A conflict ID that does not match that recomputation is
//! `StaleResolution` at the first content byte of the conflict ID. A path,
//! mode or object digest that does not match the recomputed result is
//! `ScopeMismatch`. Whether that path is authorized for the signer, signer
//! eligibility at the pre-state and signature verification remain verifier
//! responsibilities outside this byte codec. A resolution is evidence only and
//! is never an approval.
//!
//! This module is self-contained. It is only the canonical byte boundary and
//! the profile/status admission gate; it computes no hashes and changes no
//! state. A payload larger than table bound W2 is `Malformed` at offset 0.
//! Lengths and counts are checked against the remaining input with checked
//! arithmetic before any allocation, so allocation is bounded by the input
//! already supplied.

#![warn(missing_docs)]

use std::fmt;

use crate::config::{Profile, ProfileSet};
use crate::error::{DomainError, RefusalReason};

/// Exact record tag, including its terminal NUL (26 bytes).
pub const TAG: &[u8] = b"pqvcs/merge-resolution/v1\0";
/// Width of every `D` identifier and of the repository identifier in `CTX`.
pub const CTX_ID_LEN: usize = 16;
/// Width of a component Key_ID.
pub const KEY_ID_LEN: usize = 48;
/// Digest width for SHA-384 object IDs.
pub const SHA384_DIGEST_LEN: usize = 48;
/// Digest width for SHA-512 object IDs.
pub const SHA512_DIGEST_LEN: usize = 64;
/// Largest path in bytes.
pub const MAX_PATH_BYTES: usize = crate::path::MAX_PATH_BYTES;
/// Largest single non-authority-event record payload in bytes (table bound W2).
pub const MAX_RECORD_BYTES: usize = 262_144;

const PROFILE_DEFAULT_ID: &[u8] = b"pqvcs-profile-default-v1";
const PROFILE_STRICT_ID: &[u8] = b"pqvcs-profile-strict-v1";
const SH_PROFILE_CONTENT_OFFSET: usize = 30;
const MIN_KEY_ID_ITEM_LEN: usize = 52;

/// Refusal labels used by this wire format, from table section 3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorLabel {
    /// The tag is not exactly `pqvcs/merge-resolution/v1\0`.
    UnknownRecord,
    /// The record's signed-header profile is not active.
    NotEnabled,
    /// Input ends inside a fixed-width scalar or length prefix.
    Truncated,
    /// Bytes remain after the final field.
    TrailingBytes,
    /// A length or count exceeds the remaining input or a stated bound.
    Malformed,
    /// A value is outside its closed set, range or canonical form.
    InvalidValue,
    /// A bound context, path or chosen result differs from its pin.
    ScopeMismatch,
    /// The conflict ID does not match the verifier's recomputed conflict.
    StaleResolution,
}

impl ErrorLabel {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_WIRE_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_WIRE_NOT_ENABLED",
            Self::Truncated => "ERR_WIRE_TRUNCATED",
            Self::TrailingBytes => "ERR_WIRE_TRAILING_BYTES",
            Self::Malformed => "ERR_WIRE_MALFORMED",
            Self::InvalidValue => "ERR_WIRE_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_WIRE_SCOPE_MISMATCH",
            Self::StaleResolution => "ERR_WIRE_STALE_RESOLUTION",
        }
    }
}

/// A wire refusal with the table field name and decisive byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError {
    /// Refusal label.
    pub label: ErrorLabel,
    /// Field path using the names in the wire table.
    pub field: &'static str,
    /// Zero-based byte offset prescribed by table section 3.1/3.1a.
    pub offset: usize,
}

impl WireError {
    const fn new(label: ErrorLabel, field: &'static str, offset: usize) -> Self {
        Self {
            label,
            field,
            offset,
        }
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in {} at byte {}",
            self.label.code(),
            self.field,
            self.offset
        )
    }
}

impl std::error::Error for WireError {}

impl From<WireError> for DomainError {
    fn from(error: WireError) -> Self {
        let reason = match error.label {
            ErrorLabel::NotEnabled => RefusalReason::CapabilityUnavailable,
            ErrorLabel::ScopeMismatch => match error.field {
                "ctx.domain" => RefusalReason::AuthorityDomainMismatch,
                "ctx.repo" => RefusalReason::RepoLogMismatch,
                "ctx.journal" | "ctx.targetLog" => RefusalReason::LogIdMismatch,
                "ctx.policyEpoch" => RefusalReason::AuthorityEraMismatch,
                _ => RefusalReason::MalformedInput,
            },
            ErrorLabel::UnknownRecord
            | ErrorLabel::Truncated
            | ErrorLabel::TrailingBytes
            | ErrorLabel::Malformed
            | ErrorLabel::InvalidValue
            | ErrorLabel::StaleResolution => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
}

/// Signature algorithm named by a signed header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignatureAlgorithm {
    /// Pure ML-DSA-87, the strict-profile algorithm (`ML-DSA-87`).
    MlDsa87,
    /// RFC composite ML-DSA-87 + ECDSA P-384 algorithm.
    CompositeMlDsa87EcdsaP384,
    /// Interim empty-context composite ML-DSA-87 + ECDSA P-384 algorithm.
    InterimMlDsa87EcdsaP384,
}

impl SignatureAlgorithm {
    /// ASCII algorithm identifier on the wire.
    pub const fn id(self) -> &'static [u8] {
        match self {
            Self::MlDsa87 => b"ML-DSA-87",
            Self::CompositeMlDsa87EcdsaP384 => b"id-MLDSA87-ECDSA-P384-SHA512",
            Self::InterimMlDsa87EcdsaP384 => b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512",
        }
    }

    /// Profile this algorithm belongs to.
    pub const fn profile(self) -> Profile {
        match self {
            Self::MlDsa87 => Profile::Strict,
            Self::CompositeMlDsa87EcdsaP384 | Self::InterimMlDsa87EcdsaP384 => Profile::Default,
        }
    }

    fn from_id(id: &[u8]) -> Option<Self> {
        [
            Self::MlDsa87,
            Self::CompositeMlDsa87EcdsaP384,
            Self::InterimMlDsa87EcdsaP384,
        ]
        .iter()
        .copied()
        .find(|algorithm| algorithm.id() == id)
    }
}

/// A validated signed header (`SH`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeader {
    /// Profile named by H2.
    pub profile: Profile,
    /// Signature algorithm named by H3.
    pub algorithm: SignatureAlgorithm,
    /// Component Key_IDs: one for strict ML-DSA-87, exactly two for composite.
    pub key_ids: Vec<[u8; KEY_ID_LEN]>,
}

/// Hash algorithm named by an object `ID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HashAlgorithm {
    /// SHA-384, with a 48-byte digest.
    Sha384,
    /// SHA-512, with a 64-byte digest.
    Sha512,
}

impl HashAlgorithm {
    /// ASCII algorithm identifier on the wire.
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::Sha384 => b"sha384",
            Self::Sha512 => b"sha512",
        }
    }

    /// Exact digest width in bytes.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha384 => SHA384_DIGEST_LEN,
            Self::Sha512 => SHA512_DIGEST_LEN,
        }
    }

    fn from_name(name: &[u8]) -> Option<Self> {
        if name == b"sha384" {
            Some(Self::Sha384)
        } else if name == b"sha512" {
            Some(Self::Sha512)
        } else {
            None
        }
    }
}

/// A typed object ID.
///
/// The digest must be exactly [`HashAlgorithm::digest_len`] bytes. Public
/// fields mean callers can construct a bad width, so the encoder revalidates
/// that invariant instead of emitting non-canonical bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObjectId {
    /// Hash algorithm.
    pub algorithm: HashAlgorithm,
    /// Raw digest bytes.
    pub digest: Vec<u8>,
}

/// The record context (`CTX`) pinned to the repository merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ctx {
    /// Authority domain identifier.
    pub domain: [u8; CTX_ID_LEN],
    /// Domain journal identifier.
    pub journal: [u8; CTX_ID_LEN],
    /// Raw 16-byte repository identifier.
    pub repo: [u8; CTX_ID_LEN],
    /// Target repository-log identifier.
    pub target_log: [u8; CTX_ID_LEN],
    /// Policy epoch.
    pub policy_epoch: u64,
}

/// Merge object mode discriminants, shared with `merge-conflict/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MergeMode {
    /// 0: the path is absent or empty in the chosen result.
    AbsentEmpty,
    /// 1: a regular blob.
    Blob,
    /// 2: an executable blob.
    Executable,
    /// 3: a symbolic link.
    Symlink,
    /// 4: a gitlink.
    Gitlink,
    /// 5: a directory.
    Directory,
}

impl MergeMode {
    /// Wire discriminant.
    pub const fn code(self) -> u64 {
        match self {
            Self::AbsentEmpty => 0,
            Self::Blob => 1,
            Self::Executable => 2,
            Self::Symlink => 3,
            Self::Gitlink => 4,
            Self::Directory => 5,
        }
    }

    fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::AbsentEmpty),
            1 => Some(Self::Blob),
            2 => Some(Self::Executable),
            3 => Some(Self::Symlink),
            4 => Some(Self::Gitlink),
            5 => Some(Self::Directory),
            _ => None,
        }
    }
}

/// Verifier pins supplied to decoding.
///
/// `conflict` is the independently recomputed fingerprint of the prior
/// merge-conflict object. `path`, `chosen_mode` and `chosen_object_digest` are
/// the verifier's recomputed path and chosen result in the result tree. The
/// codec compares those pins byte for byte; it never trusts a caller-supplied
/// conflict, path or object as a substitute for recomputation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// Expected context.
    pub ctx: Ctx,
    /// ID of the independently recomputed prior conflict.
    pub conflict: ObjectId,
    /// Conflicted path recomputed by the verifier.
    pub path: Vec<u8>,
    /// Object mode recomputed at `path` in the chosen result.
    pub chosen_mode: MergeMode,
    /// Object digest recomputed at `path` in the chosen result.
    pub chosen_object_digest: Vec<u8>,
}

/// A decoded `merge-resolution/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeResolution {
    /// Signed header of the resolver's key.
    pub signed_header: SignedHeader,
    /// Repository merge context.
    pub ctx: Ctx,
    /// ID of the prior conflict being resolved.
    pub conflict: ObjectId,
    /// Conflicted path in exact merge byte form.
    pub path: Vec<u8>,
    /// Mode of the chosen result object.
    pub mode: MergeMode,
    /// Raw digest of the chosen result object; empty exactly when `mode` is
    /// [`MergeMode::AbsentEmpty`].
    pub object_digest: Vec<u8>,
}

impl MergeResolution {
    /// Decodes exactly one canonical payload against the verifier's pins.
    pub fn decode(bytes: &[u8], expect: &Expect) -> Result<Self, WireError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(WireError::new(ErrorLabel::Malformed, "record", 0));
        }
        let mut reader = Reader::new(bytes);
        reader.tag(TAG)?;
        let signed_header = decode_signed_header(&mut reader)?;
        let ctx = decode_ctx(&mut reader, expect)?;

        let (conflict, conflict_at) = decode_object_id(&mut reader)?;
        if conflict != expect.conflict {
            return Err(WireError::new(
                ErrorLabel::StaleResolution,
                "conflict",
                conflict_at,
            ));
        }

        let path_span = reader.b_max(MAX_PATH_BYTES, "path")?;
        if !canonical_path(path_span.bytes) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "path",
                path_span.content,
            ));
        }
        if path_span.bytes != expect.path {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "path",
                path_span.content,
            ));
        }
        let path = path_span.bytes.to_vec();

        let (mode_code, mode_at) = reader.u("mode")?;
        let mode = MergeMode::from_code(mode_code)
            .ok_or_else(|| WireError::new(ErrorLabel::InvalidValue, "mode", mode_at))?;

        let digest_span = reader.b("objectDigest")?;
        if !digest_shape_ok(mode, digest_span.bytes) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "objectDigest",
                digest_span.content,
            ));
        }
        if mode != expect.chosen_mode {
            return Err(WireError::new(ErrorLabel::ScopeMismatch, "mode", mode_at));
        }
        if digest_span.bytes != expect.chosen_object_digest {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "objectDigest",
                digest_span.content,
            ));
        }
        let object_digest = digest_span.bytes.to_vec();
        reader.finish()?;

        Ok(Self {
            signed_header,
            ctx,
            conflict,
            path,
            mode,
            object_digest,
        })
    }

    /// Encodes this payload in canonical byte form.
    ///
    /// Public fields make a wrong digest width, a non-canonical path, a bad
    /// signed-header shape or a mode/digest inconsistency constructible; those
    /// are refused rather than emitted. The verifier pins in [`Expect`] are not
    /// part of encoding and are enforced by [`Self::decode`].
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        out.extend_from_slice(TAG);
        encode_signed_header(&self.signed_header, &mut out)?;
        encode_ctx(&self.ctx, &mut out)?;
        encode_object_id(&self.conflict, &mut out)?;

        let path_prefix = out.len();
        if self.path.len() > MAX_PATH_BYTES {
            return Err(WireError::new(ErrorLabel::Malformed, "path", path_prefix));
        }
        if !canonical_path(&self.path) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "path",
                path_prefix.saturating_add(4),
            ));
        }
        put_b(&mut out, &self.path, "path")?;
        put_u(&mut out, self.mode.code());

        let digest_prefix = out.len();
        if !digest_shape_ok(self.mode, &self.object_digest) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "objectDigest",
                digest_prefix.saturating_add(4),
            ));
        }
        put_b(&mut out, &self.object_digest, "objectDigest")?;
        if out.len() > MAX_RECORD_BYTES {
            return Err(WireError::new(ErrorLabel::Malformed, "record", 0));
        }
        Ok(out)
    }

    /// Authoritative core admission gate.
    ///
    /// This format has status `core`, so a canonically encodable payload under
    /// an active signed-header profile passes this gate. Conflict freshness,
    /// result binding, signer role/eligibility, authorized changed paths and
    /// signature verification are enforced by the verifier around this codec.
    /// An inactive profile is never admitted. A refusal allocates no state and
    /// a repeated call is deterministic.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), WireError> {
        if !active.contains(self.signed_header.profile) {
            return Err(WireError::new(
                ErrorLabel::NotEnabled,
                "sh.profile",
                SH_PROFILE_CONTENT_OFFSET,
            ));
        }
        self.encode().map(|_| ())
    }
}

fn decode_signed_header(reader: &mut Reader<'_>) -> Result<SignedHeader, WireError> {
    let profile_span = reader.b("sh.profile")?;
    let profile = profile_from_id(profile_span.bytes).ok_or_else(|| {
        WireError::new(ErrorLabel::InvalidValue, "sh.profile", profile_span.content)
    })?;

    let algorithm_span = reader.b("sh.algorithm")?;
    let algorithm = SignatureAlgorithm::from_id(algorithm_span.bytes).ok_or_else(|| {
        WireError::new(
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            algorithm_span.content,
        )
    })?;
    if algorithm.profile() != profile {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            algorithm_span.content,
        ));
    }

    let (count, count_at) = reader.count(MIN_KEY_ID_ITEM_LEN, "sh.keyIDs")?;
    let expected_count = match profile {
        Profile::Strict => 1,
        Profile::Default => 2,
    };
    if count != expected_count {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
            "sh.keyIDs",
            count_at,
        ));
    }
    let mut key_ids = Vec::with_capacity(count);
    let mut previous: Option<[u8; KEY_ID_LEN]> = None;
    for _ in 0..count {
        let key_span = reader.fixed_b(KEY_ID_LEN, "sh.keyID")?;
        let key_id = array48(key_span.bytes);
        if previous == Some(key_id) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "sh.keyID",
                key_span.content,
            ));
        }
        previous = Some(key_id);
        key_ids.push(key_id);
    }
    Ok(SignedHeader {
        profile,
        algorithm,
        key_ids,
    })
}

fn encode_signed_header(header: &SignedHeader, out: &mut Vec<u8>) -> Result<(), WireError> {
    let profile_id = match header.profile {
        Profile::Default => PROFILE_DEFAULT_ID,
        Profile::Strict => PROFILE_STRICT_ID,
    };
    put_b(out, profile_id, "sh.profile")?;
    let algorithm_at = put_b(out, header.algorithm.id(), "sh.algorithm")?;
    if header.algorithm.profile() != header.profile {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            algorithm_at,
        ));
    }
    let count_at = out.len();
    let expected_count = match header.profile {
        Profile::Strict => 1,
        Profile::Default => 2,
    };
    if header.key_ids.len() != expected_count {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
            "sh.keyIDs",
            count_at,
        ));
    }
    put_n(out, header.key_ids.len(), "sh.keyIDs")?;
    let mut previous: Option<[u8; KEY_ID_LEN]> = None;
    for key_id in &header.key_ids {
        let content_at = put_b(out, key_id, "sh.keyID")?;
        if previous == Some(*key_id) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "sh.keyID",
                content_at,
            ));
        }
        previous = Some(*key_id);
    }
    Ok(())
}

fn decode_ctx(reader: &mut Reader<'_>, expect: &Expect) -> Result<Ctx, WireError> {
    let domain = pinned_d(reader, "ctx.domain", &expect.ctx.domain)?;
    let journal = pinned_d(reader, "ctx.journal", &expect.ctx.journal)?;
    let repo = pinned_d(reader, "ctx.repo", &expect.ctx.repo)?;
    let target_log = pinned_d(reader, "ctx.targetLog", &expect.ctx.target_log)?;
    let (policy_epoch, epoch_at) = reader.u("ctx.policyEpoch")?;
    if policy_epoch != expect.ctx.policy_epoch {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.policyEpoch",
            epoch_at,
        ));
    }
    Ok(Ctx {
        domain,
        journal,
        repo,
        target_log,
        policy_epoch,
    })
}

fn encode_ctx(ctx: &Ctx, out: &mut Vec<u8>) -> Result<(), WireError> {
    put_b(out, &ctx.domain, "ctx.domain")?;
    put_b(out, &ctx.journal, "ctx.journal")?;
    put_b(out, &ctx.repo, "ctx.repo")?;
    put_b(out, &ctx.target_log, "ctx.targetLog")?;
    put_u(out, ctx.policy_epoch);
    Ok(())
}

fn pinned_d(
    reader: &mut Reader<'_>,
    field: &'static str,
    expected: &[u8; CTX_ID_LEN],
) -> Result<[u8; CTX_ID_LEN], WireError> {
    let span = reader.fixed_b(CTX_ID_LEN, field)?;
    let value = array16(span.bytes);
    if value == *expected {
        Ok(value)
    } else {
        Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            field,
            span.content,
        ))
    }
}

fn decode_object_id(reader: &mut Reader<'_>) -> Result<(ObjectId, usize), WireError> {
    let algorithm_span = reader.b("conflict.alg")?;
    let algorithm = HashAlgorithm::from_name(algorithm_span.bytes).ok_or_else(|| {
        WireError::new(
            ErrorLabel::InvalidValue,
            "conflict.alg",
            algorithm_span.content,
        )
    })?;
    let digest_span = reader.fixed_b(algorithm.digest_len(), "conflict.digest")?;
    Ok((
        ObjectId {
            algorithm,
            digest: digest_span.bytes.to_vec(),
        },
        algorithm_span.content,
    ))
}

fn encode_object_id(id: &ObjectId, out: &mut Vec<u8>) -> Result<(), WireError> {
    put_b(out, id.algorithm.name(), "conflict.alg")?;
    let digest_prefix = out.len();
    if id.digest.len() != id.algorithm.digest_len() {
        return Err(WireError::new(
            ErrorLabel::Malformed,
            "conflict.digest",
            digest_prefix,
        ));
    }
    put_b(out, &id.digest, "conflict.digest")?;
    Ok(())
}

fn canonical_path(path: &[u8]) -> bool {
    crate::path::valid_wire_path(path)
}

fn digest_shape_ok(mode: MergeMode, digest: &[u8]) -> bool {
    if mode == MergeMode::AbsentEmpty {
        digest.is_empty()
    } else {
        !digest.is_empty()
    }
}

fn profile_from_id(id: &[u8]) -> Option<Profile> {
    if id == PROFILE_DEFAULT_ID {
        Some(Profile::Default)
    } else if id == PROFILE_STRICT_ID {
        Some(Profile::Strict)
    } else {
        None
    }
}

fn array16(bytes: &[u8]) -> [u8; CTX_ID_LEN] {
    let mut out = [0u8; CTX_ID_LEN];
    out.copy_from_slice(bytes);
    out
}

fn array48(bytes: &[u8]) -> [u8; KEY_ID_LEN] {
    let mut out = [0u8; KEY_ID_LEN];
    out.copy_from_slice(bytes);
    out
}

fn put_u(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_n(out: &mut Vec<u8>, len: usize, field: &'static str) -> Result<(), WireError> {
    let at = out.len();
    let len = u32::try_from(len).map_err(|_| WireError::new(ErrorLabel::Malformed, field, at))?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

fn put_b(out: &mut Vec<u8>, bytes: &[u8], field: &'static str) -> Result<usize, WireError> {
    put_n(out, bytes.len(), field)?;
    let content = out.len();
    out.extend_from_slice(bytes);
    Ok(content)
}

/// A byte-string span and the positions needed by table section 3.1a.
#[derive(Debug, Clone, Copy)]
struct Span<'a> {
    bytes: &'a [u8],
    prefix: usize,
    content: usize,
}

/// Forward-only input cursor. All multi-byte arithmetic is checked before use.
#[derive(Debug)]
struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize, field: &'static str) -> Result<&'a [u8], WireError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.input.len());
        let Some(end) = end else {
            return Err(WireError::new(
                ErrorLabel::Truncated,
                field,
                self.input.len(),
            ));
        };
        let bytes = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| WireError::new(ErrorLabel::Truncated, field, self.input.len()))?;
        self.pos = end;
        Ok(bytes)
    }

    fn tag(&mut self, tag: &[u8]) -> Result<(), WireError> {
        if self.input.len() < tag.len() {
            if tag.starts_with(self.input) {
                return Err(WireError::new(
                    ErrorLabel::Truncated,
                    "tag",
                    self.input.len(),
                ));
            }
            return Err(WireError::new(ErrorLabel::UnknownRecord, "tag", 0));
        }
        if self.input.get(..tag.len()) == Some(tag) {
            self.pos = tag.len();
            Ok(())
        } else {
            Err(WireError::new(ErrorLabel::UnknownRecord, "tag", 0))
        }
    }

    fn u(&mut self, field: &'static str) -> Result<(u64, usize), WireError> {
        let start = self.pos;
        let bytes = self.take(8, field)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(bytes);
        Ok((u64::from_be_bytes(raw), start.saturating_add(7)))
    }

    fn n(&mut self, field: &'static str) -> Result<(u32, usize), WireError> {
        let prefix = self.pos;
        let bytes = self.take(4, field)?;
        let mut raw = [0u8; 4];
        raw.copy_from_slice(bytes);
        Ok((u32::from_be_bytes(raw), prefix))
    }

    fn b(&mut self, field: &'static str) -> Result<Span<'a>, WireError> {
        let (len32, prefix) = self.n(field)?;
        let len = usize::try_from(len32)
            .map_err(|_| WireError::new(ErrorLabel::Malformed, field, prefix))?;
        if len > self.remaining() {
            return Err(WireError::new(ErrorLabel::Malformed, field, prefix));
        }
        let content = self.pos;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| WireError::new(ErrorLabel::Malformed, field, prefix))?;
        let bytes = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| WireError::new(ErrorLabel::Malformed, field, prefix))?;
        self.pos = end;
        Ok(Span {
            bytes,
            prefix,
            content,
        })
    }

    fn b_max(&mut self, max: usize, field: &'static str) -> Result<Span<'a>, WireError> {
        let span = self.b(field)?;
        if span.bytes.len() <= max {
            Ok(span)
        } else {
            Err(WireError::new(ErrorLabel::Malformed, field, span.prefix))
        }
    }

    fn fixed_b(&mut self, width: usize, field: &'static str) -> Result<Span<'a>, WireError> {
        let span = self.b(field)?;
        if span.bytes.len() == width {
            Ok(span)
        } else {
            Err(WireError::new(ErrorLabel::Malformed, field, span.prefix))
        }
    }

    fn count(
        &mut self,
        min_item_len: usize,
        field: &'static str,
    ) -> Result<(usize, usize), WireError> {
        let (count32, count_at) = self.n(field)?;
        let count = usize::try_from(count32)
            .map_err(|_| WireError::new(ErrorLabel::Malformed, field, count_at))?;
        let needed = count
            .checked_mul(min_item_len.max(1))
            .ok_or_else(|| WireError::new(ErrorLabel::Malformed, field, count_at))?;
        if needed > self.remaining() {
            return Err(WireError::new(ErrorLabel::Malformed, field, count_at));
        }
        Ok((count, count_at))
    }

    fn finish(&self) -> Result<(), WireError> {
        if self.pos == self.input.len() {
            Ok(())
        } else {
            Err(WireError::new(
                ErrorLabel::TrailingBytes,
                "trailing",
                self.pos,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-13/AT-C11: merge-resolution/v1 positive and single-field negatives
    use super::*;
    use crate::config::Profile;

    const TAG_LEN: usize = 26;
    const SH_PROFILE_PREFIX: usize = 26;
    const SH_PROFILE_CONTENT: usize = 30;
    const SH_ALGORITHM_PREFIX: usize = 53;
    const SH_ALGORITHM_CONTENT: usize = 57;
    const SH_KEY_IDS_PREFIX: usize = 66;
    const SH_KEY_ID_PREFIX: usize = 70;
    const CTX_DOMAIN_PREFIX: usize = 122;
    const CTX_DOMAIN_CONTENT: usize = 126;
    const CTX_JOURNAL_PREFIX: usize = 142;
    const CTX_JOURNAL_CONTENT: usize = 146;
    const CTX_REPO_PREFIX: usize = 162;
    const CTX_REPO_CONTENT: usize = 166;
    const CTX_TARGET_LOG_PREFIX: usize = 182;
    const CTX_TARGET_LOG_CONTENT: usize = 186;
    const CTX_POLICY_EPOCH_START: usize = 202;
    const CTX_POLICY_EPOCH_AT: usize = 209;
    const CONFLICT_ALG_PREFIX: usize = 210;
    const CONFLICT_ALG_CONTENT: usize = 214;
    const CONFLICT_DIGEST_PREFIX: usize = 220;
    const PATH_PREFIX: usize = 272;
    const PATH_CONTENT: usize = 276;
    const MODE_START: usize = 285;
    const MODE_AT: usize = 292;
    const OBJECT_DIGEST_PREFIX: usize = 293;
    const OBJECT_DIGEST_CONTENT: usize = 297;
    const TOTAL_LEN: usize = 345;

    fn test_n(value: usize) -> Vec<u8> {
        u32::try_from(value).unwrap().to_be_bytes().to_vec()
    }

    fn test_u(value: u64) -> Vec<u8> {
        value.to_be_bytes().to_vec()
    }

    fn test_b(bytes: &[u8]) -> Vec<u8> {
        let mut out = test_n(bytes.len());
        out.extend_from_slice(bytes);
        out
    }

    fn test_d(fill: u8) -> Vec<u8> {
        test_b(&[fill; CTX_ID_LEN])
    }

    fn test_k(fill: u8) -> Vec<u8> {
        test_b(&[fill; KEY_ID_LEN])
    }

    #[derive(Clone)]
    struct Parts(Vec<(&'static str, Vec<u8>)>);

    impl Parts {
        fn bytes(&self) -> Vec<u8> {
            self.0
                .iter()
                .flat_map(|(_, bytes)| bytes.iter().copied())
                .collect()
        }

        fn at(&self, name: &str) -> usize {
            let mut at = 0;
            for (part, bytes) in &self.0 {
                if *part == name {
                    return at;
                }
                at += bytes.len();
            }
            panic!("unknown test part {name}");
        }

        fn with(&self, name: &str, replacement: Vec<u8>) -> Self {
            let mut out = self.clone();
            let mut found = false;
            for (part, bytes) in &mut out.0 {
                if *part == name {
                    *bytes = replacement.clone();
                    found = true;
                }
            }
            assert!(found, "unknown test part {name}");
            out
        }
    }

    fn parts() -> Parts {
        Parts(vec![
            ("tag", b"pqvcs/merge-resolution/v1\0".to_vec()),
            ("sh.profile", test_b(b"pqvcs-profile-strict-v1")),
            ("sh.algorithm", test_b(b"ML-DSA-87")),
            ("sh.keyIDs", test_n(1)),
            ("sh.keyID", test_k(0x11)),
            ("ctx.domain", test_d(1)),
            ("ctx.journal", test_d(2)),
            ("ctx.repo", test_d(3)),
            ("ctx.targetLog", test_d(4)),
            ("ctx.policyEpoch", test_u(7)),
            ("conflict.alg", test_b(b"sha384")),
            ("conflict.digest", test_b(&[6; SHA384_DIGEST_LEN])),
            ("path", test_b(b"src/a.txt")),
            ("mode", test_u(1)),
            ("objectDigest", test_b(&[8; SHA384_DIGEST_LEN])),
        ])
    }

    fn composite_parts() -> Parts {
        let mut key_ids = test_k(0x21);
        key_ids.extend_from_slice(&test_k(0x22));
        parts()
            .with("sh.profile", test_b(b"pqvcs-profile-default-v1"))
            .with("sh.algorithm", test_b(b"id-MLDSA87-ECDSA-P384-SHA512"))
            .with("sh.keyIDs", test_n(2))
            .with("sh.keyID", key_ids)
    }

    fn ctx_value() -> Ctx {
        Ctx {
            domain: [1; CTX_ID_LEN],
            journal: [2; CTX_ID_LEN],
            repo: [3; CTX_ID_LEN],
            target_log: [4; CTX_ID_LEN],
            policy_epoch: 7,
        }
    }

    fn conflict_id() -> ObjectId {
        ObjectId {
            algorithm: HashAlgorithm::Sha384,
            digest: vec![6; SHA384_DIGEST_LEN],
        }
    }

    fn expect() -> Expect {
        Expect {
            ctx: ctx_value(),
            conflict: conflict_id(),
            path: b"src/a.txt".to_vec(),
            chosen_mode: MergeMode::Blob,
            chosen_object_digest: vec![8; SHA384_DIGEST_LEN],
        }
    }

    fn expected_record() -> MergeResolution {
        MergeResolution {
            signed_header: SignedHeader {
                profile: Profile::Strict,
                algorithm: SignatureAlgorithm::MlDsa87,
                key_ids: vec![[0x11; KEY_ID_LEN]],
            },
            ctx: ctx_value(),
            conflict: conflict_id(),
            path: b"src/a.txt".to_vec(),
            mode: MergeMode::Blob,
            object_digest: vec![8; SHA384_DIGEST_LEN],
        }
    }

    fn decode_parts(parts: &Parts) -> Result<MergeResolution, WireError> {
        MergeResolution::decode(&parts.bytes(), &expect())
    }

    fn decode_with(bytes: &[u8], pins: &Expect) -> Result<MergeResolution, WireError> {
        MergeResolution::decode(bytes, pins)
    }

    fn error(label: ErrorLabel, field: &'static str, offset: usize) -> WireError {
        WireError::new(label, field, offset)
    }

    fn assert_error(parts: &Parts, label: ErrorLabel, field: &'static str, offset: usize) {
        assert_eq!(decode_parts(parts), Err(error(label, field, offset)));
    }

    fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn max_w3_path() -> Vec<u8> {
        let segment = vec![b'a'; 240];
        let mut path = Vec::new();
        for index in 0..17 {
            if index != 0 {
                path.push(b'/');
            }
            path.extend_from_slice(&segment);
        }
        path
    }

    fn expected_truncation_error(parts: &Parts, cut: usize) -> WireError {
        let key_count_at = parts.at("sh.keyIDs");
        let first_key_at = parts.at("sh.keyID");
        let minimum_list_end = first_key_at + MIN_KEY_ID_ITEM_LEN;
        if cut >= first_key_at && cut < minimum_list_end {
            return error(ErrorLabel::Malformed, "sh.keyIDs", key_count_at);
        }

        let mut start = 0usize;
        for (field, bytes) in &parts.0 {
            let field: &'static str = field;
            let end = start + bytes.len();
            if cut < end {
                if field == "tag" || matches!(field, "sh.keyIDs" | "ctx.policyEpoch" | "mode") {
                    return error(ErrorLabel::Truncated, field, cut);
                }
                let content = start + 4;
                if cut < content {
                    return error(ErrorLabel::Truncated, field, cut);
                }
                return error(ErrorLabel::Malformed, field, start);
            }
            start = end;
        }
        panic!("cut {cut} is outside the valid vector");
    }

    #[test]
    fn positive_vector_decodes_and_reencodes_byte_for_byte() {
        let p = parts();
        let bytes = p.bytes();
        const TAG_HEX: [u8; TAG_LEN] = [
            0x70, 0x71, 0x76, 0x63, 0x73, 0x2f, 0x6d, 0x65, 0x72, 0x67, 0x65, 0x2d, 0x72, 0x65,
            0x73, 0x6f, 0x6c, 0x75, 0x74, 0x69, 0x6f, 0x6e, 0x2f, 0x76, 0x31, 0x00,
        ];
        assert_eq!(TAG.len(), TAG_LEN);
        assert_eq!(&bytes[..TAG_LEN], &TAG_HEX);
        assert_eq!(p.at("ctx.domain"), CTX_DOMAIN_PREFIX);
        assert_eq!(p.at("conflict.alg"), CONFLICT_ALG_PREFIX);
        assert_eq!(p.at("path"), PATH_PREFIX);
        assert_eq!(p.at("mode"), MODE_START);
        assert_eq!(p.at("objectDigest"), OBJECT_DIGEST_PREFIX);
        assert_eq!(bytes.len(), TOTAL_LEN);
        assert_eq!(
            &bytes[CTX_POLICY_EPOCH_START..CTX_POLICY_EPOCH_START + 8],
            &7_u64.to_be_bytes()
        );
        assert_eq!(
            &bytes[CONFLICT_ALG_CONTENT..CONFLICT_ALG_CONTENT + 6],
            b"sha384"
        );
        assert_eq!(
            &bytes[OBJECT_DIGEST_PREFIX..OBJECT_DIGEST_PREFIX + 4],
            &48_u32.to_be_bytes()
        );

        let record = decode_parts(&p).unwrap();
        assert_eq!(record, expected_record());
        assert_eq!(record.encode().unwrap(), bytes);
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
    }

    #[test]
    fn all_modes_roundtrip_in_their_canonical_digest_shape() {
        for (mode, digest) in [
            (MergeMode::AbsentEmpty, &b""[..]),
            (MergeMode::Blob, &[8; SHA384_DIGEST_LEN]),
            (MergeMode::Executable, &[8; SHA384_DIGEST_LEN]),
            (MergeMode::Symlink, &[8; SHA384_DIGEST_LEN]),
            (MergeMode::Gitlink, &[8; SHA384_DIGEST_LEN]),
            (MergeMode::Directory, &[8; SHA384_DIGEST_LEN]),
        ] {
            let p = parts()
                .with("mode", test_u(mode.code()))
                .with("objectDigest", test_b(digest));
            let pins = Expect {
                chosen_mode: mode,
                chosen_object_digest: digest.to_vec(),
                ..expect()
            };
            let record = decode_with(&p.bytes(), &pins).unwrap();
            assert_eq!(record.mode, mode);
            assert_eq!(record.object_digest, digest);
            assert_eq!(record.encode().unwrap(), p.bytes());
        }
    }

    #[test]
    fn composite_header_sha512_conflict_and_maximum_path_roundtrip() {
        let composite = composite_parts();
        let record = decode_parts(&composite).unwrap();
        assert_eq!(record.signed_header.profile, Profile::Default);
        assert_eq!(record.signed_header.key_ids.len(), 2);
        assert_eq!(record.encode().unwrap(), composite.bytes());
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Default)),
            Ok(())
        );

        let wide = parts()
            .with("conflict.alg", test_b(b"sha512"))
            .with("conflict.digest", test_b(&[0x51; SHA512_DIGEST_LEN]));
        let wide_pins = Expect {
            conflict: ObjectId {
                algorithm: HashAlgorithm::Sha512,
                digest: vec![0x51; SHA512_DIGEST_LEN],
            },
            ..expect()
        };
        let record = decode_with(&wide.bytes(), &wide_pins).unwrap();
        assert_eq!(record.conflict.algorithm, HashAlgorithm::Sha512);
        assert_eq!(record.encode().unwrap(), wide.bytes());

        let long_path = max_w3_path();
        assert_eq!(long_path.len(), MAX_PATH_BYTES);
        let long = parts().with("path", test_b(&long_path));
        let long_pins = Expect {
            path: long_path.clone(),
            ..expect()
        };
        let record = decode_with(&long.bytes(), &long_pins).unwrap();
        assert_eq!(record.path, long_path);
        assert_eq!(record.encode().unwrap(), long.bytes());
    }

    #[test]
    fn near_miss_tags_are_unknown_record_at_zero() {
        for tag in [
            &b"pqvcs/merge-resolution/v2\0"[..],
            b"pqvcs/Merge-resolution/v1\0",
            b"pqvcs/merge-resolution/v1x",
            b"pqvcs/merge-resolution/v01",
        ] {
            assert_eq!(tag.len(), TAG.len());
            assert_error(
                &parts().with("tag", tag.to_vec()),
                ErrorLabel::UnknownRecord,
                "tag",
                0,
            );
        }
    }

    #[test]
    fn signed_header_field_negatives_have_exact_positions() {
        let p = parts();
        assert_error(
            &p.with("sh.profile", test_b(b"pqvcs-profile-unknown")),
            ErrorLabel::InvalidValue,
            "sh.profile",
            SH_PROFILE_CONTENT,
        );
        assert_error(
            &p.with("sh.algorithm", test_b(b"ML-DSA-88")),
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            SH_ALGORITHM_CONTENT,
        );
        assert_error(
            &p.with("sh.algorithm", test_b(b"id-MLDSA87-ECDSA-P384-SHA512")),
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            SH_ALGORITHM_CONTENT,
        );
        assert_error(
            &p.with("sh.keyIDs", test_n(2)),
            ErrorLabel::InvalidValue,
            "sh.keyIDs",
            SH_KEY_IDS_PREFIX,
        );
        assert_error(
            &p.with("sh.keyID", test_b(&[0x11; KEY_ID_LEN - 1])),
            ErrorLabel::Malformed,
            "sh.keyID",
            SH_KEY_ID_PREFIX,
        );

        let mut duplicate_keys = test_k(0x21);
        duplicate_keys.extend_from_slice(&test_k(0x21));
        let duplicate = composite_parts().with("sh.keyID", duplicate_keys);
        let second_content = duplicate.at("sh.keyID") + 52 + 4;
        assert_error(
            &duplicate,
            ErrorLabel::InvalidValue,
            "sh.keyID",
            second_content,
        );
    }

    #[test]
    fn ctx_field_negatives_have_exact_positions() {
        let p = parts();
        for (part, prefix, content, field) in [
            (
                "ctx.domain",
                CTX_DOMAIN_PREFIX,
                CTX_DOMAIN_CONTENT,
                "ctx.domain",
            ),
            (
                "ctx.journal",
                CTX_JOURNAL_PREFIX,
                CTX_JOURNAL_CONTENT,
                "ctx.journal",
            ),
            ("ctx.repo", CTX_REPO_PREFIX, CTX_REPO_CONTENT, "ctx.repo"),
            (
                "ctx.targetLog",
                CTX_TARGET_LOG_PREFIX,
                CTX_TARGET_LOG_CONTENT,
                "ctx.targetLog",
            ),
        ] {
            assert_error(
                &p.with(part, test_d(9)),
                ErrorLabel::ScopeMismatch,
                field,
                content,
            );
            assert_error(
                &p.with(part, test_b(&[7; CTX_ID_LEN - 1])),
                ErrorLabel::Malformed,
                field,
                prefix,
            );
        }
        assert_error(
            &p.with("ctx.repo", test_b(&[])),
            ErrorLabel::Malformed,
            "ctx.repo",
            CTX_REPO_PREFIX,
        );
        assert_error(
            &p.with("ctx.policyEpoch", test_u(8)),
            ErrorLabel::ScopeMismatch,
            "ctx.policyEpoch",
            CTX_POLICY_EPOCH_AT,
        );
    }

    #[test]
    fn conflict_negatives_and_stale_resolution_have_exact_positions() {
        let p = parts();
        for algorithm in [&b"sha256"[..], b"SHA384", b"sha384\0"] {
            assert_error(
                &p.with("conflict.alg", test_b(algorithm)),
                ErrorLabel::InvalidValue,
                "conflict.alg",
                CONFLICT_ALG_CONTENT,
            );
        }
        for width in [SHA384_DIGEST_LEN - 1, SHA384_DIGEST_LEN + 1] {
            assert_error(
                &p.with("conflict.digest", test_b(&vec![6; width])),
                ErrorLabel::Malformed,
                "conflict.digest",
                CONFLICT_DIGEST_PREFIX,
            );
        }

        let mut stale_digest = vec![6; SHA384_DIGEST_LEN];
        stale_digest[0] ^= 0x80;
        assert_error(
            &p.with("conflict.digest", test_b(&stale_digest)),
            ErrorLabel::StaleResolution,
            "conflict",
            CONFLICT_ALG_CONTENT,
        );
        let stale_wide = p
            .with("conflict.alg", test_b(b"sha512"))
            .with("conflict.digest", test_b(&[6; SHA512_DIGEST_LEN]));
        assert_error(
            &stale_wide,
            ErrorLabel::StaleResolution,
            "conflict",
            CONFLICT_ALG_CONTENT,
        );
    }

    #[test]
    fn path_negatives_have_exact_positions() {
        let p = parts();
        for path in [
            &b""[..],
            b"/src/a.txt",
            b"src/a.txt/",
            b"src//a.txt",
            b"src/./a.txt",
            b"src/../a.txt",
            b"my file.txt",
            b"line\nbreak",
            b"control/\x01",
            &[0xff][..],
            b"src/a b.txt",
        ] {
            assert_error(
                &p.with("path", test_b(path)),
                ErrorLabel::InvalidValue,
                "path",
                PATH_CONTENT,
            );
        }
        let long_segment = vec![b'a'; crate::path::MAX_PATH_SEGMENT_BYTES + 1];
        assert_error(
            &p.with("path", test_b(&long_segment)),
            ErrorLabel::InvalidValue,
            "path",
            PATH_CONTENT,
        );
        let long_path = vec![b'a'; MAX_PATH_BYTES + 1];
        assert_error(
            &p.with("path", test_b(&long_path)),
            ErrorLabel::Malformed,
            "path",
            PATH_PREFIX,
        );
        assert_error(
            &p.with("path", test_b(b"src/other.txt")),
            ErrorLabel::ScopeMismatch,
            "path",
            PATH_CONTENT,
        );
    }

    #[test]
    fn mode_and_object_digest_negatives_have_exact_positions() {
        let p = parts();
        for mode in [6u64, u64::MAX] {
            assert_error(
                &p.with("mode", test_u(mode)),
                ErrorLabel::InvalidValue,
                "mode",
                MODE_AT,
            );
        }
        assert_error(
            &p.with("mode", test_u(2)),
            ErrorLabel::ScopeMismatch,
            "mode",
            MODE_AT,
        );
        let structural_before_pin = p.with("mode", test_u(2)).with("objectDigest", test_b(&[]));
        assert_error(
            &structural_before_pin,
            ErrorLabel::InvalidValue,
            "objectDigest",
            OBJECT_DIGEST_CONTENT,
        );

        assert_error(
            &p.with("objectDigest", test_b(&[])),
            ErrorLabel::InvalidValue,
            "objectDigest",
            OBJECT_DIGEST_CONTENT,
        );
        let absent_nonempty = p
            .with("mode", test_u(0))
            .with("objectDigest", test_b(&[8; SHA384_DIGEST_LEN]));
        let absent_pins = Expect {
            chosen_mode: MergeMode::AbsentEmpty,
            chosen_object_digest: Vec::new(),
            ..expect()
        };
        assert_eq!(
            decode_with(&absent_nonempty.bytes(), &absent_pins),
            Err(error(
                ErrorLabel::InvalidValue,
                "objectDigest",
                OBJECT_DIGEST_CONTENT,
            ))
        );
        let mut wrong_digest = vec![8; SHA384_DIGEST_LEN];
        wrong_digest[0] ^= 1;
        assert_error(
            &p.with("objectDigest", test_b(&wrong_digest)),
            ErrorLabel::ScopeMismatch,
            "objectDigest",
            OBJECT_DIGEST_CONTENT,
        );
    }

    #[test]
    fn inactive_profile_is_never_admitted() {
        let record = decode_parts(&parts()).unwrap();
        let inactive = ProfileSet::singleton(Profile::Default);
        let refusal = error(
            ErrorLabel::NotEnabled,
            "sh.profile",
            SH_PROFILE_CONTENT_OFFSET,
        );
        assert_eq!(record.admit(&inactive), Err(refusal.clone()));
        assert_eq!(record.admit(&inactive), Err(refusal));
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
    }

    #[test]
    fn encoder_refuses_noncanonical_public_fields() {
        let mut bad_digest = expected_record();
        bad_digest.conflict.digest = vec![6; SHA384_DIGEST_LEN - 1];
        assert_eq!(
            bad_digest.encode(),
            Err(error(
                ErrorLabel::Malformed,
                "conflict.digest",
                CONFLICT_DIGEST_PREFIX,
            ))
        );

        let mut bad_path = expected_record();
        bad_path.path = b"src/./a.txt".to_vec();
        assert_eq!(
            bad_path.encode(),
            Err(error(ErrorLabel::InvalidValue, "path", PATH_CONTENT))
        );
        for path in [b"my file.txt".as_slice(), b"line\nbreak", &[0xff][..]] {
            let mut bad = expected_record();
            bad.path = path.to_vec();
            assert_eq!(
                bad.encode(),
                Err(error(ErrorLabel::InvalidValue, "path", PATH_CONTENT))
            );
        }

        let mut long_path = expected_record();
        long_path.path = vec![b'a'; MAX_PATH_BYTES + 1];
        assert_eq!(
            long_path.encode(),
            Err(error(ErrorLabel::Malformed, "path", PATH_PREFIX))
        );

        let mut bad_shape = expected_record();
        bad_shape.object_digest.clear();
        assert_eq!(
            bad_shape.encode(),
            Err(error(
                ErrorLabel::InvalidValue,
                "objectDigest",
                OBJECT_DIGEST_CONTENT,
            ))
        );

        let mut bad_header = expected_record();
        bad_header.signed_header.key_ids.push([0x12; KEY_ID_LEN]);
        assert_eq!(
            bad_header.encode(),
            Err(error(
                ErrorLabel::InvalidValue,
                "sh.keyIDs",
                SH_KEY_IDS_PREFIX,
            ))
        );

        let mut oversized = expected_record();
        oversized.object_digest = vec![8; MAX_RECORD_BYTES];
        assert_eq!(
            oversized.encode(),
            Err(error(ErrorLabel::Malformed, "record", 0))
        );
    }

    #[test]
    fn trailing_byte_is_refused_at_first_unconsumed_byte() {
        let mut trailing = parts().bytes();
        trailing.push(0);
        assert_eq!(
            decode_with(&trailing, &expect()),
            Err(error(ErrorLabel::TrailingBytes, "trailing", TOTAL_LEN))
        );
    }

    #[test]
    fn an_oversized_record_is_malformed_at_zero() {
        let mut bytes = parts().bytes();
        bytes.resize(MAX_RECORD_BYTES + 1, 0);
        assert_eq!(
            decode_with(&bytes, &expect()),
            Err(error(ErrorLabel::Malformed, "record", 0))
        );
    }

    #[test]
    fn every_truncation_length_has_the_exact_prescribed_error() {
        let p = parts();
        let good = p.bytes();
        for cut in 0..good.len() {
            assert_eq!(
                decode_with(&good[..cut], &expect()),
                Err(expected_truncation_error(&p, cut)),
                "cut {cut}"
            );
        }
    }

    #[test]
    fn huge_counts_and_lengths_are_refused_before_allocation() {
        let mut tiny = Vec::new();
        tiny.extend_from_slice(TAG);
        tiny.extend_from_slice(&test_b(b"pqvcs-profile-strict-v1"));
        tiny.extend_from_slice(&test_b(b"ML-DSA-87"));
        tiny.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            decode_with(&tiny, &expect()),
            Err(error(ErrorLabel::Malformed, "sh.keyIDs", SH_KEY_IDS_PREFIX,))
        );

        let p = parts();
        for (part, at, field) in [
            ("sh.profile", SH_PROFILE_PREFIX, "sh.profile"),
            ("sh.algorithm", SH_ALGORITHM_PREFIX, "sh.algorithm"),
            ("sh.keyID", SH_KEY_ID_PREFIX, "sh.keyID"),
            ("ctx.domain", CTX_DOMAIN_PREFIX, "ctx.domain"),
            ("ctx.journal", CTX_JOURNAL_PREFIX, "ctx.journal"),
            ("ctx.repo", CTX_REPO_PREFIX, "ctx.repo"),
            ("ctx.targetLog", CTX_TARGET_LOG_PREFIX, "ctx.targetLog"),
            ("conflict.alg", CONFLICT_ALG_PREFIX, "conflict.alg"),
            ("conflict.digest", CONFLICT_DIGEST_PREFIX, "conflict.digest"),
            ("path", PATH_PREFIX, "path"),
            ("objectDigest", OBJECT_DIGEST_PREFIX, "objectDigest"),
        ] {
            let mut huge_length = p.bytes();
            write_u32(&mut huge_length, at, u32::MAX);
            assert_eq!(
                decode_with(&huge_length, &expect()),
                Err(error(ErrorLabel::Malformed, field, at)),
                "part {part}"
            );
        }
    }

    #[test]
    fn refusals_are_deterministic_and_do_not_change_inputs_or_records() {
        let good = parts().bytes();
        let expect = expect();
        let good_before = good.clone();
        let expect_before = expect.clone();
        assert_eq!(decode_with(&good, &expect), decode_with(&good, &expect));
        assert_eq!(good, good_before);
        assert_eq!(expect, expect_before);

        let bad = parts().with("mode", test_u(6)).bytes();
        let bad_before = bad.clone();
        let first = decode_with(&bad, &expect).unwrap_err();
        let second = decode_with(&bad, &expect).unwrap_err();
        assert_eq!(first, second);
        assert_eq!(bad, bad_before);
        assert_eq!(expect, expect_before);

        let record = expected_record();
        let record_before = record.clone();
        let inactive = ProfileSet::singleton(Profile::Default);
        let first_refusal = record.admit(&inactive).unwrap_err();
        let second_refusal = record.admit(&inactive).unwrap_err();
        assert_eq!(first_refusal, second_refusal);
        assert_eq!(record, record_before);
    }

    #[test]
    fn wire_errors_map_to_the_nearest_domain_refusal() {
        for (field, reason) in [
            ("ctx.domain", RefusalReason::AuthorityDomainMismatch),
            ("ctx.repo", RefusalReason::RepoLogMismatch),
            ("ctx.journal", RefusalReason::LogIdMismatch),
            ("ctx.targetLog", RefusalReason::LogIdMismatch),
            ("ctx.policyEpoch", RefusalReason::AuthorityEraMismatch),
            ("path", RefusalReason::MalformedInput),
        ] {
            assert_eq!(
                DomainError::from(error(ErrorLabel::ScopeMismatch, field, 0)),
                DomainError::refused(reason)
            );
        }
        for label in [
            ErrorLabel::UnknownRecord,
            ErrorLabel::Truncated,
            ErrorLabel::TrailingBytes,
            ErrorLabel::Malformed,
            ErrorLabel::InvalidValue,
            ErrorLabel::StaleResolution,
        ] {
            assert_eq!(
                DomainError::from(error(label, "conflict", 0)),
                DomainError::refused(RefusalReason::MalformedInput)
            );
        }
        assert_eq!(
            DomainError::from(error(ErrorLabel::NotEnabled, "sh.profile", 30)),
            DomainError::refused(RefusalReason::CapabilityUnavailable)
        );
    }
}
