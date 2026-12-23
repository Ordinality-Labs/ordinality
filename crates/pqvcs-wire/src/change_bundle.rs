//! Draft canonical binary container for self-contained signed `.ordb` change
//! bundles (`pqvcs/change-bundle/v1`).
//!
//! **Draft format notice:** This wire format is a draft in the early developer
//! preview and is not frozen. No forward or backward compatibility is promised
//! across preview releases.
//!
//! Framing uses Ordinality's big-endian length-prefixed encoding:
//! - Domain tag bytes followed by a single NUL byte (`pqvcs/change-bundle/v1\0`)
//! - `N`: 4-byte big-endian `u32` length or list count
//! - `U`: 8-byte big-endian `u64`
//! - `B(x)`: `N(len(x)) || x`
//! - `list<T>`: `N(count) || T_0 || ... || T_{count-1}`
//!
//! Field order:
//! 1. `TAG` (`pqvcs/change-bundle/v1\0`)
//! 2. `profile`: `B(profile_id)` (`pqvcs-profile-default-v1` or `pqvcs-profile-strict-v1`)
//! 3. `hash_alg`: `B(hash_alg_name)` (`sha384` or `sha512`)
//! 4. `source_repository`: `D` (16-byte repository ID)
//! 5. `requested_revisions`: `list<ID>` (`B(alg) || B(digest)`), non-empty
//! 6. `objects`: `list<BundleObject>` where each entry is
//!    `B(alg) || B(digest) || U(compression) || U(uncompressed_len) || B(payload)`
//!    with `compression` in `{0 (raw), 1 (lz4 block)}`
//! 7. `signers`: `list<BundleSigner>` where each entry is `K(key_id) || B(public_key_file)`
//! 8. `delegations`: `list<BundleDelegation>` where each entry is `D(run_id) || B(stored_record)`
//! 9. `operations`: `list<B(stored_record)>`
//! 10. `transport_digest`: `K(SHA-384(bytes[0..transport_digest_offset]))`
//!
//! The trailing SHA-384 digest provides transport integrity only and is not a
//! cryptographic trust anchor; semantic verification of object hashes,
//! post-quantum signatures, and agent delegations runs after decoding.

use std::collections::HashSet;
use std::fmt;

use aws_lc_rs::digest;

use crate::config::Profile;
use crate::wire::{profile_from_id, profile_id, Reader, WireError, WireErrorKind};

/// Draft domain tag for `.ordb` change bundles (including trailing NUL).
pub const TAG: &[u8] = b"pqvcs/change-bundle/v1\0";

/// File extension for signed change bundles.
pub const FILE_EXTENSION: &str = ".ordb";

/// Raw uncompressed object payload compression code.
pub const COMP_RAW: u64 = 0;

/// LZ4 block-compressed object payload compression code.
pub const COMP_LZ4: u64 = 1;

/// Default maximum encoded bundle size (256 MiB).
pub const DEFAULT_MAX_BUNDLE_BYTES: usize = 256 * 1024 * 1024;

/// Default maximum number of content-addressed objects in one bundle.
pub const DEFAULT_MAX_OBJECTS: usize = 65_536;

/// Default maximum uncompressed size of a single object (16 MiB).
pub const DEFAULT_MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum total uncompressed bytes across all objects in one bundle (512 MiB).
pub const DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES: usize = 512 * 1024 * 1024;

/// Default maximum allowed LZ4 decompression expansion ratio (`uncompressed / compressed`).
pub const DEFAULT_MAX_DECOMPRESSION_RATIO: usize = 256;

/// Default maximum number of signer public key files in one bundle.
pub const DEFAULT_MAX_SIGNERS: usize = 1_024;

/// Default maximum number of agent delegation records in one bundle.
pub const DEFAULT_MAX_DELEGATIONS: usize = 1_024;

/// Default maximum number of signed operation records in one bundle.
pub const DEFAULT_MAX_OPERATIONS: usize = 65_536;

/// Default maximum number of requested tip revisions in one bundle.
pub const DEFAULT_MAX_REQUESTED_REVISIONS: usize = 4_096;

/// Default maximum byte length of a single signer public key file (16 KiB).
pub const DEFAULT_MAX_SIGNER_FILE_BYTES: usize = 16 * 1024;

/// Default maximum byte length of a single delegation or operation record (64 KiB).
pub const DEFAULT_MAX_RECORD_BYTES: usize = 64 * 1024;

/// Bounded resource ceilings enforced before allocating buffers during `.ordb` decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeBundleBudget {
    /// Maximum total encoded `.ordb` bundle size in bytes.
    pub max_bytes: usize,
    /// Maximum number of requested tip revisions.
    pub max_requested_revisions: usize,
    /// Maximum number of content-addressed objects.
    pub max_objects: usize,
    /// Maximum uncompressed size of any single object in bytes.
    pub max_object_bytes: usize,
    /// Maximum sum of uncompressed object sizes across the bundle in bytes.
    pub max_total_uncompressed_bytes: usize,
    /// Maximum allowed LZ4 expansion ratio (`uncompressed_len / compressed_len`).
    pub max_decompression_ratio: usize,
    /// Maximum number of signer public key files.
    pub max_signers: usize,
    /// Maximum number of agent delegation records.
    pub max_delegations: usize,
    /// Maximum number of signed local operation records.
    pub max_operations: usize,
    /// Maximum byte length of a single signer public key file.
    pub max_signer_file_bytes: usize,
    /// Maximum byte length of a single delegation or operation stored record.
    pub max_record_bytes: usize,
}

impl Default for ChangeBundleBudget {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BUNDLE_BYTES,
            max_requested_revisions: DEFAULT_MAX_REQUESTED_REVISIONS,
            max_objects: DEFAULT_MAX_OBJECTS,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            max_total_uncompressed_bytes: DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
            max_decompression_ratio: DEFAULT_MAX_DECOMPRESSION_RATIO,
            max_signers: DEFAULT_MAX_SIGNERS,
            max_delegations: DEFAULT_MAX_DELEGATIONS,
            max_operations: DEFAULT_MAX_OPERATIONS,
            max_signer_file_bytes: DEFAULT_MAX_SIGNER_FILE_BYTES,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
        }
    }
}

/// Content-addressed object identifier as carried on the wire (`alg` + `digest`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BundleObjectId {
    /// Canonical hash algorithm name (for example `b"sha384"` or `b"sha512"`).
    pub alg: Vec<u8>,
    /// Raw hash digest bytes (48 bytes for SHA-384, 64 bytes for SHA-512).
    pub digest: Vec<u8>,
}

/// One uncompressed content-addressed object carried in a change bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleObject {
    /// Declared content-addressed object identifier.
    pub id: BundleObjectId,
    /// Canonical uncompressed object bytes.
    pub bytes: Vec<u8>,
}

/// One signer public key file (`pqvcs/publickey/v1`) carried in a change bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleSigner {
    /// 48-byte `Key_ID`.
    pub key_id: [u8; 48],
    /// Raw canonical `pqvcs/publickey/v1` bytes.
    pub public_key_file: Vec<u8>,
}

/// One agent run delegation (`pqvcs/storedrecord/v1`) carried in a change bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleDelegation {
    /// 16-byte agent `Run_ID`.
    pub run_id: [u8; 16],
    /// Raw canonical `pqvcs/storedrecord/v1` bytes wrapping `SignedRecord<DelegationRecord>`.
    pub stored_record: Vec<u8>,
}

/// Decoded contents of a draft `pqvcs/change-bundle/v1` `.ordb` container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeBundle {
    /// Cryptographic profile declared by the exporting repository.
    pub profile: Profile,
    /// Canonical hash algorithm name (`b"sha384"` or `b"sha512"`).
    pub hash_alg: Vec<u8>,
    /// 16-byte repository ID of the exporting repository.
    pub source_repository: [u8; 16],
    /// Requested tip revision `Object_ID`s exported by the user (non-empty).
    pub requested_revisions: Vec<BundleObjectId>,
    /// Full ancestor closure objects (uncompressed canonical bytes).
    pub objects: Vec<BundleObject>,
    /// Referenced `pqvcs/publickey/v1` signer files.
    pub signers: Vec<BundleSigner>,
    /// Referenced `.ord/runs/<run>/delegation` stored records.
    pub delegations: Vec<BundleDelegation>,
    /// Creating `SignedRecord<LocalOperationRecord>` chains as `pqvcs/storedrecord/v1` bytes.
    pub operations: Vec<Vec<u8>>,
}

/// Metadata returned by [`decode_change_bundle`] alongside the decoded bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedChangeBundle {
    /// Decoded bundle payload.
    pub bundle: ChangeBundle,
    /// Total encoded `.ordb` byte length.
    pub byte_len: u64,
    /// Verified SHA-384 transport integrity digest over the bundle body.
    pub transport_digest: [u8; 48],
    /// Number of object payloads that were stored LZ4-compressed on the wire.
    pub compressed_objects: usize,
}

/// Encoding options for [`encode_change_bundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeOptions {
    /// Whether to attempt `lz4_flex` compression on object payloads when it reduces size.
    pub compress_objects: bool,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self {
            compress_objects: true,
        }
    }
}

/// Errors produced while encoding or decoding a `.ordb` change bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeBundleError {
    /// Canonical wire framing failed.
    Wire(WireError),
    /// A configured byte, count, or decompression-ratio limit was exceeded.
    ResourceLimit {
        /// Name of the bounded resource.
        resource: &'static str,
        /// Configured ceiling.
        limit: u64,
        /// Observed value that exceeded `limit`.
        observed: u64,
    },
    /// The trailing SHA-384 transport integrity digest did not match the bundle bytes.
    TransportDigestMismatch,
    /// An LZ4-compressed object payload failed decompression or length verification.
    DecompressionFailed {
        /// Zero-based index of the object in the bundle.
        index: usize,
    },
    /// Two object entries declared the same `(alg, digest)`.
    DuplicateObject {
        /// Zero-based index of the duplicate object.
        index: usize,
    },
    /// Two signer entries declared the same `Key_ID`.
    DuplicateSigner {
        /// Zero-based index of the duplicate signer.
        index: usize,
    },
    /// Two delegation entries declared the same `Run_ID`.
    DuplicateDelegation {
        /// Zero-based index of the duplicate delegation.
        index: usize,
    },
    /// `requested_revisions` was empty.
    EmptyRequestedRevisions,
    /// An unsupported hash algorithm or invalid digest length was declared.
    InvalidHashAlgorithm,
    /// An item length could not fit in the wire `u32` prefix.
    LengthOverflow {
        /// Field whose length overflowed `u32`.
        field: &'static str,
    },
}

impl fmt::Display for ChangeBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(err) => write!(f, "wire framing error: {err}"),
            Self::ResourceLimit {
                resource,
                limit,
                observed,
            } => write!(
                f,
                "bundle resource limit exceeded for {resource}: {observed} > {limit}"
            ),
            Self::TransportDigestMismatch => {
                write!(f, "bundle SHA-384 transport integrity digest mismatch")
            }
            Self::DecompressionFailed { index } => {
                write!(f, "failed to decompress bundle object at index {index}")
            }
            Self::DuplicateObject { index } => {
                write!(f, "duplicate object identifier in bundle at index {index}")
            }
            Self::DuplicateSigner { index } => {
                write!(f, "duplicate signer Key_ID in bundle at index {index}")
            }
            Self::DuplicateDelegation { index } => {
                write!(f, "duplicate delegation Run_ID in bundle at index {index}")
            }
            Self::EmptyRequestedRevisions => {
                write!(
                    f,
                    "change bundle must include at least one requested revision"
                )
            }
            Self::InvalidHashAlgorithm => {
                write!(
                    f,
                    "unsupported hash algorithm or invalid digest length in bundle"
                )
            }
            Self::LengthOverflow { field } => {
                write!(f, "bundle field {field} exceeds 32-bit length limit")
            }
        }
    }
}

impl std::error::Error for ChangeBundleError {}

impl From<WireError> for ChangeBundleError {
    fn from(value: WireError) -> Self {
        Self::Wire(value)
    }
}

fn expected_digest_len(alg: &[u8]) -> Option<usize> {
    if alg == b"sha384" {
        Some(48)
    } else if alg == b"sha512" {
        Some(64)
    } else {
        None
    }
}

fn push_u32(out: &mut Vec<u8>, value: usize, field: &'static str) -> Result<(), ChangeBundleError> {
    let n = u32::try_from(value).map_err(|_| ChangeBundleError::LengthOverflow { field })?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_bytes(
    out: &mut Vec<u8>,
    bytes: &[u8],
    field: &'static str,
) -> Result<(), ChangeBundleError> {
    push_u32(out, bytes.len(), field)?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn push_object_id(out: &mut Vec<u8>, id: &BundleObjectId) -> Result<(), ChangeBundleError> {
    let Some(expected) = expected_digest_len(&id.alg) else {
        return Err(ChangeBundleError::InvalidHashAlgorithm);
    };
    if id.digest.len() != expected {
        return Err(ChangeBundleError::InvalidHashAlgorithm);
    }
    push_bytes(out, &id.alg, "object_id.alg")?;
    push_bytes(out, &id.digest, "object_id.digest")?;
    Ok(())
}

fn check_limit(
    resource: &'static str,
    observed: usize,
    limit: usize,
) -> Result<(), ChangeBundleError> {
    if observed > limit {
        return Err(ChangeBundleError::ResourceLimit {
            resource,
            limit: u64::try_from(limit).unwrap_or(u64::MAX),
            observed: u64::try_from(observed).unwrap_or(u64::MAX),
        });
    }
    Ok(())
}

/// Encodes `bundle` into the draft `pqvcs/change-bundle/v1` canonical binary
/// container and returns `(encoded_bytes, transport_digest)`.
pub fn encode_change_bundle(
    bundle: &ChangeBundle,
    options: EncodeOptions,
) -> Result<(Vec<u8>, [u8; 48]), ChangeBundleError> {
    if bundle.requested_revisions.is_empty() {
        return Err(ChangeBundleError::EmptyRequestedRevisions);
    }
    if expected_digest_len(&bundle.hash_alg).is_none() {
        return Err(ChangeBundleError::InvalidHashAlgorithm);
    }

    let mut out = Vec::new();
    out.extend_from_slice(TAG);
    push_bytes(&mut out, profile_id(bundle.profile), "profile")?;
    push_bytes(&mut out, &bundle.hash_alg, "hash_alg")?;
    push_bytes(&mut out, &bundle.source_repository, "source_repository")?;

    push_u32(
        &mut out,
        bundle.requested_revisions.len(),
        "requested_revisions",
    )?;
    for id in &bundle.requested_revisions {
        push_object_id(&mut out, id)?;
    }

    let mut seen_objects = HashSet::with_capacity(bundle.objects.len());
    push_u32(&mut out, bundle.objects.len(), "objects")?;
    for (index, obj) in bundle.objects.iter().enumerate() {
        if !seen_objects.insert((&obj.id.alg, &obj.id.digest)) {
            return Err(ChangeBundleError::DuplicateObject { index });
        }
        push_object_id(&mut out, &obj.id)?;
        let uncompressed_len =
            u64::try_from(obj.bytes.len()).map_err(|_| ChangeBundleError::LengthOverflow {
                field: "object.uncompressed_len",
            })?;
        let (comp, payload) = if options.compress_objects && !obj.bytes.is_empty() {
            let compressed = lz4_flex::block::compress(&obj.bytes);
            if compressed.len() < obj.bytes.len()
                && !compressed.is_empty()
                && obj.bytes.len()
                    <= compressed
                        .len()
                        .saturating_mul(DEFAULT_MAX_DECOMPRESSION_RATIO)
            {
                (COMP_LZ4, compressed)
            } else {
                (COMP_RAW, obj.bytes.clone())
            }
        } else {
            (COMP_RAW, obj.bytes.clone())
        };
        push_u64(&mut out, comp);
        push_u64(&mut out, uncompressed_len);
        push_bytes(&mut out, &payload, "object.payload")?;
    }

    let mut seen_signers = HashSet::with_capacity(bundle.signers.len());
    push_u32(&mut out, bundle.signers.len(), "signers")?;
    for (index, signer) in bundle.signers.iter().enumerate() {
        if !seen_signers.insert(signer.key_id) {
            return Err(ChangeBundleError::DuplicateSigner { index });
        }
        push_bytes(&mut out, &signer.key_id, "signer.key_id")?;
        push_bytes(&mut out, &signer.public_key_file, "signer.public_key_file")?;
    }

    let mut seen_delegations = HashSet::with_capacity(bundle.delegations.len());
    push_u32(&mut out, bundle.delegations.len(), "delegations")?;
    for (index, delegation) in bundle.delegations.iter().enumerate() {
        if !seen_delegations.insert(delegation.run_id) {
            return Err(ChangeBundleError::DuplicateDelegation { index });
        }
        push_bytes(&mut out, &delegation.run_id, "delegation.run_id")?;
        push_bytes(
            &mut out,
            &delegation.stored_record,
            "delegation.stored_record",
        )?;
    }

    push_u32(&mut out, bundle.operations.len(), "operations")?;
    for op in &bundle.operations {
        push_bytes(&mut out, op, "operation")?;
    }

    let computed = digest::digest(&digest::SHA384, &out);
    let mut transport_digest = [0u8; 48];
    transport_digest.copy_from_slice(computed.as_ref());
    push_bytes(&mut out, &transport_digest, "transport_digest")?;

    Ok((out, transport_digest))
}

fn read_object_id(r: &mut Reader<'_>) -> Result<BundleObjectId, ChangeBundleError> {
    let alg = r.b("object_id.alg")?;
    let Some(expected) = expected_digest_len(alg) else {
        return Err(ChangeBundleError::InvalidHashAlgorithm);
    };
    let digest = r.b("object_id.digest")?;
    if digest.len() != expected {
        return Err(ChangeBundleError::InvalidHashAlgorithm);
    }
    Ok(BundleObjectId {
        alg: alg.to_vec(),
        digest: digest.to_vec(),
    })
}

/// Decodes and validates framing, resource budgets, decompression bounds, and
/// the SHA-384 transport integrity digest of a draft `pqvcs/change-bundle/v1`
/// `.ordb` byte slice.
pub fn decode_change_bundle(
    bytes: &[u8],
    budget: ChangeBundleBudget,
) -> Result<DecodedChangeBundle, ChangeBundleError> {
    check_limit("bundle_bytes", bytes.len(), budget.max_bytes)?;

    // Verify trailing SHA-384 transport digest before allocating any section buffers.
    // The trailer is `N(48) || [u8; 48]` = 52 bytes.
    const TRAILER_LEN: usize = 52;
    if bytes.len() < TAG.len().saturating_add(TRAILER_LEN) {
        return Err(WireError {
            kind: WireErrorKind::Truncated,
            offset: bytes.len(),
            field: "transport_digest",
        }
        .into());
    }
    let body_end = bytes.len().saturating_sub(TRAILER_LEN);
    let Some(body) = bytes.get(..body_end) else {
        return Err(WireError {
            kind: WireErrorKind::Truncated,
            offset: bytes.len(),
            field: "transport_digest",
        }
        .into());
    };
    let Some(trailer) = bytes.get(body_end..) else {
        return Err(WireError {
            kind: WireErrorKind::Truncated,
            offset: bytes.len(),
            field: "transport_digest",
        }
        .into());
    };
    let mut trailer_reader = Reader::nested(trailer, body_end);
    let declared_digest = trailer_reader.k("transport_digest")?;
    trailer_reader.finish()?;
    let actual_digest = digest::digest(&digest::SHA384, body);
    if actual_digest.as_ref() != declared_digest.as_slice() {
        return Err(ChangeBundleError::TransportDigestMismatch);
    }

    let mut r = Reader::new(bytes);
    r.tag(TAG)?;

    let profile_bytes = r.b("profile")?;
    let Some(profile) = profile_from_id(profile_bytes) else {
        return Err(r.bad(WireErrorKind::InvalidValue, "profile").into());
    };

    let hash_alg = r.b("hash_alg")?.to_vec();
    if expected_digest_len(&hash_alg).is_none() {
        return Err(ChangeBundleError::InvalidHashAlgorithm);
    }

    let source_repository = r.d("source_repository")?;

    // Minimum encoded ID is B("sha384") (10) + B(48 bytes) (52) = 62 bytes.
    const MIN_ID_BYTES: usize = 62;
    let req_count = r.count(MIN_ID_BYTES, "requested_revisions")?;
    if req_count == 0 {
        return Err(ChangeBundleError::EmptyRequestedRevisions);
    }
    check_limit(
        "requested_revisions",
        req_count,
        budget.max_requested_revisions,
    )?;
    let mut requested_revisions = Vec::with_capacity(req_count);
    for _ in 0..req_count {
        requested_revisions.push(read_object_id(&mut r)?);
    }

    // Minimum encoded object is ID (62) + U (8) + U (8) + B("") (4) = 82 bytes.
    const MIN_OBJECT_BYTES: usize = 82;
    let obj_count = r.count(MIN_OBJECT_BYTES, "objects")?;
    check_limit("objects", obj_count, budget.max_objects)?;
    let mut objects = Vec::with_capacity(obj_count);
    let mut seen_objects = HashSet::with_capacity(obj_count);
    let mut total_uncompressed: usize = 0;
    let mut compressed_objects: usize = 0;

    for index in 0..obj_count {
        let id = read_object_id(&mut r)?;
        if !seen_objects.insert((id.alg.clone(), id.digest.clone())) {
            return Err(ChangeBundleError::DuplicateObject { index });
        }
        let compression = r.u("object.compression")?;
        let uncompressed_u64 = r.u("object.uncompressed_len")?;
        let uncompressed_len =
            usize::try_from(uncompressed_u64).map_err(|_| ChangeBundleError::ResourceLimit {
                resource: "object_bytes",
                limit: u64::try_from(budget.max_object_bytes).unwrap_or(u64::MAX),
                observed: uncompressed_u64,
            })?;
        check_limit("object_bytes", uncompressed_len, budget.max_object_bytes)?;
        total_uncompressed = total_uncompressed.checked_add(uncompressed_len).ok_or(
            ChangeBundleError::ResourceLimit {
                resource: "total_uncompressed_bytes",
                limit: u64::try_from(budget.max_total_uncompressed_bytes).unwrap_or(u64::MAX),
                observed: u64::MAX,
            },
        )?;
        check_limit(
            "total_uncompressed_bytes",
            total_uncompressed,
            budget.max_total_uncompressed_bytes,
        )?;

        let payload = r.b("object.payload")?;
        let raw = match compression {
            COMP_RAW => {
                if payload.len() != uncompressed_len {
                    return Err(r.bad(WireErrorKind::Malformed, "object.payload").into());
                }
                payload.to_vec()
            }
            COMP_LZ4 => {
                if uncompressed_len == 0 {
                    if !payload.is_empty() {
                        return Err(ChangeBundleError::DecompressionFailed { index });
                    }
                    Vec::new()
                } else {
                    if payload.is_empty() {
                        return Err(ChangeBundleError::DecompressionFailed { index });
                    }
                    let max_expanded = payload.len().saturating_mul(budget.max_decompression_ratio);
                    if uncompressed_len > max_expanded {
                        return Err(ChangeBundleError::ResourceLimit {
                            resource: "decompression_ratio",
                            limit: u64::try_from(budget.max_decompression_ratio)
                                .unwrap_or(u64::MAX),
                            observed: u64::try_from(uncompressed_len.div_ceil(payload.len()))
                                .unwrap_or(u64::MAX),
                        });
                    }
                    let decompressed = lz4_flex::block::decompress(payload, uncompressed_len)
                        .map_err(|_| ChangeBundleError::DecompressionFailed { index })?;
                    if decompressed.len() != uncompressed_len {
                        return Err(ChangeBundleError::DecompressionFailed { index });
                    }
                    compressed_objects = compressed_objects.saturating_add(1);
                    decompressed
                }
            }
            _ => {
                return Err(r
                    .bad(WireErrorKind::InvalidValue, "object.compression")
                    .into());
            }
        };
        objects.push(BundleObject { id, bytes: raw });
    }

    // Minimum encoded signer is K (52) + B("") (4) = 56 bytes.
    const MIN_SIGNER_BYTES: usize = 56;
    let signer_count = r.count(MIN_SIGNER_BYTES, "signers")?;
    check_limit("signers", signer_count, budget.max_signers)?;
    let mut signers = Vec::with_capacity(signer_count);
    let mut seen_signers = HashSet::with_capacity(signer_count);
    for index in 0..signer_count {
        let key_id = r.k("signer.key_id")?;
        if !seen_signers.insert(key_id) {
            return Err(ChangeBundleError::DuplicateSigner { index });
        }
        let pk_bytes = r.b("signer.public_key_file")?;
        check_limit(
            "signer_file_bytes",
            pk_bytes.len(),
            budget.max_signer_file_bytes,
        )?;
        signers.push(BundleSigner {
            key_id,
            public_key_file: pk_bytes.to_vec(),
        });
    }

    // Minimum encoded delegation is D (20) + B("") (4) = 24 bytes.
    const MIN_DELEGATION_BYTES: usize = 24;
    let delegation_count = r.count(MIN_DELEGATION_BYTES, "delegations")?;
    check_limit("delegations", delegation_count, budget.max_delegations)?;
    let mut delegations = Vec::with_capacity(delegation_count);
    let mut seen_delegations = HashSet::with_capacity(delegation_count);
    for index in 0..delegation_count {
        let run_id = r.d("delegation.run_id")?;
        if !seen_delegations.insert(run_id) {
            return Err(ChangeBundleError::DuplicateDelegation { index });
        }
        let record_bytes = r.b("delegation.stored_record")?;
        check_limit(
            "delegation_record_bytes",
            record_bytes.len(),
            budget.max_record_bytes,
        )?;
        delegations.push(BundleDelegation {
            run_id,
            stored_record: record_bytes.to_vec(),
        });
    }

    let op_count = r.count(4, "operations")?;
    check_limit("operations", op_count, budget.max_operations)?;
    let mut operations = Vec::with_capacity(op_count);
    for _ in 0..op_count {
        let op_bytes = r.b("operation")?;
        check_limit(
            "operation_record_bytes",
            op_bytes.len(),
            budget.max_record_bytes,
        )?;
        operations.push(op_bytes.to_vec());
    }

    let transport_digest = r.k("transport_digest")?;
    r.finish()?;

    Ok(DecodedChangeBundle {
        bundle: ChangeBundle {
            profile,
            hash_alg,
            source_repository,
            requested_revisions,
            objects,
            signers,
            delegations,
            operations,
        },
        byte_len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        transport_digest,
        compressed_objects,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_id(seed: u8) -> BundleObjectId {
        BundleObjectId {
            alg: b"sha384".to_vec(),
            digest: vec![seed; 48],
        }
    }

    fn sample_bundle() -> ChangeBundle {
        ChangeBundle {
            profile: Profile::Default,
            hash_alg: b"sha384".to_vec(),
            source_repository: [7u8; 16],
            requested_revisions: vec![sample_id(1)],
            objects: vec![
                BundleObject {
                    id: sample_id(1),
                    bytes: b"small".to_vec(),
                },
                BundleObject {
                    id: sample_id(2),
                    bytes: vec![b'A'; 4096],
                },
            ],
            signers: vec![BundleSigner {
                key_id: [9u8; 48],
                public_key_file: b"fake-pk-bytes".to_vec(),
            }],
            delegations: vec![BundleDelegation {
                run_id: [3u8; 16],
                stored_record: b"fake-delegation".to_vec(),
            }],
            operations: vec![b"fake-op-1".to_vec(), b"fake-op-2".to_vec()],
        }
    }

    #[test]
    fn round_trips_with_lz4_and_raw() {
        let bundle = sample_bundle();
        let (encoded, digest) = encode_change_bundle(&bundle, EncodeOptions::default()).unwrap();
        let decoded = decode_change_bundle(&encoded, ChangeBundleBudget::default()).unwrap();
        assert_eq!(decoded.bundle, bundle);
        assert_eq!(decoded.transport_digest, digest);
        assert_eq!(decoded.compressed_objects, 1);

        let (raw_encoded, raw_digest) = encode_change_bundle(
            &bundle,
            EncodeOptions {
                compress_objects: false,
            },
        )
        .unwrap();
        assert!(encoded.len() < raw_encoded.len());
        let raw_decoded =
            decode_change_bundle(&raw_encoded, ChangeBundleBudget::default()).unwrap();
        assert_eq!(raw_decoded.bundle, bundle);
        assert_eq!(raw_decoded.transport_digest, raw_digest);
        assert_eq!(raw_decoded.compressed_objects, 0);
    }

    #[test]
    fn rejects_tampered_transport_digest() {
        let (mut encoded, _) =
            encode_change_bundle(&sample_bundle(), EncodeOptions::default()).unwrap();
        encoded[TAG.len()] ^= 0x01;
        assert_eq!(
            decode_change_bundle(&encoded, ChangeBundleBudget::default()),
            Err(ChangeBundleError::TransportDigestMismatch)
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        let (mut encoded, _) =
            encode_change_bundle(&sample_bundle(), EncodeOptions::default()).unwrap();
        encoded.push(0x00);
        // Trailing byte shifts the trailer window, so digest or wire check fails.
        assert!(decode_change_bundle(&encoded, ChangeBundleBudget::default()).is_err());
    }

    #[test]
    fn enforces_resource_and_decompression_ratio_limits() {
        let bundle = sample_bundle();
        let (encoded, _) = encode_change_bundle(&bundle, EncodeOptions::default()).unwrap();

        let tight_objects = ChangeBundleBudget {
            max_objects: 1,
            ..ChangeBundleBudget::default()
        };
        assert!(matches!(
            decode_change_bundle(&encoded, tight_objects),
            Err(ChangeBundleError::ResourceLimit {
                resource: "objects",
                ..
            })
        ));

        let tight_ratio = ChangeBundleBudget {
            max_decompression_ratio: 2,
            ..ChangeBundleBudget::default()
        };
        assert!(matches!(
            decode_change_bundle(&encoded, tight_ratio),
            Err(ChangeBundleError::ResourceLimit {
                resource: "decompression_ratio",
                ..
            })
        ));
    }

    #[test]
    fn rejects_empty_requested_revisions_and_duplicates() {
        let mut empty = sample_bundle();
        empty.requested_revisions.clear();
        assert_eq!(
            encode_change_bundle(&empty, EncodeOptions::default()),
            Err(ChangeBundleError::EmptyRequestedRevisions)
        );

        let mut dup = sample_bundle();
        dup.objects.push(dup.objects[0].clone());
        assert_eq!(
            encode_change_bundle(&dup, EncodeOptions::default()),
            Err(ChangeBundleError::DuplicateObject { index: 2 })
        );
    }
}
