//! `merge-record/v1` wire records (approved wire table 1.22).
//!
//! A merge record is the inline content of an `envelope/v2` `mergeRecord`
//! field after a successful merge. Its complete payload is
//!
//! ```text
//! tag(pqvcs/merge-record/v1) || B(engineID) || N(engineVersion) || repo
//! || B(actualHead) || B(source) || L(B(Entry_ID))
//! || B(policyID) || L(ID(merge-resolution)) || ID(resultTree)
//! ```
//!
//! `N` is a big-endian `u32`, `B(x)` is `N(len)||x`, `repo` is exactly 16 raw
//! bytes with no length prefix, and `ID` is
//! `B("sha384"|"sha512")||B(digest)` with a 48-byte digest for SHA-384 or a
//! 64-byte digest for SHA-512. Lists are sorted by their encoded bytes and
//! contain no duplicates.
//!
//! The pure codec does not scan log state, recompute merges, load policy or
//! resolve merge-resolution objects. [`Expect`] therefore pins the repository,
//! the actual prior head and the verifier's independently recomputed canonical
//! base list. A wrong repository is `ScopeMismatch`; a wrong head or base list
//! is `BaseOrdering`. The base comparison is semantic, so canonical list
//! ordering is validated before a deferred recomputation mismatch is reported.
//! An empty base list is structurally admissible here; whether the named
//! policy permits that genesis-merge shape is a verifier/policy check. The
//! FD-08 content-reference alternative is a different version, not another
//! encoding accepted by this decoder.
//!
//! This module is self-contained. It is only the canonical byte boundary and
//! the profile/status admission gate; merge execution, object availability and
//! resolution freshness are verified outside this codec.

#![warn(missing_docs)]

use std::cmp::Ordering;
use std::fmt;

use crate::config::ProfileSet;
use crate::error::{DomainError, RefusalReason};

/// Exact record tag, including its terminal NUL (22 bytes).
pub const TAG: &[u8] = b"pqvcs/merge-record/v1\0";
/// Width of the raw repository identifier.
pub const REPO_ID_LEN: usize = 16;
/// Digest width for SHA-384 object IDs.
pub const SHA384_DIGEST_LEN: usize = 48;
/// Digest width for SHA-512 object IDs.
pub const SHA512_DIGEST_LEN: usize = 64;

const MIN_B_ITEM_LEN: usize = 4;
const MIN_ID_ITEM_LEN: usize = 62;

/// Refusal labels used by this wire format, from table section 3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorLabel {
    /// The tag is not exactly `pqvcs/merge-record/v1\0`.
    UnknownRecord,
    /// The record's capability, era, carrier, purpose or profile is not enabled.
    NotEnabled,
    /// Input ends inside a fixed-width scalar or length prefix.
    Truncated,
    /// Bytes remain after the final field.
    TrailingBytes,
    /// A length or count exceeds the remaining input or a stated fixed width.
    Malformed,
    /// A value is outside its closed set, range or canonical form.
    InvalidValue,
    /// The repository differs from the verifier's pin.
    ScopeMismatch,
    /// The actual head or base list does not match the recomputed predecessor shape.
    BaseOrdering,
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
            Self::BaseOrdering => "ERR_WIRE_BASE_ORDERING",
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
                "repo" => RefusalReason::RepoLogMismatch,
                _ => RefusalReason::MalformedInput,
            },
            ErrorLabel::UnknownRecord
            | ErrorLabel::Truncated
            | ErrorLabel::TrailingBytes
            | ErrorLabel::Malformed
            | ErrorLabel::InvalidValue
            | ErrorLabel::BaseOrdering => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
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

/// Verifier pins supplied to decoding.
///
/// `recomputed_bases` must be the verifier's independently recomputed maximal
/// base list in canonical encoded-byte order. The record never supplies a base
/// that the verifier merely trusts: every element is compared with this pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// Repository in which the merge landed.
    pub repo: [u8; REPO_ID_LEN],
    /// Actual repository head immediately before the merge.
    pub actual_head: Vec<u8>,
    /// Independently recomputed sorted maximal bases.
    pub recomputed_bases: Vec<Vec<u8>>,
}

/// A decoded `merge-record/v1` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeRecord {
    /// Opaque merge-engine identifier.
    pub engine_id: Vec<u8>,
    /// Merge-engine version as a `u32` `N` scalar.
    pub engine_version: u32,
    /// Raw 16-byte repository identifier.
    pub repo: [u8; REPO_ID_LEN],
    /// Entry_ID of the actual head before the merge.
    pub actual_head: Vec<u8>,
    /// Entry_ID of the source merged into the head.
    pub source: Vec<u8>,
    /// Recomputed sorted maximal base Entry_IDs.
    pub bases: Vec<Vec<u8>>,
    /// Opaque policy identifier bytes.
    pub policy_id: Vec<u8>,
    /// IDs of merge-resolution objects, sorted by encoded ID bytes and unique.
    pub resolutions: Vec<ObjectId>,
    /// Object ID of the merged result tree.
    pub result_tree: ObjectId,
}

impl MergeRecord {
    /// Decodes exactly one canonical record against the verifier's pins.
    pub fn decode(bytes: &[u8], expect: &Expect) -> Result<Self, WireError> {
        Self::decode_impl(bytes, Some(expect))
    }

    /// Decodes exactly one canonical record without repository, head or base-set pins.
    ///
    /// This is the input boundary for Tier 2 replay: the replay verifier must
    /// first obtain the untrusted record fields, then independently recompute and
    /// compare those pins. Calling [`Self::decode`] directly requires the answer
    /// before parsing and is therefore reserved for callers that already have an
    /// independently recomputed pin set.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, WireError> {
        Self::decode_impl(bytes, None)
    }

    fn decode_impl(bytes: &[u8], expect: Option<&Expect>) -> Result<Self, WireError> {
        let mut reader = Reader::new(bytes);
        reader.tag(TAG)?;

        let engine_id = reader.b("engineID")?.bytes.to_vec();
        let (engine_version, _) = reader.n("engineVersion")?;

        let repo_at = reader.pos;
        let repo = array16(reader.take(REPO_ID_LEN, "repo")?);
        if expect.is_some_and(|expect| repo != expect.repo) {
            return Err(WireError::new(ErrorLabel::ScopeMismatch, "repo", repo_at));
        }

        let actual_head_span = reader.b("actualHead")?;
        if expect.is_some_and(|expect| actual_head_span.bytes != expect.actual_head) {
            return Err(WireError::new(
                ErrorLabel::BaseOrdering,
                "actualHead",
                actual_head_span.content,
            ));
        }
        let actual_head = actual_head_span.bytes.to_vec();
        let source = reader.b("source")?.bytes.to_vec();

        let (base_count, base_count_at) = reader.count(MIN_B_ITEM_LEN, "bases")?;
        if expect.is_some_and(|expect| base_count != expect.recomputed_bases.len()) {
            return Err(WireError::new(
                ErrorLabel::BaseOrdering,
                "bases",
                base_count_at,
            ));
        }
        let mut bases = Vec::with_capacity(base_count);
        let mut previous_base: Option<&[u8]> = None;
        let mut expected_bases = expect.map(|expect| expect.recomputed_bases.iter());
        let mut first_base_mismatch = None;
        for _ in 0..base_count {
            let base_span = reader.b("bases.item")?;
            if let Some(previous) = previous_base {
                if compare_encoded_b(previous, base_span.bytes) != Ordering::Less {
                    return Err(WireError::new(
                        ErrorLabel::InvalidValue,
                        "bases.item",
                        base_span.content,
                    ));
                }
            }
            if let Some(expected) = expected_bases.as_mut().and_then(Iterator::next) {
                if expected.as_slice() != base_span.bytes && first_base_mismatch.is_none() {
                    first_base_mismatch = Some(base_span.content);
                }
            }
            previous_base = Some(base_span.bytes);
            bases.push(base_span.bytes.to_vec());
        }
        if let Some(content) = first_base_mismatch {
            return Err(WireError::new(
                ErrorLabel::BaseOrdering,
                "bases.item",
                content,
            ));
        }

        let policy_id = reader.b("policyID")?.bytes.to_vec();

        let (resolution_count, _) = reader.count(MIN_ID_ITEM_LEN, "resolutions")?;
        let mut resolutions = Vec::with_capacity(resolution_count);
        let mut previous_resolution = None;
        for _ in 0..resolution_count {
            let decoded = decode_object_id(
                &mut reader,
                "resolutions.item.alg",
                "resolutions.item.digest",
            )?;
            if let Some(previous) = previous_resolution {
                if compare_encoded_id_parts(previous, decoded.ordering) != Ordering::Less {
                    return Err(WireError::new(
                        ErrorLabel::InvalidValue,
                        "resolutions.item.alg",
                        decoded.content,
                    ));
                }
            }
            previous_resolution = Some(decoded.ordering);
            resolutions.push(decoded.id);
        }

        let result_tree = decode_object_id(&mut reader, "resultTree.alg", "resultTree.digest")?.id;
        reader.finish()?;

        Ok(Self {
            engine_id,
            engine_version,
            repo,
            actual_head,
            source,
            bases,
            policy_id,
            resolutions,
            result_tree,
        })
    }

    /// Encodes this record in canonical byte form.
    ///
    /// Public fields make wrong digest widths and unsorted or duplicate list
    /// entries constructible; those are refused rather than emitted. The pins
    /// in [`Expect`] are not part of encoding and are enforced by [`Self::decode`].
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        out.extend_from_slice(TAG);
        put_b(&mut out, &self.engine_id, "engineID")?;
        out.extend_from_slice(&self.engine_version.to_be_bytes());
        out.extend_from_slice(&self.repo);
        put_b(&mut out, &self.actual_head, "actualHead")?;
        put_b(&mut out, &self.source, "source")?;

        put_n(&mut out, self.bases.len(), "bases")?;
        let mut previous_base: Option<&[u8]> = None;
        for base in &self.bases {
            let content_at = put_b(&mut out, base, "bases.item")?;
            if let Some(previous) = previous_base {
                if compare_encoded_b(previous, base) != Ordering::Less {
                    return Err(WireError::new(
                        ErrorLabel::InvalidValue,
                        "bases.item",
                        content_at,
                    ));
                }
            }
            previous_base = Some(base);
        }

        put_b(&mut out, &self.policy_id, "policyID")?;

        put_n(&mut out, self.resolutions.len(), "resolutions")?;
        let mut previous_resolution: Option<&ObjectId> = None;
        for resolution in &self.resolutions {
            let content_at = encode_object_id(
                resolution,
                &mut out,
                "resolutions.item.alg",
                "resolutions.item.digest",
            )?;
            if let Some(previous) = previous_resolution {
                if compare_object_ids(previous, resolution) != Ordering::Less {
                    return Err(WireError::new(
                        ErrorLabel::InvalidValue,
                        "resolutions.item.alg",
                        content_at,
                    ));
                }
            }
            previous_resolution = Some(resolution);
        }

        encode_object_id(
            &self.result_tree,
            &mut out,
            "resultTree.alg",
            "resultTree.digest",
        )?;
        Ok(out)
    }

    /// Authoritative core profile/status admission gate.
    ///
    /// This format has no signed header, so there is no signer profile to
    /// compare with `active`. Because table row 1.22 has status `core`, a
    /// canonically encodable record passes this gate independent of which
    /// otherwise valid profile set is active. Repository, head and base pins
    /// are enforced when bytes are decoded against [`Expect`]. A refusal
    /// allocates no state and a repeated call is deterministic.
    pub fn admit(&self, _active: &ProfileSet) -> Result<(), WireError> {
        self.encode().map(|_| ())
    }
}

struct DecodedObjectId<'a> {
    id: ObjectId,
    ordering: (HashAlgorithm, &'a [u8]),
    content: usize,
}

fn decode_object_id<'a>(
    reader: &mut Reader<'a>,
    algorithm_field: &'static str,
    digest_field: &'static str,
) -> Result<DecodedObjectId<'a>, WireError> {
    let algorithm_span = reader.b(algorithm_field)?;
    let algorithm = HashAlgorithm::from_name(algorithm_span.bytes).ok_or_else(|| {
        WireError::new(
            ErrorLabel::InvalidValue,
            algorithm_field,
            algorithm_span.content,
        )
    })?;
    let digest_span = reader.fixed_b(algorithm.digest_len(), digest_field)?;
    Ok(DecodedObjectId {
        id: ObjectId {
            algorithm,
            digest: digest_span.bytes.to_vec(),
        },
        ordering: (algorithm, digest_span.bytes),
        content: algorithm_span.content,
    })
}

fn encode_object_id(
    id: &ObjectId,
    out: &mut Vec<u8>,
    algorithm_field: &'static str,
    digest_field: &'static str,
) -> Result<usize, WireError> {
    let algorithm_content = put_b(out, id.algorithm.name(), algorithm_field)?;
    let digest_prefix = out.len();
    if id.digest.len() != id.algorithm.digest_len() {
        return Err(WireError::new(
            ErrorLabel::Malformed,
            digest_field,
            digest_prefix,
        ));
    }
    put_b(out, &id.digest, digest_field)?;
    Ok(algorithm_content)
}

fn compare_encoded_b(left: &[u8], right: &[u8]) -> Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn compare_encoded_id_parts(
    left: (HashAlgorithm, &[u8]),
    right: (HashAlgorithm, &[u8]),
) -> Ordering {
    (left.0.name(), left.1).cmp(&(right.0.name(), right.1))
}

fn compare_object_ids(left: &ObjectId, right: &ObjectId) -> Ordering {
    compare_encoded_id_parts(
        (left.algorithm, &left.digest),
        (right.algorithm, &right.digest),
    )
}

fn array16(bytes: &[u8]) -> [u8; REPO_ID_LEN] {
    let mut out = [0u8; REPO_ID_LEN];
    out.copy_from_slice(bytes);
    out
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
    // Feature: m4-server-core, Property AT-13/AT-C11: merge-record/v1 wire codec and admission
    use super::*;
    use crate::config::Profile;

    const TAG_LEN: usize = 22;
    const TOTAL_LEN: usize = 470;
    const ENGINE_ID_PREFIX: usize = 22;
    const ENGINE_ID_CONTENT: usize = 26;
    const ENGINE_VERSION_START: usize = 38;
    const ENGINE_VERSION_END: usize = 42;
    const REPO_START: usize = 42;
    const REPO_END: usize = 58;
    const ACTUAL_HEAD_PREFIX: usize = 58;
    const ACTUAL_HEAD_CONTENT: usize = 62;
    const ACTUAL_HEAD_END: usize = 110;
    const SOURCE_PREFIX: usize = 110;
    const SOURCE_END: usize = 162;
    const BASES_COUNT: usize = 162;
    const BASE0_PREFIX: usize = 166;
    const BASE0_CONTENT: usize = 170;
    const BASE0_END: usize = 218;
    const BASE1_PREFIX: usize = 218;
    const BASE1_CONTENT: usize = 222;
    const BASE1_END: usize = 270;
    const POLICY_ID_PREFIX: usize = 270;
    const POLICY_ID_END: usize = 280;
    const RESOLUTIONS_COUNT: usize = 280;
    const RESOLUTIONS_ITEMS_END: usize = 408;
    const RES0_ALG_CONTENT: usize = 288;
    const RES0_DIGEST_PREFIX: usize = 294;
    const RES1_ALG_CONTENT: usize = 350;
    const RESULT_TREE_START: usize = 408;
    const RESULT_TREE_ALG_CONTENT: usize = 412;
    const RESULT_TREE_DIGEST_PREFIX: usize = 418;

    fn test_n(value: usize) -> Vec<u8> {
        u32::try_from(value).unwrap().to_be_bytes().to_vec()
    }

    fn test_b(bytes: &[u8]) -> Vec<u8> {
        let mut out = test_n(bytes.len());
        out.extend_from_slice(bytes);
        out
    }

    fn test_id(algorithm: &[u8], digest: &[u8]) -> Vec<u8> {
        let mut out = test_b(algorithm);
        out.extend_from_slice(&test_b(digest));
        out
    }

    fn test_id384(fill: u8) -> Vec<u8> {
        test_id(b"sha384", &[fill; SHA384_DIGEST_LEN])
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

    fn good_parts() -> Parts {
        Parts(vec![
            ("tag", b"pqvcs/merge-record/v1\0".to_vec()),
            ("engineID", test_b(b"merge-engine")),
            ("engineVersion", test_n(1)),
            ("repo", vec![0x10; REPO_ID_LEN]),
            ("actualHead", test_b(&[0x20; SHA384_DIGEST_LEN])),
            ("source", test_b(&[0x21; SHA384_DIGEST_LEN])),
            ("bases.count", test_n(2)),
            ("bases.item0", test_b(&[0x30; SHA384_DIGEST_LEN])),
            ("bases.item1", test_b(&[0x31; SHA384_DIGEST_LEN])),
            ("policyID", test_b(b"policy")),
            ("resolutions.count", test_n(2)),
            ("resolutions.item0", test_id384(0x40)),
            ("resolutions.item1", test_id384(0x41)),
            ("resultTree", test_id384(0x50)),
        ])
    }

    fn good_bytes() -> Vec<u8> {
        good_parts().bytes()
    }

    fn with_part(name: &str, replacement: Vec<u8>) -> Vec<u8> {
        good_parts().with(name, replacement).bytes()
    }

    fn object_id(fill: u8) -> ObjectId {
        ObjectId {
            algorithm: HashAlgorithm::Sha384,
            digest: vec![fill; SHA384_DIGEST_LEN],
        }
    }

    fn expect() -> Expect {
        Expect {
            repo: [0x10; REPO_ID_LEN],
            actual_head: vec![0x20; SHA384_DIGEST_LEN],
            recomputed_bases: vec![vec![0x30; SHA384_DIGEST_LEN], vec![0x31; SHA384_DIGEST_LEN]],
        }
    }

    fn expected_record() -> MergeRecord {
        MergeRecord {
            engine_id: b"merge-engine".to_vec(),
            engine_version: 1,
            repo: [0x10; REPO_ID_LEN],
            actual_head: vec![0x20; SHA384_DIGEST_LEN],
            source: vec![0x21; SHA384_DIGEST_LEN],
            bases: vec![vec![0x30; SHA384_DIGEST_LEN], vec![0x31; SHA384_DIGEST_LEN]],
            policy_id: b"policy".to_vec(),
            resolutions: vec![object_id(0x40), object_id(0x41)],
            result_tree: object_id(0x50),
        }
    }

    fn decode(bytes: &[u8]) -> Result<MergeRecord, WireError> {
        MergeRecord::decode(bytes, &expect())
    }

    fn error(label: ErrorLabel, field: &'static str, offset: usize) -> WireError {
        WireError::new(label, field, offset)
    }

    fn assert_decode_error(bytes: &[u8], label: ErrorLabel, field: &'static str, offset: usize) {
        assert_eq!(decode(bytes), Err(error(label, field, offset)));
    }

    fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn truncated(field: &'static str, cut: usize) -> WireError {
        error(ErrorLabel::Truncated, field, cut)
    }

    fn malformed(field: &'static str, prefix: usize) -> WireError {
        error(ErrorLabel::Malformed, field, prefix)
    }

    fn expected_truncation_error(cut: usize) -> WireError {
        if cut < TAG_LEN {
            truncated("tag", cut)
        } else if (ENGINE_ID_PREFIX..ENGINE_ID_CONTENT).contains(&cut) {
            truncated("engineID", cut)
        } else if (ENGINE_ID_CONTENT..ENGINE_VERSION_START).contains(&cut) {
            malformed("engineID", ENGINE_ID_PREFIX)
        } else if (ENGINE_VERSION_START..ENGINE_VERSION_END).contains(&cut) {
            truncated("engineVersion", cut)
        } else if (REPO_START..REPO_END).contains(&cut) {
            truncated("repo", cut)
        } else if (ACTUAL_HEAD_PREFIX..ACTUAL_HEAD_CONTENT).contains(&cut) {
            truncated("actualHead", cut)
        } else if (ACTUAL_HEAD_CONTENT..ACTUAL_HEAD_END).contains(&cut) {
            malformed("actualHead", ACTUAL_HEAD_PREFIX)
        } else if (ACTUAL_HEAD_END..SOURCE_END).contains(&cut) {
            if cut < ACTUAL_HEAD_END + 4 {
                truncated("source", cut)
            } else {
                malformed("source", SOURCE_PREFIX)
            }
        } else if (SOURCE_END..BASES_COUNT + 4).contains(&cut) {
            truncated("bases", cut)
        } else if (BASES_COUNT + 4..BASE0_CONTENT + 4).contains(&cut) {
            malformed("bases", BASES_COUNT)
        } else if (BASE0_CONTENT + 4..BASE0_END).contains(&cut) {
            malformed("bases.item", BASE0_PREFIX)
        } else if (BASE0_END..BASE1_CONTENT).contains(&cut) {
            truncated("bases.item", cut)
        } else if (BASE1_CONTENT..BASE1_END).contains(&cut) {
            malformed("bases.item", BASE1_PREFIX)
        } else if (BASE1_END..POLICY_ID_END).contains(&cut) {
            if cut < BASE1_END + 4 {
                truncated("policyID", cut)
            } else {
                malformed("policyID", POLICY_ID_PREFIX)
            }
        } else if (POLICY_ID_END..RESOLUTIONS_COUNT + 4).contains(&cut) {
            truncated("resolutions", cut)
        } else if (RESOLUTIONS_COUNT + 4..RESOLUTIONS_ITEMS_END).contains(&cut) {
            malformed("resolutions", RESOLUTIONS_COUNT)
        } else if (RESOLUTIONS_ITEMS_END..RESULT_TREE_ALG_CONTENT).contains(&cut) {
            truncated("resultTree.alg", cut)
        } else if (RESULT_TREE_ALG_CONTENT..RESULT_TREE_DIGEST_PREFIX).contains(&cut) {
            malformed("resultTree.alg", RESULT_TREE_START)
        } else if (RESULT_TREE_DIGEST_PREFIX..RESULT_TREE_DIGEST_PREFIX + 4).contains(&cut) {
            truncated("resultTree.digest", cut)
        } else {
            malformed("resultTree.digest", RESULT_TREE_DIGEST_PREFIX)
        }
    }

    #[test]
    fn positive_vector_decodes_and_reencodes_byte_for_byte() {
        let bytes = good_bytes();
        const TAG_HEX: [u8; TAG_LEN] = [
            0x70, 0x71, 0x76, 0x63, 0x73, 0x2f, 0x6d, 0x65, 0x72, 0x67, 0x65, 0x2d, 0x72, 0x65,
            0x63, 0x6f, 0x72, 0x64, 0x2f, 0x76, 0x31, 0x00,
        ];
        assert_eq!(&bytes[..TAG_LEN], &TAG_HEX);
        assert_eq!(bytes.len(), TOTAL_LEN);
        assert_eq!(
            &bytes[ENGINE_ID_PREFIX..ENGINE_ID_PREFIX + 4],
            &12_u32.to_be_bytes()
        );
        assert_eq!(
            &bytes[ENGINE_VERSION_START..ENGINE_VERSION_END],
            &1_u32.to_be_bytes()
        );
        assert_eq!(&bytes[REPO_START..REPO_END], &[0x10; REPO_ID_LEN]);
        assert_eq!(
            &bytes[ACTUAL_HEAD_PREFIX..ACTUAL_HEAD_PREFIX + 4],
            &48_u32.to_be_bytes()
        );
        assert_eq!(
            &bytes[RESOLUTIONS_COUNT..RESOLUTIONS_COUNT + 4],
            &2_u32.to_be_bytes()
        );

        let record = decode(&bytes).unwrap();
        assert_eq!(record, expected_record());
        assert_eq!(record.encode().unwrap(), bytes);
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
    }

    #[test]
    fn sha512_result_tree_roundtrips_byte_for_byte() {
        let bytes = good_parts()
            .with("resultTree", test_id(b"sha512", &[0x51; SHA512_DIGEST_LEN]))
            .bytes();
        let record = decode(&bytes).unwrap();
        assert_eq!(record.result_tree.algorithm, HashAlgorithm::Sha512);
        assert_eq!(record.result_tree.digest, vec![0x51; SHA512_DIGEST_LEN]);
        assert_eq!(record.encode().unwrap(), bytes);
    }

    #[test]
    fn near_miss_tags_are_unknown_record_at_zero() {
        for tag in [
            &b"pqvcs/merge-record/v2\0"[..],
            b"pqvcs/Merge-record/v1\0",
            b"pqvcs/merge-record/v1x",
            b"pqvcs/merge-record/v9\0",
        ] {
            assert_eq!(tag.len(), TAG_LEN);
            assert_decode_error(
                &with_part("tag", tag.to_vec()),
                ErrorLabel::UnknownRecord,
                "tag",
                0,
            );
        }
        assert_decode_error(
            &with_part("tag", b"pqvcs/merge-record/v01\0".to_vec()),
            ErrorLabel::UnknownRecord,
            "tag",
            0,
        );
        let mut missing_nul = good_bytes();
        missing_nul[TAG_LEN - 1] = 1;
        assert_decode_error(&missing_nul, ErrorLabel::UnknownRecord, "tag", 0);
    }

    #[test]
    fn scope_and_predecessor_pins_have_exact_positions() {
        let mut wrong_repo = good_bytes();
        wrong_repo[REPO_START] ^= 0x80;
        assert_decode_error(&wrong_repo, ErrorLabel::ScopeMismatch, "repo", REPO_START);

        let mut wrong_head = good_bytes();
        wrong_head[ACTUAL_HEAD_CONTENT] ^= 0x80;
        assert_decode_error(
            &wrong_head,
            ErrorLabel::BaseOrdering,
            "actualHead",
            ACTUAL_HEAD_CONTENT,
        );
    }

    #[test]
    fn engine_scalars_and_byte_fields_have_exact_length_errors() {
        for (at, field) in [
            (ENGINE_ID_PREFIX, "engineID"),
            (ACTUAL_HEAD_PREFIX, "actualHead"),
            (SOURCE_PREFIX, "source"),
            (POLICY_ID_PREFIX, "policyID"),
        ] {
            let mut bad = good_bytes();
            write_u32(&mut bad, at, u32::MAX);
            assert_decode_error(&bad, ErrorLabel::Malformed, field, at);
        }

        for cut in ENGINE_VERSION_START..ENGINE_VERSION_END {
            assert_decode_error(
                &good_bytes()[..cut],
                ErrorLabel::Truncated,
                "engineVersion",
                cut,
            );
        }
        for cut in REPO_START..REPO_END {
            assert_decode_error(&good_bytes()[..cut], ErrorLabel::Truncated, "repo", cut);
        }
    }

    #[test]
    fn base_list_canonical_and_recomputation_negatives_are_distinct() {
        let mut count_one = good_bytes();
        write_u32(&mut count_one, BASES_COUNT, 1);
        assert_decode_error(&count_one, ErrorLabel::BaseOrdering, "bases", BASES_COUNT);

        let mut wrong_base = good_bytes();
        wrong_base[BASE1_CONTENT] ^= 0x80;
        assert_decode_error(
            &wrong_base,
            ErrorLabel::BaseOrdering,
            "bases.item",
            BASE1_CONTENT,
        );

        let unsorted = good_parts()
            .with("bases.item0", test_b(&[0x31; SHA384_DIGEST_LEN]))
            .with("bases.item1", test_b(&[0x30; SHA384_DIGEST_LEN]))
            .bytes();
        assert_decode_error(
            &unsorted,
            ErrorLabel::InvalidValue,
            "bases.item",
            BASE1_CONTENT,
        );

        let duplicate = good_parts()
            .with("bases.item1", test_b(&[0x30; SHA384_DIGEST_LEN]))
            .bytes();
        assert_decode_error(
            &duplicate,
            ErrorLabel::InvalidValue,
            "bases.item",
            BASE1_CONTENT,
        );

        let mut huge_count = good_bytes();
        write_u32(&mut huge_count, BASES_COUNT, u32::MAX);
        assert_decode_error(&huge_count, ErrorLabel::Malformed, "bases", BASES_COUNT);
    }

    #[test]
    fn empty_base_list_roundtrips_when_the_pin_is_empty() {
        let bytes = good_parts()
            .with("bases.count", test_n(0))
            .with("bases.item0", Vec::new())
            .with("bases.item1", Vec::new())
            .bytes();
        let pins = Expect {
            recomputed_bases: Vec::new(),
            ..expect()
        };
        let record = MergeRecord::decode(&bytes, &pins).unwrap();
        assert!(record.bases.is_empty());
        assert_eq!(record.encode().unwrap(), bytes);
    }

    #[test]
    fn resolution_id_negatives_have_exact_positions() {
        assert_decode_error(
            &with_part(
                "resolutions.item0",
                test_id(b"md5", &[0x40; SHA384_DIGEST_LEN]),
            ),
            ErrorLabel::InvalidValue,
            "resolutions.item.alg",
            RES0_ALG_CONTENT,
        );
        assert_decode_error(
            &with_part(
                "resolutions.item0",
                test_id(b"sha384", &[0x40; SHA384_DIGEST_LEN - 1]),
            ),
            ErrorLabel::Malformed,
            "resolutions.item.digest",
            RES0_DIGEST_PREFIX,
        );

        let unsorted = good_parts()
            .with("resolutions.item0", test_id384(0x41))
            .with("resolutions.item1", test_id384(0x40))
            .bytes();
        assert_decode_error(
            &unsorted,
            ErrorLabel::InvalidValue,
            "resolutions.item.alg",
            RES1_ALG_CONTENT,
        );

        let duplicate = good_parts()
            .with("resolutions.item1", test_id384(0x40))
            .bytes();
        assert_decode_error(
            &duplicate,
            ErrorLabel::InvalidValue,
            "resolutions.item.alg",
            RES1_ALG_CONTENT,
        );

        let mut huge_count = good_bytes();
        write_u32(&mut huge_count, RESOLUTIONS_COUNT, u32::MAX);
        assert_decode_error(
            &huge_count,
            ErrorLabel::Malformed,
            "resolutions",
            RESOLUTIONS_COUNT,
        );
    }

    #[test]
    fn result_tree_id_negatives_have_exact_positions() {
        assert_decode_error(
            &with_part("resultTree", test_id(b"sha256", &[0x50; SHA384_DIGEST_LEN])),
            ErrorLabel::InvalidValue,
            "resultTree.alg",
            RESULT_TREE_ALG_CONTENT,
        );
        assert_decode_error(
            &with_part(
                "resultTree",
                test_id(b"sha384", &[0x50; SHA384_DIGEST_LEN - 1]),
            ),
            ErrorLabel::Malformed,
            "resultTree.digest",
            RESULT_TREE_DIGEST_PREFIX,
        );

        let mut huge_alg = good_bytes();
        write_u32(&mut huge_alg, RESULT_TREE_START, u32::MAX);
        assert_decode_error(
            &huge_alg,
            ErrorLabel::Malformed,
            "resultTree.alg",
            RESULT_TREE_START,
        );
        let mut huge_digest = good_bytes();
        write_u32(&mut huge_digest, RESULT_TREE_DIGEST_PREFIX, u32::MAX);
        assert_decode_error(
            &huge_digest,
            ErrorLabel::Malformed,
            "resultTree.digest",
            RESULT_TREE_DIGEST_PREFIX,
        );
    }

    #[test]
    fn trailing_byte_is_refused_at_first_unconsumed_byte() {
        let mut trailing = good_bytes();
        trailing.push(0);
        assert_decode_error(&trailing, ErrorLabel::TrailingBytes, "trailing", TOTAL_LEN);
    }

    #[test]
    fn every_truncation_length_has_the_exact_prescribed_error() {
        let good = good_bytes();
        for cut in 0..good.len() {
            assert_eq!(
                decode(&good[..cut]),
                Err(expected_truncation_error(cut)),
                "cut {cut}"
            );
        }
    }

    #[test]
    fn huge_lengths_are_refused_before_allocation() {
        let mut tiny = b"pqvcs/merge-record/v1\0".to_vec();
        tiny.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_decode_error(&tiny, ErrorLabel::Malformed, "engineID", ENGINE_ID_PREFIX);

        let mut tiny_bases = good_bytes()[..BASES_COUNT].to_vec();
        tiny_bases.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_decode_error(&tiny_bases, ErrorLabel::Malformed, "bases", BASES_COUNT);

        let mut tiny_resolutions = good_bytes()[..RESOLUTIONS_COUNT].to_vec();
        tiny_resolutions.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_decode_error(
            &tiny_resolutions,
            ErrorLabel::Malformed,
            "resolutions",
            RESOLUTIONS_COUNT,
        );
    }

    #[test]
    fn encoder_and_admission_refuse_bad_digest_widths() {
        let active = ProfileSet::singleton(Profile::Strict);
        let mut record = expected_record();
        record.result_tree.digest = vec![0x50; SHA384_DIGEST_LEN - 1];
        let refusal = error(
            ErrorLabel::Malformed,
            "resultTree.digest",
            RESULT_TREE_DIGEST_PREFIX,
        );
        assert_eq!(record.encode(), Err(refusal.clone()));
        assert_eq!(record.admit(&active), Err(refusal.clone()));
        assert_eq!(record.admit(&active), Err(refusal));
    }

    #[test]
    fn encoder_and_admission_refuse_unsorted_lists() {
        let active = ProfileSet::singleton(Profile::Strict);

        let mut bad_bases = expected_record();
        bad_bases.bases.swap(0, 1);
        let refusal = error(ErrorLabel::InvalidValue, "bases.item", BASE1_CONTENT);
        assert_eq!(bad_bases.encode(), Err(refusal.clone()));
        assert_eq!(bad_bases.admit(&active), Err(refusal));

        let mut bad_resolutions = expected_record();
        bad_resolutions.resolutions.swap(0, 1);
        let refusal = error(
            ErrorLabel::InvalidValue,
            "resolutions.item.alg",
            RES1_ALG_CONTENT,
        );
        assert_eq!(bad_resolutions.encode(), Err(refusal.clone()));
        assert_eq!(bad_resolutions.admit(&active), Err(refusal));
    }

    #[test]
    fn no_signed_header_means_admission_is_profile_independent_for_core() {
        let record = decode(&good_bytes()).unwrap();
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Default)),
            Ok(())
        );
        assert_eq!(record.admit(&ProfileSet::all()), Ok(()));
    }

    #[test]
    fn refusals_are_deterministic_and_do_not_change_inputs_or_records() {
        let good = good_bytes();
        let good_before = good.clone();
        let first = decode(&good);
        let second = decode(&good);
        assert_eq!(first, second);
        assert_eq!(good, good_before);

        let mut bad = good_bytes();
        bad[ACTUAL_HEAD_CONTENT] ^= 0x80;
        let bad_before = bad.clone();
        let first_error = decode(&bad).unwrap_err();
        let second_error = decode(&bad).unwrap_err();
        assert_eq!(first_error, second_error);
        assert_eq!(bad, bad_before);

        let mut record = expected_record();
        record.result_tree.digest = vec![0x50; SHA384_DIGEST_LEN - 1];
        let record_before = record.clone();
        let active = ProfileSet::singleton(Profile::Default);
        let first_refusal = record.admit(&active).unwrap_err();
        let second_refusal = record.admit(&active).unwrap_err();
        assert_eq!(first_refusal, second_refusal);
        assert_eq!(record, record_before);
    }

    #[test]
    fn wire_errors_map_to_the_nearest_domain_refusal() {
        assert_eq!(
            DomainError::from(error(ErrorLabel::ScopeMismatch, "repo", 0)),
            DomainError::refused(RefusalReason::RepoLogMismatch)
        );
        assert_eq!(
            DomainError::from(error(ErrorLabel::ScopeMismatch, "other", 0)),
            DomainError::refused(RefusalReason::MalformedInput)
        );
        for label in [
            ErrorLabel::UnknownRecord,
            ErrorLabel::Truncated,
            ErrorLabel::TrailingBytes,
            ErrorLabel::Malformed,
            ErrorLabel::InvalidValue,
            ErrorLabel::BaseOrdering,
        ] {
            assert_eq!(
                DomainError::from(error(label, "resultTree", 0)),
                DomainError::refused(RefusalReason::MalformedInput)
            );
        }
        assert_eq!(
            DomainError::from(error(ErrorLabel::NotEnabled, "tag", 0)),
            DomainError::refused(RefusalReason::CapabilityUnavailable)
        );
    }
}
