//! Reserved wire families: exact refusal, never emission or admission.
//!
//! Requirement 2.5 reserves several `pqvcs/<type>/v1\0` tags so the names stay
//! unavailable, but nothing here can encode, emit or admit one of them.
//! [`refuse_reserved`] parses the registered prefix vector (design section 3,
//! "Prefix vector") and always returns a refusal. Before any family is
//! activated it needs its own byte tables, reference vectors and review.
//!
//! The parser allocates nothing and reports the zero-based byte position of
//! the first offending byte (or the input length when input ends early).

use pqvcs_server_error::error::{DomainError, RefusalReason};

const LITERAL_PREFIX: &[u8] = b"pqvcs/";

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_reserved_tag<T: Copy>(
    all: &[T],
    tag_of: fn(T) -> &'static str,
    text: &str,
) -> Result<T, RefusalReason> {
    all.iter()
        .copied()
        .find(|family| tag_of(*family) == text)
        .ok_or(RefusalReason::MalformedInput)
}

/// A wire family whose name is reserved and not enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReservedFamily {
    /// `pqvcs/tag/v1\0`.
    Tag,
    /// `pqvcs/coauthorattestation/v1\0`.
    CoAuthorAttestation,
    /// `pqvcs/deppointer/v1\0`.
    DepPointer,
    /// `pqvcs/logfreeze/v1\0`.
    LogFreeze,
    /// `pqvcs/segmentgenesis/v1\0`.
    SegmentGenesis,
}

impl ReservedFamily {
    /// Every family reserved by this module.
    pub const ALL: [Self; 5] = [
        Self::Tag,
        Self::CoAuthorAttestation,
        Self::DepPointer,
        Self::LogFreeze,
        Self::SegmentGenesis,
    ];

    /// The ASCII type name between `pqvcs/` and `/v1`.
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::Tag => "tag",
            Self::CoAuthorAttestation => "coauthorattestation",
            Self::DepPointer => "deppointer",
            Self::LogFreeze => "logfreeze",
            Self::SegmentGenesis => "segmentgenesis",
        }
    }

    /// The only reserved version.
    pub const fn version(self) -> u32 {
        1
    }

    /// The exact registered prefix, including the terminal NUL.
    pub const fn prefix(self) -> &'static [u8] {
        match self {
            Self::Tag => b"pqvcs/tag/v1\0",
            Self::CoAuthorAttestation => b"pqvcs/coauthorattestation/v1\0",
            Self::DepPointer => b"pqvcs/deppointer/v1\0",
            Self::LogFreeze => b"pqvcs/logfreeze/v1\0",
            Self::SegmentGenesis => b"pqvcs/segmentgenesis/v1\0",
        }
    }

    fn lookup(name: &[u8]) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|family| family.type_name().as_bytes() == name)
    }
}

/// Why input was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservedRefusalKind {
    /// A valid prefix for a reserved family; the family is not enabled.
    Reserved(ReservedFamily),
    /// A valid prefix whose type name is not a reserved family.
    UnregisteredType,
    /// A reserved type with a version other than the reserved one.
    UnknownVersion(ReservedFamily),
    /// A capsule kind other than the one active kind (2, Proof).
    InactiveCapsuleKind(u64),
    /// The bytes do not follow the `pqvcs/<type>/v<version>\0` grammar.
    MalformedPrefix,
}

/// An exact refusal with the position of the first offending byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservedRefusal {
    kind: ReservedRefusalKind,
    position: usize,
}

impl ReservedRefusal {
    pub(crate) const fn new(kind: ReservedRefusalKind, position: usize) -> Self {
        Self { kind, position }
    }

    /// The refusal kind.
    pub const fn kind(&self) -> ReservedRefusalKind {
        self.kind
    }

    /// Zero-based byte position of the refusal.
    pub const fn position(&self) -> usize {
        self.position
    }

    /// The canonical refusal reason.
    pub const fn reason(&self) -> RefusalReason {
        match self.kind {
            ReservedRefusalKind::Reserved(_) | ReservedRefusalKind::InactiveCapsuleKind(_) => {
                RefusalReason::CapabilityUnavailable
            }
            _ => RefusalReason::MalformedInput,
        }
    }

    /// The canonical domain error.
    pub const fn domain_error(&self) -> DomainError {
        DomainError::refused(self.reason())
    }
}

struct Prefix<'a> {
    name: &'a [u8],
    name_start: usize,
    version: u32,
    version_start: usize,
    body_start: usize,
}

fn malformed(position: usize) -> ReservedRefusal {
    ReservedRefusal::new(ReservedRefusalKind::MalformedPrefix, position)
}

fn next(position: usize) -> usize {
    position.saturating_add(1)
}

fn parse_prefix(input: &[u8]) -> Result<Prefix<'_>, ReservedRefusal> {
    for (index, want) in LITERAL_PREFIX.iter().enumerate() {
        if input.get(index) != Some(want) {
            return Err(malformed(index));
        }
    }
    let name_start = LITERAL_PREFIX.len();
    let mut pos = name_start;
    if !input.get(pos).is_some_and(u8::is_ascii_lowercase) {
        return Err(malformed(pos));
    }
    while input
        .get(pos)
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        pos = next(pos);
    }
    let name = input.get(name_start..pos).ok_or_else(|| malformed(pos))?;
    for want in *b"/v" {
        if input.get(pos) != Some(&want) {
            return Err(malformed(pos));
        }
        pos = next(pos);
    }
    let version_start = pos;
    if !input.get(pos).is_some_and(|b| (b'1'..=b'9').contains(b)) {
        return Err(malformed(pos));
    }
    let mut version: u32 = 0;
    while let Some(digit) = input.get(pos).filter(|b| b.is_ascii_digit()) {
        version = version
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(digit.wrapping_sub(b'0'))))
            .ok_or_else(|| malformed(version_start))?;
        pos = next(pos);
    }
    if input.get(pos) != Some(&0) {
        return Err(malformed(pos));
    }
    Ok(Prefix {
        name,
        name_start,
        version,
        version_start,
        body_start: next(pos),
    })
}

/// Refuses `input`. This function never admits a reserved family.
///
/// For the exact registered prefix of a reserved family the refusal is
/// [`ReservedRefusalKind::Reserved`] at the first body byte. Every other input
/// is refused at the first byte that breaks the prefix grammar or the registry.
pub fn refuse_reserved(input: &[u8]) -> ReservedRefusal {
    let prefix = match parse_prefix(input) {
        Ok(prefix) => prefix,
        Err(refusal) => return refusal,
    };
    match ReservedFamily::lookup(prefix.name) {
        None => ReservedRefusal::new(ReservedRefusalKind::UnregisteredType, prefix.name_start),
        Some(family) if prefix.version != family.version() => ReservedRefusal::new(
            ReservedRefusalKind::UnknownVersion(family),
            prefix.version_start,
        ),
        Some(family) => {
            ReservedRefusal::new(ReservedRefusalKind::Reserved(family), prefix.body_start)
        }
    }
}

/// The exact `capsule/v1` prefix, including the terminal NUL (17 bytes).
const CAPSULE_PREFIX: &[u8] = b"pqvcs/capsule/v1\0";
/// The only active capsule kind: Proof (ProvenanceReceipt).
const CAPSULE_KIND_PROOF: u64 = 2;

/// The one capsule kind this core can recognise as active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsuleKind {
    /// Kind 2, the Proof container. Its codec and verifier are separate tasks.
    Proof,
}

/// Classifies the capsule kind field (`U(kind)`, 8 bytes big-endian at offset 17).
///
/// Only kind 2 is active; every other kind is refused at offset 17 and
/// nothing past the kind field is read.
pub fn capsule_kind(input: &[u8]) -> Result<CapsuleKind, ReservedRefusal> {
    for (index, want) in CAPSULE_PREFIX.iter().enumerate() {
        if input.get(index) != Some(want) {
            return Err(malformed(index));
        }
    }
    let start = CAPSULE_PREFIX.len();
    let end = start.saturating_add(8);
    let field = input
        .get(start..end)
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .ok_or_else(|| malformed(input.len()))?;
    match u64::from_be_bytes(field) {
        CAPSULE_KIND_PROOF => Ok(CapsuleKind::Proof),
        other => Err(ReservedRefusal::new(
            ReservedRefusalKind::InactiveCapsuleKind(other),
            start,
        )),
    }
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, AT-13/AT-C11: reserved families refuse exactly.
    use super::*;

    fn kind(input: &[u8]) -> (ReservedRefusalKind, usize) {
        let r = refuse_reserved(input);
        (r.kind(), r.position())
    }

    #[test]
    fn exact_prefix_is_reserved_and_never_admitted() {
        for family in ReservedFamily::ALL {
            let mut bytes = family.prefix().to_vec();
            assert_eq!(
                kind(&bytes),
                (ReservedRefusalKind::Reserved(family), bytes.len())
            );
            bytes.extend_from_slice(b"any body at all");
            let r = refuse_reserved(&bytes);
            assert_eq!(r.kind(), ReservedRefusalKind::Reserved(family));
            assert_eq!(r.position(), family.prefix().len());
            assert_eq!(r.reason(), RefusalReason::CapabilityUnavailable);
            assert_eq!(r.domain_error().code(), "ERR_CAPABILITY_UNAVAILABLE");
        }
    }

    #[test]
    fn prefix_vector_lengths() {
        assert_eq!(ReservedFamily::Tag.prefix().len(), 13);
        assert_eq!(ReservedFamily::CoAuthorAttestation.prefix().len(), 29);
        assert_eq!(ReservedFamily::DepPointer.prefix().len(), 20);
        assert_eq!(ReservedFamily::LogFreeze.prefix().len(), 19);
        assert_eq!(ReservedFamily::SegmentGenesis.prefix().len(), 24);
    }

    #[test]
    fn named_mutants_refuse_at_exact_position() {
        let cases: &[(&[u8], ReservedRefusalKind, usize)] = &[
            (b"", ReservedRefusalKind::MalformedPrefix, 0),
            (b"pqvcs", ReservedRefusalKind::MalformedPrefix, 5),
            (b"Pqvcs/tag/v1\0", ReservedRefusalKind::MalformedPrefix, 0),
            (b"pqvcs/Tag/v1\0", ReservedRefusalKind::MalformedPrefix, 6),
            (b"pqvcs/tag/v1", ReservedRefusalKind::MalformedPrefix, 12),
            (
                b"pqvcs/tag/v1\x01",
                ReservedRefusalKind::MalformedPrefix,
                12,
            ),
            (b"pqvcs/tag/v01\0", ReservedRefusalKind::MalformedPrefix, 11),
            (b"pqvcs/tag/v0\0", ReservedRefusalKind::MalformedPrefix, 11),
            (b"pqvcs/tag/V1\0", ReservedRefusalKind::MalformedPrefix, 10),
            (b"pqvcs/tag/1\0", ReservedRefusalKind::MalformedPrefix, 10),
            (b"pqvcs/tag/v\0", ReservedRefusalKind::MalformedPrefix, 11),
            (
                b"pqvcs/tag/v99999999999\0",
                ReservedRefusalKind::MalformedPrefix,
                11,
            ),
            (
                b"pqvcs/co-author-attestation/v1\0",
                ReservedRefusalKind::MalformedPrefix,
                8,
            ),
            (
                b"pqvcs/coauthor_attestation/v1\0",
                ReservedRefusalKind::MalformedPrefix,
                14,
            ),
            (
                b"pqvcs/tag/v2\0",
                ReservedRefusalKind::UnknownVersion(ReservedFamily::Tag),
                11,
            ),
            (
                b"pqvcs/coauthorattestation/v10\0",
                ReservedRefusalKind::UnknownVersion(ReservedFamily::CoAuthorAttestation),
                27,
            ),
            (
                b"pqvcs/log-freeze/v1\0",
                ReservedRefusalKind::MalformedPrefix,
                9,
            ),
            (
                b"pqvcs/segment-genesis/v1\0",
                ReservedRefusalKind::MalformedPrefix,
                13,
            ),
            (
                b"pqvcs/logfreeze/v3\0",
                ReservedRefusalKind::UnknownVersion(ReservedFamily::LogFreeze),
                17,
            ),
            (
                b"pqvcs/segmentgenesis/v01\0",
                ReservedRefusalKind::MalformedPrefix,
                22,
            ),
            (b"pqvcs/tags/v1\0", ReservedRefusalKind::UnregisteredType, 6),
            (
                b"pqvcs/authorevent/v1\0",
                ReservedRefusalKind::UnregisteredType,
                6,
            ),
        ];
        for (input, want_kind, want_pos) in cases {
            assert_eq!(kind(input), (*want_kind, *want_pos), "{input:?}");
        }
    }

    #[test]
    fn every_single_byte_mutation_of_a_reserved_prefix_is_not_reserved() {
        for family in ReservedFamily::ALL {
            let original = family.prefix();
            for index in 0..original.len() {
                for value in 0..=u8::MAX {
                    let mut bytes = original.to_vec();
                    if bytes[index] == value {
                        continue;
                    }
                    bytes[index] = value;
                    assert_ne!(
                        refuse_reserved(&bytes).kind(),
                        ReservedRefusalKind::Reserved(family),
                        "index {index} value {value}"
                    );
                }
            }
        }
    }

    #[test]
    fn every_truncation_is_refused_at_the_input_length_or_earlier() {
        for family in ReservedFamily::ALL {
            let original = family.prefix();
            for len in 0..original.len() {
                let r = refuse_reserved(&original[..len]);
                assert_eq!(r.kind(), ReservedRefusalKind::MalformedPrefix);
                assert!(r.position() <= len);
            }
        }
    }

    fn capsule(kind: u64) -> Vec<u8> {
        let mut bytes = b"pqvcs/capsule/v1\0".to_vec();
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes
    }

    #[test]
    fn only_capsule_kind_two_is_active() {
        assert_eq!(capsule_kind(&capsule(2)), Ok(CapsuleKind::Proof));
        let mut with_body = capsule(2);
        with_body.extend_from_slice(b"anything");
        assert_eq!(capsule_kind(&with_body), Ok(CapsuleKind::Proof));
        for kind in [0, 1, 3, 4, 12, 13, 1 << 56, u64::MAX] {
            let r = capsule_kind(&capsule(kind)).unwrap_err();
            assert_eq!(r.kind(), ReservedRefusalKind::InactiveCapsuleKind(kind));
            assert_eq!(r.position(), 17);
            assert_eq!(r.reason(), RefusalReason::CapabilityUnavailable);
        }
    }

    #[test]
    fn capsule_prefix_and_truncation_mutants() {
        let good = capsule(2);
        for len in 0..good.len() {
            let r = capsule_kind(&good[..len]).unwrap_err();
            assert_eq!(r.kind(), ReservedRefusalKind::MalformedPrefix);
            assert!(r.position() <= len);
        }
        for index in 0..17 {
            let mut bytes = good.clone();
            bytes[index] ^= 0x20;
            let r = capsule_kind(&bytes).unwrap_err();
            assert_eq!(
                (r.kind(), r.position()),
                (ReservedRefusalKind::MalformedPrefix, index)
            );
        }
        assert_eq!(
            capsule_kind(b"pqvcs/capsule/v2\0\0\0\0\0\0\0\0\x02")
                .unwrap_err()
                .position(),
            15
        );
    }
}
