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
#[doc(hidden)]
pub fn parse_reserved_tag<T: Copy>(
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
    #[doc(hidden)]
    pub const fn new(kind: ReservedRefusalKind, position: usize) -> Self {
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
