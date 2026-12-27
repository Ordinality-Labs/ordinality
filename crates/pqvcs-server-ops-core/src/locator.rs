//! Neutral exact-reference locator: reservation, offline grammar and refusal.
//!
//! A locator is a location-independent text reference of the form
//!
//! ```text
//! locator    = "/_id/v1/" hex32 "/" hex32 "/" target
//! target     = "c/" change32 | "r/" revision ["/p/" path [lines]]
//! revision   = "sha384:" lowerhex{96} | "sha512:" lowerhex{128}
//! lines      = "#L" positive "-L" positive
//! ```
//!
//! The first `hex32` is the original home authority domain and the second the
//! repository ID. That home pair is the migration namespace: it survives later
//! authority-domain, slug or host changes. This module covers only the offline
//! grammar and its refusals. Per D-02 (Dan, 2026-12-13) the exact-reference
//! resolver is deferred to M5–M8, so no resolution, handoff verification or
//! new-home lookup exists here: [`resolve_new_home`] always refuses.
//!
//! Parsing never decodes, unescapes, case-folds or normalizes. A string is
//! accepted only when it is byte-for-byte its own canonical rendering.

use std::fmt;

use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::id::{hex_lower, AuthorityDomainId, AUTHORITY_DOMAIN_ID_LEN};

/// The reserved resolver namespace. Every version lives below it.
pub const RESERVED_NAMESPACE: &str = "/_id/";
/// The only locator version this build parses.
pub const LOCATOR_PREFIX: &str = "/_id/v1/";
/// Length of a repository ID in bytes (32 lowercase hex digits).
pub const REPOSITORY_ID_LEN: usize = 16;
/// Length of a Change ID in bytes (32 reverse-hex letters).
pub const CHANGE_ID_LEN: usize = 16;
/// Cap on the path part of a locator in bytes.
pub const MAX_LOCATOR_PATH_BYTES: usize = 4096;
/// Cap on one path segment in bytes.
pub const MAX_LOCATOR_SEGMENT_BYTES: usize = 255;

const RESERVED_DEVICE_STEMS: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];
const RESERVED_ALIASES: [&str; 2] = [".git", ".ord"];

/// Why a locator was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LocatorErrorKind {
    /// The input carries a URL scheme, host or other branded prefix.
    BrandedScheme,
    /// The input does not begin with the exact reserved prefix.
    BadPrefix,
    /// The input names a reserved namespace version this build does not parse.
    UnsupportedVersion,
    /// A hex field contains a byte outside `[0-9a-f]`.
    BadHexDigit,
    /// A fixed-width field ended early or a separator was missing.
    BadFieldLength,
    /// The target kind is neither `c/` nor `r/`.
    UnknownTarget,
    /// The revision names an algorithm other than `sha384` or `sha512`.
    UnknownAlgorithm,
    /// The digest length does not match the named algorithm exactly.
    DigestLength,
    /// A Change ID contains a byte outside `[k-z]`.
    BadChangeLetter,
    /// A path segment is empty.
    EmptySegment,
    /// A path byte is outside `[A-Za-z0-9._-]` or the separator `/`.
    BadPathByte,
    /// A path segment exceeds its byte cap.
    SegmentTooLong,
    /// The path exceeds its byte cap.
    PathTooLong,
    /// A path segment is `.`, `..` or ends in a dot.
    DotSegment,
    /// A path segment is a reserved `.git`/`.ord` alias.
    ReservedAlias,
    /// A path segment uses a portable reserved device stem.
    ReservedDeviceName,
    /// A line fragment appears without a path.
    FragmentWithoutPath,
    /// The line fragment does not match `#L<n>-L<n>`.
    BadLineFragment,
    /// A line number is zero or has a leading zero.
    LineZero,
    /// A line number exceeds `4294967295`.
    LineOverflow,
    /// The start line is after the end line.
    LineOrder,
    /// Bytes remain after a complete locator.
    TrailingBytes,
    /// A new-home resolution was requested without a signed handoff.
    MissingSignedHandoff,
    /// The resolver is deferred to M5–M8 (D-02); no resolution is enabled.
    ResolverDeferred,
}

impl LocatorErrorKind {
    /// Stable machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::BrandedScheme => "ERR_LOCATOR_BRANDED_SCHEME",
            Self::BadPrefix => "ERR_LOCATOR_BAD_PREFIX",
            Self::UnsupportedVersion => "ERR_LOCATOR_UNSUPPORTED_VERSION",
            Self::BadHexDigit => "ERR_LOCATOR_BAD_HEX_DIGIT",
            Self::BadFieldLength => "ERR_LOCATOR_BAD_FIELD_LENGTH",
            Self::UnknownTarget => "ERR_LOCATOR_UNKNOWN_TARGET",
            Self::UnknownAlgorithm => "ERR_LOCATOR_UNKNOWN_ALGORITHM",
            Self::DigestLength => "ERR_LOCATOR_DIGEST_LENGTH",
            Self::BadChangeLetter => "ERR_LOCATOR_BAD_CHANGE_LETTER",
            Self::EmptySegment => "ERR_LOCATOR_EMPTY_SEGMENT",
            Self::BadPathByte => "ERR_LOCATOR_BAD_PATH_BYTE",
            Self::SegmentTooLong => "ERR_LOCATOR_SEGMENT_TOO_LONG",
            Self::PathTooLong => "ERR_LOCATOR_PATH_TOO_LONG",
            Self::DotSegment => "ERR_LOCATOR_DOT_SEGMENT",
            Self::ReservedAlias => "ERR_LOCATOR_RESERVED_ALIAS",
            Self::ReservedDeviceName => "ERR_LOCATOR_RESERVED_DEVICE_NAME",
            Self::FragmentWithoutPath => "ERR_LOCATOR_FRAGMENT_WITHOUT_PATH",
            Self::BadLineFragment => "ERR_LOCATOR_BAD_LINE_FRAGMENT",
            Self::LineZero => "ERR_LOCATOR_LINE_ZERO",
            Self::LineOverflow => "ERR_LOCATOR_LINE_OVERFLOW",
            Self::LineOrder => "ERR_LOCATOR_LINE_ORDER",
            Self::TrailingBytes => "ERR_LOCATOR_TRAILING_BYTES",
            Self::MissingSignedHandoff => "ERR_LOCATOR_MISSING_SIGNED_HANDOFF",
            Self::ResolverDeferred => "ERR_LOCATOR_RESOLVER_DEFERRED",
        }
    }
}

/// A locator refusal with the byte offset where validation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocatorError {
    /// What failed.
    pub kind: LocatorErrorKind,
    /// Byte offset into the input where the failing field or byte starts.
    pub offset: usize,
}

impl fmt::Display for LocatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.kind.code(), self.offset)
    }
}

impl std::error::Error for LocatorError {}

impl From<LocatorError> for DomainError {
    fn from(err: LocatorError) -> Self {
        match err.kind {
            LocatorErrorKind::PathTooLong | LocatorErrorKind::SegmentTooLong => {
                DomainError::refused(RefusalReason::BoundExceeded)
            }
            LocatorErrorKind::MissingSignedHandoff | LocatorErrorKind::ResolverDeferred => {
                DomainError::refused(RefusalReason::CapabilityUnavailable)
            }
            _ => DomainError::refused(RefusalReason::MalformedInput),
        }
    }
}

const fn fail(kind: LocatorErrorKind, offset: usize) -> LocatorError {
    LocatorError { kind, offset }
}

/// A 16-byte repository ID within its home authority domain.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct RepositoryId(pub [u8; REPOSITORY_ID_LEN]);

/// A 16-byte Change ID rendered in the M2 reverse-hex alphabet (`z`=0 … `k`=15).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct ChangeId(pub [u8; CHANGE_ID_LEN]);

/// Hash algorithm of a revision Object_ID.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum DigestAlgorithm {
    /// SHA-384, 48 bytes, 96 hex digits.
    Sha384,
    /// SHA-512, 64 bytes, 128 hex digits.
    Sha512,
}

impl DigestAlgorithm {
    /// Locator algorithm name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    /// Exact digest length in bytes.
    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// An inclusive, one-based line range.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LineRange {
    /// First line, at least 1.
    pub start: u32,
    /// Last line, at least `start`.
    pub end: u32,
}

/// A validated file path within a revision, with an optional line range.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FileRef {
    /// Literal path, already validated against the admission path grammar.
    pub path: String,
    /// Optional line range.
    pub lines: Option<LineRange>,
}

/// A byte-stable revision reference.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RevisionRef {
    /// Digest algorithm, matching the digest length exactly.
    pub algorithm: DigestAlgorithm,
    /// Raw digest bytes, never truncated.
    pub digest: Vec<u8>,
    /// Optional file inside the revision.
    pub file: Option<FileRef>,
}

/// What a locator points at.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Target {
    /// A Change (not its latest revision).
    Change(ChangeId),
    /// An exact revision, optionally a file and line range in it.
    Revision(RevisionRef),
}

/// A parsed canonical locator.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Locator {
    /// Original home authority domain (migration namespace, first half).
    pub home: AuthorityDomainId,
    /// Repository ID in the home domain (migration namespace, second half).
    pub repository: RepositoryId,
    /// The target.
    pub target: Target,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn at_end(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.pos..).unwrap_or(&[])
    }

    fn literal(&mut self, lit: &[u8], kind: LocatorErrorKind) -> Result<(), LocatorError> {
        for want in lit {
            if self.peek() != Some(*want) {
                return Err(fail(kind, self.pos));
            }
            self.bump();
        }
        Ok(())
    }

    fn hex_into(&mut self, out: &mut [u8]) -> Result<(), LocatorError> {
        for slot in out.iter_mut() {
            let hi = self.hex_nibble()?;
            let lo = self.hex_nibble()?;
            *slot = (hi << 4) | lo;
        }
        Ok(())
    }

    fn hex_nibble(&mut self) -> Result<u8, LocatorError> {
        let value = match self.peek() {
            Some(byte @ b'0'..=b'9') => byte.wrapping_sub(b'0'),
            Some(byte @ b'a'..=b'f') => byte.wrapping_sub(b'a').wrapping_add(10),
            Some(b'/') | None => return Err(fail(LocatorErrorKind::BadFieldLength, self.pos)),
            Some(_) => return Err(fail(LocatorErrorKind::BadHexDigit, self.pos)),
        };
        self.bump();
        Ok(value)
    }
}

/// Parses a locator. Accepts only the exact canonical serialization.
pub fn parse_locator(input: &str) -> Result<Locator, LocatorError> {
    let bytes = input.as_bytes();
    check_prefix(bytes)?;
    let mut cur = Cursor {
        bytes,
        pos: LOCATOR_PREFIX.len(),
    };

    let mut home = [0u8; AUTHORITY_DOMAIN_ID_LEN];
    cur.hex_into(&mut home)?;
    cur.literal(b"/", separator_kind(cur.peek()))?;
    let mut repo = [0u8; REPOSITORY_ID_LEN];
    cur.hex_into(&mut repo)?;
    cur.literal(b"/", separator_kind(cur.peek()))?;

    let target_at = cur.pos;
    let target = match cur.rest() {
        [b'c', b'/', ..] => {
            cur.pos = cur.pos.saturating_add(2);
            Target::Change(parse_change(&mut cur)?)
        }
        [b'r', b'/', ..] => {
            cur.pos = cur.pos.saturating_add(2);
            Target::Revision(parse_revision(&mut cur)?)
        }
        _ => return Err(fail(LocatorErrorKind::UnknownTarget, target_at)),
    };

    if !cur.at_end() {
        let has_file = matches!(&target, Target::Revision(RevisionRef { file: Some(_), .. }));
        let kind = if cur.peek() == Some(b'#') && !has_file {
            LocatorErrorKind::FragmentWithoutPath
        } else {
            LocatorErrorKind::TrailingBytes
        };
        return Err(fail(kind, cur.pos));
    }

    Ok(Locator {
        home: AuthorityDomainId::from_array(home),
        repository: RepositoryId(repo),
        target,
    })
}

fn separator_kind(next: Option<u8>) -> LocatorErrorKind {
    match next {
        Some(b'0'..=b'9' | b'a'..=b'f') => LocatorErrorKind::BadFieldLength,
        Some(b'A'..=b'F') | None => LocatorErrorKind::BadFieldLength,
        Some(_) => LocatorErrorKind::BadHexDigit,
    }
}

fn check_prefix(bytes: &[u8]) -> Result<(), LocatorError> {
    // A scheme (`https:`, `ord:`), a protocol-relative `//host` or any input
    // not starting at `/` is a branded or host-bearing reference.
    if bytes.first() != Some(&b'/') || bytes.get(1) == Some(&b'/') {
        return Err(fail(LocatorErrorKind::BrandedScheme, 0));
    }
    let ns = RESERVED_NAMESPACE.as_bytes();
    for (index, want) in ns.iter().enumerate() {
        if bytes.get(index) != Some(want) {
            return Err(fail(LocatorErrorKind::BadPrefix, index));
        }
    }
    let prefix = LOCATOR_PREFIX.as_bytes();
    for (index, want) in prefix.iter().enumerate().skip(ns.len()) {
        if bytes.get(index) != Some(want) {
            return Err(fail(LocatorErrorKind::UnsupportedVersion, ns.len()));
        }
    }
    Ok(())
}

fn parse_change(cur: &mut Cursor<'_>) -> Result<ChangeId, LocatorError> {
    let mut out = [0u8; CHANGE_ID_LEN];
    for slot in out.iter_mut() {
        let hi = reverse_hex(cur)?;
        let lo = reverse_hex(cur)?;
        *slot = (hi << 4) | lo;
    }
    Ok(ChangeId(out))
}

fn reverse_hex(cur: &mut Cursor<'_>) -> Result<u8, LocatorError> {
    match cur.peek() {
        Some(byte @ b'k'..=b'z') => {
            cur.bump();
            Ok(b'z'.wrapping_sub(byte))
        }
        None => Err(fail(LocatorErrorKind::BadFieldLength, cur.pos)),
        Some(_) => Err(fail(LocatorErrorKind::BadChangeLetter, cur.pos)),
    }
}

fn parse_revision(cur: &mut Cursor<'_>) -> Result<RevisionRef, LocatorError> {
    let alg_at = cur.pos;
    let algorithm = match cur.rest() {
        [b's', b'h', b'a', b'3', b'8', b'4', b':', ..] => DigestAlgorithm::Sha384,
        [b's', b'h', b'a', b'5', b'1', b'2', b':', ..] => DigestAlgorithm::Sha512,
        _ => return Err(fail(LocatorErrorKind::UnknownAlgorithm, alg_at)),
    };
    cur.pos = cur.pos.saturating_add(7);

    let digest_at = cur.pos;
    let mut digest = vec![0u8; algorithm.digest_len()];
    for slot in digest.iter_mut() {
        let hi = digest_nibble(cur, digest_at)?;
        let lo = digest_nibble(cur, digest_at)?;
        *slot = (hi << 4) | lo;
    }
    // A longer hex run is a wrong length for this algorithm, not trailing data.
    if matches!(cur.peek(), Some(b'0'..=b'9' | b'a'..=b'f')) {
        return Err(fail(LocatorErrorKind::DigestLength, digest_at));
    }

    let file = if cur.rest().starts_with(b"/p/") {
        cur.pos = cur.pos.saturating_add(3);
        Some(parse_file(cur)?)
    } else {
        None
    };
    Ok(RevisionRef {
        algorithm,
        digest,
        file,
    })
}

fn digest_nibble(cur: &mut Cursor<'_>, digest_at: usize) -> Result<u8, LocatorError> {
    match cur.peek() {
        Some(b'0'..=b'9' | b'a'..=b'f') => cur.hex_nibble(),
        Some(b'A'..=b'F') => Err(fail(LocatorErrorKind::BadHexDigit, cur.pos)),
        _ => Err(fail(LocatorErrorKind::DigestLength, digest_at)),
    }
}

fn parse_file(cur: &mut Cursor<'_>) -> Result<FileRef, LocatorError> {
    let path_at = cur.pos;
    let path_bytes: &[u8] = match cur.rest().iter().position(|byte| *byte == b'#') {
        Some(hash) => cur.rest().get(..hash).unwrap_or(&[]),
        None => cur.rest(),
    };
    validate_path(path_bytes, path_at)?;
    let path = String::from_utf8_lossy(path_bytes).into_owned();
    cur.pos = cur.pos.saturating_add(path_bytes.len());

    let lines = if cur.peek() == Some(b'#') {
        Some(parse_lines(cur)?)
    } else {
        None
    };
    Ok(FileRef { path, lines })
}

/// Validates a literal path against the admission path grammar.
///
/// `base` is the offset of the path within the enclosing input, used for the
/// reported error position.
pub fn validate_path(path: &[u8], base: usize) -> Result<(), LocatorError> {
    if path.len() > MAX_LOCATOR_PATH_BYTES {
        return Err(fail(LocatorErrorKind::PathTooLong, base));
    }
    let mut start = 0usize;
    for segment in path.split(|byte| *byte == b'/') {
        let at = base.saturating_add(start);
        validate_segment(segment, at)?;
        start = start.saturating_add(segment.len()).saturating_add(1);
    }
    Ok(())
}

fn validate_segment(segment: &[u8], at: usize) -> Result<(), LocatorError> {
    if segment.is_empty() {
        return Err(fail(LocatorErrorKind::EmptySegment, at));
    }
    if let Some(bad) = segment.iter().position(
        |byte| !matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'),
    ) {
        return Err(fail(LocatorErrorKind::BadPathByte, at.saturating_add(bad)));
    }
    if segment.len() > MAX_LOCATOR_SEGMENT_BYTES {
        return Err(fail(LocatorErrorKind::SegmentTooLong, at));
    }
    if segment.last() == Some(&b'.') {
        return Err(fail(LocatorErrorKind::DotSegment, at));
    }
    if RESERVED_ALIASES
        .iter()
        .any(|alias| segment.eq_ignore_ascii_case(alias.as_bytes()))
    {
        return Err(fail(LocatorErrorKind::ReservedAlias, at));
    }
    let stem = segment
        .split(|byte| *byte == b'.')
        .next()
        .unwrap_or(segment);
    if RESERVED_DEVICE_STEMS
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device.as_bytes()))
    {
        return Err(fail(LocatorErrorKind::ReservedDeviceName, at));
    }
    Ok(())
}

fn parse_lines(cur: &mut Cursor<'_>) -> Result<LineRange, LocatorError> {
    cur.literal(b"#L", LocatorErrorKind::BadLineFragment)?;
    let start = parse_positive(cur)?;
    cur.literal(b"-L", LocatorErrorKind::BadLineFragment)?;
    let end_at = cur.pos;
    let end = parse_positive(cur)?;
    if start > end {
        return Err(fail(LocatorErrorKind::LineOrder, end_at));
    }
    Ok(LineRange { start, end })
}

fn parse_positive(cur: &mut Cursor<'_>) -> Result<u32, LocatorError> {
    let at = cur.pos;
    match cur.peek() {
        Some(b'1'..=b'9') => {}
        Some(b'0') => return Err(fail(LocatorErrorKind::LineZero, at)),
        _ => return Err(fail(LocatorErrorKind::BadLineFragment, at)),
    }
    let mut value: u64 = 0;
    let mut digits = 0usize;
    while let Some(byte @ b'0'..=b'9') = cur.peek() {
        digits = digits.saturating_add(1);
        if digits > 10 {
            return Err(fail(LocatorErrorKind::LineOverflow, at));
        }
        value = value
            .saturating_mul(10)
            .saturating_add(u64::from(byte.wrapping_sub(b'0')));
        cur.bump();
    }
    u32::try_from(value).map_err(|_| fail(LocatorErrorKind::LineOverflow, at))
}

impl fmt::Display for Locator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(LOCATOR_PREFIX)?;
        f.write_str(&self.home.hex())?;
        f.write_str("/")?;
        f.write_str(&hex_lower(&self.repository.0))?;
        f.write_str("/")?;
        match &self.target {
            Target::Change(change) => {
                f.write_str("c/")?;
                for byte in change.0 {
                    for nibble in [byte >> 4, byte & 0x0f] {
                        f.write_str(reverse_hex_char(nibble))?;
                    }
                }
            }
            Target::Revision(rev) => {
                f.write_str("r/")?;
                f.write_str(rev.algorithm.name())?;
                f.write_str(":")?;
                f.write_str(&hex_lower(&rev.digest))?;
                if let Some(file) = &rev.file {
                    f.write_str("/p/")?;
                    f.write_str(&file.path)?;
                    if let Some(lines) = file.lines {
                        write!(f, "#L{}-L{}", lines.start, lines.end)?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn reverse_hex_char(nibble: u8) -> &'static str {
    const LETTERS: [&str; 16] = [
        "z", "y", "x", "w", "v", "u", "t", "s", "r", "q", "p", "o", "n", "m", "l", "k",
    ];
    LETTERS.get(usize::from(nibble)).copied().unwrap_or("?")
}

/// Parses and checks that the input is its own canonical rendering.
///
/// Full-length validation is on the parsed canonical serialization, never on
/// a prefix lookup.
pub fn parse_canonical(input: &str) -> Result<Locator, LocatorError> {
    let locator = parse_locator(input)?;
    if locator.to_string() != input {
        return Err(fail(LocatorErrorKind::TrailingBytes, 0));
    }
    Ok(locator)
}

/// Reserved new-home resolution entry point.
///
/// M4 enables no resolver (D-02). An absent handoff refuses as
/// [`LocatorErrorKind::MissingSignedHandoff`]; any supplied handoff refuses as
/// [`LocatorErrorKind::ResolverDeferred`] because handoff proof verification
/// is M5–M8 work. Neither branch reads or changes any state.
pub fn resolve_new_home(_locator: &Locator, handoff: Option<&[u8]>) -> Result<(), LocatorError> {
    match handoff {
        None => Err(fail(LocatorErrorKind::MissingSignedHandoff, 0)),
        Some(_) => Err(fail(LocatorErrorKind::ResolverDeferred, 0)),
    }
}
