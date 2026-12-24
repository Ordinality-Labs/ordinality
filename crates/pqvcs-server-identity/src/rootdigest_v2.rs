//! `pqvcs/rootdigest/v2`: the purpose-separated record a root signs
//! (task 1.13).
//!
//! Grammar from `docs/m4/approved-wire-table.md` section 1.13: `tag` at
//! 0..19, `U(purpose)` at 20..27, `B(payload)` at 28, end `32 + len(payload)`.
//! The root signs SHA-384 of the whole record (the caller hashes; this crate
//! computes no hashes). The record is a signature-input field and is never
//! stored as an entry.
//!
//! Purposes never cross-sign: a certificate digest (1), a genesis digest (2),
//! a successor-root transition (3) and a release manifest (4) are separate
//! types. The payload must have the type its purpose names; a mismatch is
//! `ScopeMismatch` at the payload's first byte (offset 32). Payload types are
//! recognised by their exact tag; purpose 2 also requires the authority
//! event's `type` to be 0 (genesis). The successor-root payload `R` has no
//! tag, so purpose 3 refuses any payload that starts with a `pqvcs/` tag.
//!
//! The record names no signing profile, so there is no profile to enable here;
//! the root's own profile is pinned by genesis.

use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind};

/// Exact tag including its NUL (20 bytes).
pub const TAG: &[u8] = b"pqvcs/rootdigest/v2\0";
/// Offset of the last byte of `purpose`.
pub const PURPOSE_DECISIVE_OFFSET: usize = 27;
/// Offset of the first payload byte.
pub const PAYLOAD_OFFSET: usize = 32;
/// Largest accepted payload: the authority-event cap (rule W1).
pub const MAX_PAYLOAD_BYTES: usize = 1_048_568;

const LOGKEYCERT_TAG: &[u8] = b"pqvcs/logkeycert/v2\0";
const AUTHORITY_EVENT_TAG: &[u8] = b"pqvcs/authority-event/v1\0";
const RELEASE_MANIFEST_TAG: &[u8] = b"pqvcs/release-manifest/v1\0";
const TAG_PREFIX: &[u8] = b"pqvcs/";
/// Bytes 25..33 of an authority event hold `U(type)`.
const EVENT_TYPE_RANGE: std::ops::Range<usize> = 25..33;

/// The closed purpose discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RootPurpose {
    /// 1: a `logkeycert/v2` certificate payload.
    LogCertificate,
    /// 2: an `authority-event/v1` genesis payload.
    AuthorityGenesis,
    /// 3: a successor-root transition `R`.
    SuccessorRoot,
    /// 4: a `release-manifest/v1` payload.
    ReleaseManifest,
}

impl RootPurpose {
    /// Wire value.
    pub const fn value(self) -> u64 {
        match self {
            Self::LogCertificate => 1,
            Self::AuthorityGenesis => 2,
            Self::SuccessorRoot => 3,
            Self::ReleaseManifest => 4,
        }
    }

    /// Maps a wire value.
    pub const fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::LogCertificate),
            2 => Some(Self::AuthorityGenesis),
            3 => Some(Self::SuccessorRoot),
            4 => Some(Self::ReleaseManifest),
            _ => None,
        }
    }

    fn payload_matches(self, payload: &[u8]) -> bool {
        match self {
            Self::LogCertificate => payload.starts_with(LOGKEYCERT_TAG),
            Self::AuthorityGenesis => {
                payload.starts_with(AUTHORITY_EVENT_TAG)
                    && payload.get(EVENT_TYPE_RANGE) == Some(&[0u8; 8][..])
            }
            Self::SuccessorRoot => !payload.is_empty() && !payload.starts_with(TAG_PREFIX),
            Self::ReleaseManifest => payload.starts_with(RELEASE_MANIFEST_TAG),
        }
    }
}

/// A decoded root digest record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootDigestV2 {
    /// Purpose.
    pub purpose: RootPurpose,
    /// Exact payload bytes.
    pub payload: Vec<u8>,
}

/// Decodes a record. When `expected` is given, a different (valid) purpose
/// is `ScopeMismatch` at the purpose's decisive byte.
pub fn decode(bytes: &[u8], expected: Option<RootPurpose>) -> Result<RootDigestV2, WireError> {
    let mut r = Reader::new(bytes);
    r.tag(TAG)?;
    let raw = r.u("purpose")?;
    let purpose =
        RootPurpose::from_u64(raw).ok_or_else(|| r.bad(WireErrorKind::InvalidValue, "purpose"))?;
    if expected.is_some_and(|want| want != purpose) {
        return Err(r.bad(WireErrorKind::ScopeMismatch, "purpose"));
    }
    let payload = r.b("payload")?;
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(r.bad_start(WireErrorKind::Malformed, "payload"));
    }
    if !purpose.payload_matches(payload) {
        return Err(r.bad(WireErrorKind::ScopeMismatch, "payload"));
    }
    let payload = payload.to_vec();
    r.finish()?;
    Ok(RootDigestV2 { purpose, payload })
}

/// Builds the exact record a root signs for `purpose` over `payload`,
/// refusing a payload of the wrong type the same way [`decode`] does.
pub fn encode(purpose: RootPurpose, payload: &[u8]) -> Result<Vec<u8>, WireError> {
    let too_big = Reader::err_at(
        WireErrorKind::Malformed,
        "payload",
        PURPOSE_DECISIVE_OFFSET.saturating_add(1),
    );
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(too_big);
    }
    if !purpose.payload_matches(payload) {
        return Err(Reader::err_at(
            WireErrorKind::ScopeMismatch,
            "payload",
            PAYLOAD_OFFSET,
        ));
    }
    let len = u32::try_from(payload.len()).map_err(|_| too_big)?;
    let mut out = Vec::with_capacity(PAYLOAD_OFFSET.saturating_add(payload.len()));
    out.extend_from_slice(TAG);
    out.extend_from_slice(&purpose.value().to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}
