//! `pqvcs/strict-witness/v1`: an independent strict witness statement over a
//! native log head (task 1.15).
//!
//! Grammar from `docs/m4/approved-wire-table.md` section 1.15. The statement
//! is a detached object carried in capsule section 11; it never becomes an
//! entry. Its signer is an independent witness operator's ML-DSA-87 purpose
//! key, so the signed header must be the strict profile with exactly one
//! component Key_ID. A strict requirement is never downgraded: a composite
//! header is `ScopeMismatch`, never an ordinary note signature.
//!
//! The operator binding is independent of the log: the caller pins the roster
//! (epoch and each operator's strict Key_ID). An operator outside the roster,
//! a Key_ID that is not that operator's strict key, or a roster epoch other
//! than the pinned one is `ScopeMismatch`. The domain, log and kind are pinned
//! the same way, and the native root's algorithm must be the pinned native
//! hash. If the strict profile is not enabled the statement is `NotEnabled`.
//!
//! Left to the verifier: the signature, and comparing the head against a
//! verified checkpoint. The decoder is pure and touches no state.

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::wire::{Reader, SignedHeader, WireError, WireErrorKind};

/// Exact tag including its NUL (24 bytes).
pub const TAG: &[u8] = b"pqvcs/strict-witness/v1\0";
/// Largest accepted statement (rule W2).
pub const MAX_BYTES: usize = 262_144;

/// The pinned witness roster and head this statement must match.
#[derive(Debug, Clone, Copy)]
pub struct WitnessPin<'a> {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Witnessed log.
    pub log: [u8; 16],
    /// Log kind, 1..4 as checkpoint/v2.
    pub kind: u64,
    /// Native hash name of the log (`sha384` or `sha512`).
    pub native_hash: &'a [u8],
    /// Pinned roster epoch.
    pub roster_epoch: u64,
    /// Roster operators as `(operator ID, strict Key_ID)`.
    pub operators: &'a [([u8; 16], [u8; 48])],
}

/// A decoded statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictWitnessV1 {
    /// Signed header (strict, one Key_ID).
    pub header: SignedHeader,
    /// Operator ID.
    pub operator: [u8; 16],
    /// Roster epoch.
    pub roster_epoch: u64,
    /// Domain.
    pub domain: [u8; 16],
    /// Log.
    pub log: [u8; 16],
    /// Kind.
    pub kind: u64,
    /// Tree size.
    pub size: u64,
    /// Native root `ID`.
    pub native_root: (Vec<u8>, Vec<u8>),
    /// Journal cut size.
    pub cut_size: u64,
    /// Journal cut root `ID`.
    pub cut_root: (Vec<u8>, Vec<u8>),
    /// `ID` of the native head (checkpoint) payload.
    pub native_head_payload: (Vec<u8>, Vec<u8>),
    /// Publication origin.
    pub origin: Vec<u8>,
    /// Publication position.
    pub publication_position: u64,
    /// Digest of the note body.
    pub note_body_digest: Vec<u8>,
}

fn invalid(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::InvalidValue, field)
}

/// Byte offsets needed to report pin-validation failures at the same fields
/// as the original intertwined decoder.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StrictWitnessOffsets {
    key_id: usize,
    operator: usize,
    roster_epoch: usize,
    domain: usize,
    log: usize,
    kind: usize,
    native_root: usize,
}

/// A structurally decoded statement whose scope pins have not yet been checked.
#[derive(Debug)]
#[doc(hidden)]
pub struct UnpinnedStrictWitness {
    /// Decoded statement.
    #[doc(hidden)]
    pub statement: StrictWitnessV1,
    /// Field offsets for pin validation.
    pub(crate) offsets: StrictWitnessOffsets,
}

fn scope_at(field: &'static str, offset: usize) -> WireError {
    Reader::err_at(WireErrorKind::ScopeMismatch, field, offset)
}

/// Decodes the complete statement grammar without validating caller-pinned
/// scope.  Structural errors therefore cannot be hidden by an unrelated pin.
#[doc(hidden)]
pub fn decode_unpinned(
    bytes: &[u8],
    enabled: &ProfileSet,
) -> Result<UnpinnedStrictWitness, WireError> {
    if bytes.len() > MAX_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "statement", 0));
    }
    let mut r = Reader::new(bytes);
    r.tag(TAG)?;
    let profile_at = r.pos().saturating_add(4);
    let header = r.signed_header(enabled)?;
    if header.profile != Profile::Strict {
        return Err(Reader::err_at(
            WireErrorKind::ScopeMismatch,
            "sh.profile",
            profile_at,
        ));
    }
    let key_id_at = r.last_content();
    let operator = r.d("operator")?;
    let operator_at = r.last_content();
    let roster_epoch = r.u("rosterEpoch")?;
    let roster_epoch_at = r.last_content();
    let domain = r.d("domain")?;
    let domain_at = r.last_content();
    let log = r.d("log")?;
    let log_at = r.last_content();
    let kind = r.u("kind")?;
    let kind_at = r.last_content();
    if !(1..=4).contains(&kind) {
        return Err(invalid(&r, "kind"));
    }
    let size = r.u("size")?;
    let root_at = r.pos().saturating_add(4);
    let native_root = r.id("nativeRoot")?;
    let cut_size = r.u("cutSize")?;
    let cut_root = r.id("cutRoot")?;
    let native_head_payload = r.id("nativeHeadPayload")?;
    let origin = r.b("origin")?;
    if origin.is_empty() {
        return Err(invalid(&r, "origin"));
    }
    let origin = origin.to_vec();
    let publication_position = r.u("publicationPosition")?;
    let note_body_digest = r.digest("noteBodyDigest")?.to_vec();
    r.finish()?;
    Ok(UnpinnedStrictWitness {
        statement: StrictWitnessV1 {
            header,
            operator,
            roster_epoch,
            domain,
            log,
            kind,
            size,
            native_root,
            cut_size,
            cut_root,
            native_head_payload,
            origin,
            publication_position,
            note_body_digest,
        },
        offsets: StrictWitnessOffsets {
            key_id: key_id_at,
            operator: operator_at,
            roster_epoch: roster_epoch_at,
            domain: domain_at,
            log: log_at,
            kind: kind_at,
            native_root: root_at,
        },
    })
}

/// Validates a structurally decoded statement against the pinned roster and head.
#[doc(hidden)]
pub fn validate_unpinned(
    decoded: &UnpinnedStrictWitness,
    pin: &WitnessPin<'_>,
) -> Result<(), WireError> {
    let statement = &decoded.statement;
    let offsets = decoded.offsets;
    let strict_key = pin
        .operators
        .iter()
        .find(|(id, _)| *id == statement.operator)
        .map(|(_, key)| key)
        .ok_or_else(|| scope_at("operator", offsets.operator))?;
    if statement.header.key_ids.first() != Some(strict_key) {
        return Err(scope_at("sh.keyId", offsets.key_id));
    }
    if statement.roster_epoch != pin.roster_epoch {
        return Err(scope_at("rosterEpoch", offsets.roster_epoch));
    }
    if statement.domain != pin.domain {
        return Err(scope_at("domain", offsets.domain));
    }
    if statement.log != pin.log {
        return Err(scope_at("log", offsets.log));
    }
    if statement.kind != pin.kind {
        return Err(scope_at("kind", offsets.kind));
    }
    if statement.native_root.0 != pin.native_hash {
        return Err(scope_at("nativeRoot", offsets.native_root));
    }
    Ok(())
}

/// Decodes a statement against the pinned roster and head.
pub fn decode(
    bytes: &[u8],
    enabled: &ProfileSet,
    pin: &WitnessPin<'_>,
) -> Result<StrictWitnessV1, WireError> {
    let decoded = decode_unpinned(bytes, enabled)?;
    validate_unpinned(&decoded, pin)?;
    Ok(decoded.statement)
}
