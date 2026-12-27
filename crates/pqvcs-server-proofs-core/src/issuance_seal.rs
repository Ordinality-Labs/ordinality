//! Issuance seal binding (task 1.64): the type 10 `IssuanceSealed` event, the
//! receipt envelope it carries and the land receipt, checked against the land
//! event they seal.
//!
//! Wire grammar lives elsewhere: the event in [`pqvcs_server_identity::authority_event`]
//! (`U(landSeq) || B(receiptEnvelope)`), the envelope in
//! [`pqvcs_server_ops_core::envelope_v2`] and the receipt in [`pqvcs_server_ops_core::land_receipt`]. This
//! module joins them (design "Sealed groups"):
//!
//! - the land event is a `RepoAccepted` (type 2); an artifact has no seal;
//! - the seal is present and sits at `landSeq + 1`, in the same domain;
//! - the receipt envelope decodes, and [`envelope_v2::check_receipt`] holds
//!   against the land envelope: index, `prev = hash(land)`, seq, scope, empty
//!   merge slot and the same evidence, policy and time references;
//! - the signed receipt names the same land (`land_receipt::check_land`) and
//!   the exact journal prefix: size `a + 1` and the caller-computed prefix
//!   root through the land, which excludes the receipt and the seal;
//! - the envelope commits to the receipt payload (`entryID`) and to the exact
//!   signature (`signatureHash`), both hashed by the caller.
//!
//! A missing seal and a seal at another position are both `NonAdjacentSeal`.
//! The check borrows every input and returns the decoded receipt envelope, so
//! a refusal cannot change a payload ID or any stored state. The core has no
//! hash function: every hash is supplied by the caller.

use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind};
use pqvcs_server_identity::authority_event::{
    AuthorityEvent, Body, EventType, TYPE_DECISIVE_OFFSET,
};
use pqvcs_server_ops_core::envelope_v2::{self, EnvelopeV2, NativeHash};
use pqvcs_server_ops_core::land_receipt::{self, LandReceiptV1};

/// Offset of the first content byte of `domain` in every authority event.
const DOMAIN_CONTENT_OFFSET: usize = 37;
/// Offset of the `N` prefix of `prevHeaderHash`.
const PREV_PREFIX_OFFSET: usize = 61;

/// Everything the seal check compares. All hashes are caller-computed.
#[derive(Debug, Clone, Copy)]
pub struct SealCheck<'a> {
    /// The land event at journal position `a`.
    pub land_event: &'a AuthorityEvent,
    /// The land's envelope.
    pub land_envelope: &'a EnvelopeV2,
    /// Hash of the encoded land envelope.
    pub land_hash: &'a [u8],
    /// The event found at `a + 1`, or `None` when the journal ends at the land.
    pub seal: Option<&'a AuthorityEvent>,
    /// The decoded signed receipt payload.
    pub receipt: &'a LandReceiptV1,
    /// Native hash of the log.
    pub native: NativeHash,
    /// H(receipt payload): must equal the receipt envelope's `entryID`.
    pub receipt_payload_hash: &'a [u8],
    /// H(exact receipt signature bytes): must equal `signatureHash`.
    pub receipt_signature_hash: &'a [u8],
    /// Journal prefix root through the land: must equal the receipt's `root`.
    pub prefix_root: &'a [u8],
}

fn at(kind: WireErrorKind, field: &'static str, offset: usize) -> WireError {
    Reader::err_at(kind, field, offset)
}

/// Checks the seal and returns the decoded receipt envelope.
pub fn check_seal(c: &SealCheck<'_>) -> Result<EnvelopeV2, WireError> {
    let land = c.land_event;
    if land.event_type != EventType::RepoAccepted {
        return Err(at(
            WireErrorKind::InvalidValue,
            "land",
            TYPE_DECISIVE_OFFSET,
        ));
    }
    let Some(seal) = c.seal else {
        return Err(at(WireErrorKind::NonAdjacentSeal, "seal", 0));
    };
    let Body::IssuanceSealed {
        land_seq,
        receipt_envelope,
    } = &seal.body
    else {
        return Err(at(
            WireErrorKind::NonAdjacentSeal,
            "seal",
            TYPE_DECISIVE_OFFSET,
        ));
    };
    let prefix_len = seal.prev_header_hash.len();
    let land_seq_at = PREV_PREFIX_OFFSET
        .saturating_add(4)
        .saturating_add(prefix_len)
        .saturating_add(7);
    if seal.domain != land.domain {
        return Err(at(
            WireErrorKind::ScopeMismatch,
            "domain",
            DOMAIN_CONTENT_OFFSET,
        ));
    }
    if land.seq.checked_add(1) != Some(seal.seq) || *land_seq != land.seq {
        return Err(at(WireErrorKind::NonAdjacentSeal, "landSeq", land_seq_at));
    }
    // The envelope bytes start after the landSeq `U` and the `N` prefix.
    let envelope_at = land_seq_at.saturating_add(1).saturating_add(4);
    let envelope = envelope_v2::decode(receipt_envelope, c.native).map_err(|mut e| {
        e.offset = e.offset.saturating_add(envelope_at);
        e
    })?;
    if c.land_envelope.seq != land.seq || c.land_envelope.domain != land.domain {
        return Err(at(WireErrorKind::ScopeMismatch, "landEnvelope", 0));
    }
    envelope_v2::check_receipt(c.land_envelope, &envelope, c.land_hash)?;
    land_receipt::check_land(c.receipt, c.land_envelope, c.land_hash)?;
    if c.receipt.prefix_size != seal.seq || c.receipt.prefix_root.1 != c.prefix_root {
        return Err(at(WireErrorKind::ScopeMismatch, "root", 0));
    }
    if envelope.entry_id != c.receipt_payload_hash {
        return Err(at(WireErrorKind::ScopeMismatch, "entryID", 0));
    }
    if envelope.signature_hash.is_empty() || envelope.signature_hash != c.receipt_signature_hash {
        return Err(at(WireErrorKind::ScopeMismatch, "signatureHash", 0));
    }
    Ok(envelope)
}
