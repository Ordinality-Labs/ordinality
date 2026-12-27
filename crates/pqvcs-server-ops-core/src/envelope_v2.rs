//! `pqvcs/envelope/v2`: the server envelope stored with each log entry
//! (task 1.11).
//!
//! Grammar from `docs/m4/approved-wire-table.md` section 1.11. The envelope
//! is the Merkle leaf. It carries the merge record inline (`mergeRecord` is
//! the canonical `merge-record/v1` bytes or empty) and commits to the raw
//! signature through `signatureHash`; it is the only record that does (G4).
//! The legacy M1 merge slot `m1Reserved` must be empty, so there is never a
//! second, competing merge carrier.
//!
//! Every hash field has the log's native width, which the caller pins with
//! [`NativeHash`]; nothing assumes 48 bytes. The envelope names no signing
//! profile, so there is no profile to enable here; profile admission happens
//! on the signed subject it points at. The inline merge record is checked
//! only for its exact tag; its body grammar belongs to task 1.22.
//!
//! The decoder is pure: it computes no hashes and touches no state.

use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind};

/// Exact tag including its NUL (18 bytes).
pub const TAG: &[u8] = b"pqvcs/envelope/v2\0";
/// Largest accepted envelope (rule W2).
pub const MAX_ENVELOPE_BYTES: usize = 262_144;
/// Exact tag of the only record the inline merge slot may carry.
pub const MERGE_RECORD_TAG: &[u8] = b"pqvcs/merge-record/v1\0";

/// The pinned native hash of the log this envelope belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeHash {
    /// SHA-384, 48 bytes.
    Sha384,
    /// SHA-512, 64 bytes.
    Sha512,
}

impl NativeHash {
    /// Digest width in bytes.
    pub const fn width(self) -> usize {
        match self {
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Corresponding record-codec hash algorithm identifier.
    pub const fn hash_alg(self) -> pqvcs_server_foundation::rec_codec::HashAlg {
        match self {
            Self::Sha384 => pqvcs_server_foundation::rec_codec::HashAlg::Sha384,
            Self::Sha512 => pqvcs_server_foundation::rec_codec::HashAlg::Sha512,
        }
    }
}

/// A decoded envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeV2 {
    /// Log position from 0.
    pub index: u64,
    /// Hash of the encoded envelope at `index - 1`; all zero at index 0.
    pub prev_entry_hash: Vec<u8>,
    /// H(payload).
    pub entry_id: Vec<u8>,
    /// H(raw signature bytes); empty only for generated policy output.
    pub signature_hash: Vec<u8>,
    /// Server stamp.
    pub server_time_ms: u64,
    /// Identity log position.
    pub identity_position: u64,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal.
    pub journal: [u8; 16],
    /// Journal sequence.
    pub seq: u64,
    /// Repository.
    pub repo: [u8; 16],
    /// Canonical merge-record/v1 bytes, or empty.
    pub merge_record: Vec<u8>,
    /// Evidence reference (raw native hash).
    pub evidence_ref: Vec<u8>,
    /// Policy reference (raw native hash).
    pub policy_ref: Vec<u8>,
    /// Time blob reference (raw native hash).
    pub time_ref: Vec<u8>,
    /// Identity tree size.
    pub identity_size: u64,
    /// Identity tree root.
    pub identity_root: Vec<u8>,
}

impl EnvelopeV2 {
    /// Whether the signature hash is absent (generated policy output).
    pub fn is_generated(&self) -> bool {
        self.signature_hash.is_empty()
    }
}

fn native<'a>(
    r: &mut Reader<'a>,
    width: usize,
    field: &'static str,
) -> Result<&'a [u8], WireError> {
    let bytes = r.b(field)?;
    if bytes.len() == width {
        Ok(bytes)
    } else {
        Err(r.bad(WireErrorKind::InvalidValue, field))
    }
}

/// Decodes one envelope for a log whose native hash is `hash`.
pub fn decode(bytes: &[u8], hash: NativeHash) -> Result<EnvelopeV2, WireError> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "envelope", 0));
    }
    let width = hash.width();
    let mut r = Reader::new(bytes);
    r.tag(TAG)?;
    let index = r.u("index")?;
    let prev = native(&mut r, width, "prevEntryHash")?;
    if index == 0 && prev.iter().any(|b| *b != 0) {
        return Err(r.bad(WireErrorKind::InvalidValue, "prevEntryHash"));
    }
    let prev_entry_hash = prev.to_vec();
    let entry_id = native(&mut r, width, "entryID")?.to_vec();
    let signature = r.b("signatureHash")?;
    if !signature.is_empty() && signature.len() != width {
        return Err(r.bad(WireErrorKind::InvalidValue, "signatureHash"));
    }
    let signature_hash = signature.to_vec();
    let server_time_ms = r.u("serverTimeMs")?;
    let identity_position = r.u("identityPosition")?;
    if !r.b("m1Reserved")?.is_empty() {
        return Err(r.bad(WireErrorKind::InvalidValue, "m1Reserved"));
    }
    let domain = r.d("domain")?;
    let journal = r.d("journal")?;
    let seq = r.u("seq")?;
    let repo = r.d("repo")?;
    let merge = r.b("mergeRecord")?;
    if !merge.is_empty()
        && (!merge.starts_with(MERGE_RECORD_TAG) || merge.len() == MERGE_RECORD_TAG.len())
    {
        // A reference form (a bare digest or any other carrier) is refused:
        // the slot holds the merge record bytes or nothing.
        return Err(r.bad(WireErrorKind::InvalidValue, "mergeRecord"));
    }
    let merge_record = merge.to_vec();
    let evidence_ref = native(&mut r, width, "evidenceRef")?.to_vec();
    let policy_ref = native(&mut r, width, "policyRef")?.to_vec();
    let time_ref = native(&mut r, width, "timeRef")?.to_vec();
    let identity_size = r.u("identitySize")?;
    let identity_root = native(&mut r, width, "identityRoot")?.to_vec();
    r.finish()?;
    Ok(EnvelopeV2 {
        index,
        prev_entry_hash,
        entry_id,
        signature_hash,
        server_time_ms,
        identity_position,
        domain,
        journal,
        seq,
        repo,
        merge_record,
        evidence_ref,
        policy_ref,
        time_ref,
        identity_size,
        identity_root,
    })
}

/// Checks a land receipt envelope against the land it seals (design
/// "Sealed groups"): `index = a + 1`, `prev = hash(J[a])`, `seq = a + 1`,
/// same domain, journal and repo, an empty merge slot and the same evidence,
/// policy and time references. `land_hash` is the caller-computed hash of the
/// encoded land envelope. Offsets are 0: this compares two decoded values.
pub fn check_receipt(
    land: &EnvelopeV2,
    receipt: &EnvelopeV2,
    land_hash: &[u8],
) -> Result<(), WireError> {
    let next = land.index.checked_add(1);
    let mismatch = |field| Reader::err_at(WireErrorKind::ScopeMismatch, field, 0);
    if next != Some(receipt.index) {
        return Err(Reader::err_at(
            WireErrorKind::MonotonicityViolation,
            "index",
            0,
        ));
    }
    if land.seq.checked_add(1) != Some(receipt.seq) {
        return Err(Reader::err_at(
            WireErrorKind::MonotonicityViolation,
            "seq",
            0,
        ));
    }
    if receipt.prev_entry_hash != land_hash {
        return Err(mismatch("prevEntryHash"));
    }
    if receipt.domain != land.domain {
        return Err(mismatch("domain"));
    }
    if receipt.journal != land.journal {
        return Err(mismatch("journal"));
    }
    if receipt.repo != land.repo {
        return Err(mismatch("repo"));
    }
    if !receipt.merge_record.is_empty() {
        return Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            "mergeRecord",
            0,
        ));
    }
    if receipt.evidence_ref != land.evidence_ref {
        return Err(mismatch("evidenceRef"));
    }
    if receipt.policy_ref != land.policy_ref {
        return Err(mismatch("policyRef"));
    }
    if receipt.time_ref != land.time_ref {
        return Err(mismatch("timeRef"));
    }
    Ok(())
}
