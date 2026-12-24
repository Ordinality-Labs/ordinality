//! `pqvcs/land-receipt/v1`: the signed land receipt (task 1.53).
//!
//! Grammar from `docs/m4/approved-wire-table.md` (`land-receipt/v1`) and
//! design.md "Sealed groups". The payload is signed by a Repo log key
//! (usage bit 1) over the journal prefix that ends at the land event; it is
//! API and offline evidence, never a log entry.
//!
//! Checked here: the signed header (profile enabled, algorithm, Key_ID
//! count), the external pin (domain, repo, journal log, repo log), the
//! closed time tier (`1` OperatorBoundedTime; `2` is reserved and refused as
//! `NotEnabled`), the closed state (`1` DurableCommitted), the prefix size
//! `seq + 1`, and that `commitMs + M` does not overflow. [`check_land`]
//! binds a decoded receipt to the land envelope it covers.
//!
//! Left to the verifier: the signature, certificate usage and epoch, and
//! proofs. The decoder is pure: it computes no hashes and touches no state.

use crate::envelope_v2::EnvelopeV2;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::wire::{Reader, SignedHeader, WireError, WireErrorKind};

/// Exact tag including its NUL (22 bytes).
pub const TAG: &[u8] = b"pqvcs/land-receipt/v1\0";
/// Largest accepted payload (rule W2).
pub const MAX_BYTES: usize = 262_144;
/// Time tier 1: operator-bounded time.
pub const TIER_OPERATOR_BOUNDED: u64 = 1;
/// State 1: durably committed.
pub const STATE_DURABLE_COMMITTED: u64 = 1;

/// The externally pinned scope of the receipt being checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptPin {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository.
    pub repo: [u8; 16],
    /// Authority journal log.
    pub journal_log: [u8; 16],
    /// Repo log.
    pub repo_log: [u8; 16],
}

/// A native-hash `ID`: algorithm name and digest.
pub type Id = (Vec<u8>, Vec<u8>);

/// A decoded land receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandReceiptV1 {
    /// Signed header.
    pub header: SignedHeader,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository.
    pub repo: [u8; 16],
    /// Authority journal log.
    pub journal_log: [u8; 16],
    /// Repo log.
    pub repo_log: [u8; 16],
    /// Journal sequence of the land event.
    pub seq: u64,
    /// Position in the repo log.
    pub index: u64,
    /// Entry ID of the land.
    pub entry: Id,
    /// Result tree.
    pub tree: Id,
    /// Hash of the land envelope.
    pub envelope: Id,
    /// Journal prefix size; always `seq + 1`.
    pub prefix_size: u64,
    /// Journal prefix root; excludes the receipt.
    pub prefix_root: Id,
    /// Certificate payload ID of the signing Repo log key.
    pub cert: [u8; 48],
    /// Certificate epoch.
    pub epoch: u64,
    /// Commit time in ms.
    pub commit_ms: u64,
    /// Exact policy maximum delay in ms.
    pub max_delay_ms: u64,
    /// Time tier (always 1 once decoded).
    pub tier: u64,
    /// State (always 1 once decoded).
    pub state: u64,
}

impl LandReceiptV1 {
    /// The witnessing deadline `commitMs + M`; equality is due.
    pub fn deadline_ms(&self) -> u64 {
        self.commit_ms.saturating_add(self.max_delay_ms)
    }
}

/// Decodes a land receipt payload for the pinned scope.
pub fn decode(
    bytes: &[u8],
    enabled: &ProfileSet,
    pin: &ReceiptPin,
) -> Result<LandReceiptV1, WireError> {
    if bytes.len() > MAX_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "payload", 0));
    }
    let mut r = Reader::new(bytes);
    r.tag(TAG)?;
    let header = r.signed_header(enabled)?;
    let domain = r.d("domain")?;
    if domain != pin.domain {
        return Err(r.bad(WireErrorKind::ScopeMismatch, "domain"));
    }
    let repo = r.d("repo")?;
    if repo != pin.repo {
        return Err(r.bad(WireErrorKind::ScopeMismatch, "repo"));
    }
    let journal_log = r.d("journalLog")?;
    if journal_log != pin.journal_log {
        return Err(r.bad(WireErrorKind::ScopeMismatch, "journalLog"));
    }
    let repo_log = r.d("repoLog")?;
    if repo_log != pin.repo_log {
        return Err(r.bad(WireErrorKind::ScopeMismatch, "repoLog"));
    }
    let seq = r.u("seq")?;
    let index = r.u("index")?;
    let entry = r.id("entry")?;
    let tree = r.id("tree")?;
    let envelope = r.id("env")?;
    let prefix_size = r.u("size")?;
    if seq.checked_add(1) != Some(prefix_size) {
        return Err(r.bad(WireErrorKind::InvalidValue, "size"));
    }
    let prefix_root = r.id("root")?;
    let cert = r.k("cert")?;
    let epoch = r.u("epoch")?;
    let commit_ms = r.u("commitMs")?;
    let max_delay_ms = r.u("M")?;
    if commit_ms.checked_add(max_delay_ms).is_none() {
        return Err(r.bad(WireErrorKind::InvalidValue, "M"));
    }
    let tier = r.u("tier")?;
    match tier {
        TIER_OPERATOR_BOUNDED => {}
        2 => return Err(r.bad(WireErrorKind::NotEnabled, "tier")),
        _ => return Err(r.bad(WireErrorKind::InvalidValue, "tier")),
    }
    let state = r.u("state")?;
    if state != STATE_DURABLE_COMMITTED {
        return Err(r.bad(WireErrorKind::InvalidValue, "state"));
    }
    r.finish()?;
    Ok(LandReceiptV1 {
        header,
        domain,
        repo,
        journal_log,
        repo_log,
        seq,
        index,
        entry,
        tree,
        envelope,
        prefix_size,
        prefix_root,
        cert,
        epoch,
        commit_ms,
        max_delay_ms,
        tier,
        state,
    })
}

/// Binds a receipt to the land envelope it covers. `land_hash` is the
/// caller-computed hash of the encoded land envelope. A different scope or
/// entry is `ScopeMismatch`; a different sequence is `MonotonicityViolation`.
/// Offsets are 0: this compares decoded values.
pub fn check_land(
    receipt: &LandReceiptV1,
    land: &EnvelopeV2,
    land_hash: &[u8],
) -> Result<(), WireError> {
    let at = |kind, field| Reader::err_at(kind, field, 0);
    if receipt.domain != land.domain {
        return Err(at(WireErrorKind::ScopeMismatch, "domain"));
    }
    if receipt.repo != land.repo {
        return Err(at(WireErrorKind::ScopeMismatch, "repo"));
    }
    if receipt.journal_log != land.journal {
        return Err(at(WireErrorKind::ScopeMismatch, "journalLog"));
    }
    if receipt.seq != land.seq {
        return Err(at(WireErrorKind::MonotonicityViolation, "seq"));
    }
    if receipt.index != land.index {
        return Err(at(WireErrorKind::MonotonicityViolation, "index"));
    }
    if receipt.entry.1 != land.entry_id {
        return Err(at(WireErrorKind::ScopeMismatch, "entry"));
    }
    if receipt.envelope.1 != land_hash {
        return Err(at(WireErrorKind::ScopeMismatch, "env"));
    }
    Ok(())
}
