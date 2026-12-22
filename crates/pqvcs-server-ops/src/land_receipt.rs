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

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-08/AT-13: land-receipt/v1 strict grammar
    use super::*;
    use pqvcs_wire_test_support::wire as e;

    #[derive(Clone)]
    struct Rec(Vec<(&'static str, Vec<u8>)>);

    impl Rec {
        fn bytes(&self) -> Vec<u8> {
            self.0.iter().flat_map(|(_, v)| v.clone()).collect()
        }
        fn off(&self, name: &str) -> usize {
            let mut at = 0;
            for (n, v) in &self.0 {
                if *n == name {
                    return at;
                }
                at += v.len();
            }
            panic!("no field {name}");
        }
        fn with(&self, name: &str, value: Vec<u8>) -> Rec {
            let mut out = self.clone();
            out.0.iter_mut().find(|(n, _)| *n == name).expect("field").1 = value;
            out
        }
        fn u_at(&self, name: &str) -> usize {
            self.off(name) + 7
        }
        fn b_at(&self, name: &str) -> usize {
            self.off(name) + 4
        }
    }

    fn receipt() -> Rec {
        Rec(vec![
            ("tag", TAG.to_vec()),
            ("SH", e::sh_composite(0x01)),
            ("domain", e::d(0xd0)),
            ("repo", e::d(0xa0)),
            ("journalLog", e::d(0x10)),
            ("repoLog", e::d(0x11)),
            ("seq", e::u(41)),
            ("index", e::u(6)),
            ("entry", e::id384(0x20)),
            ("tree", e::id384(0x21)),
            ("env", e::id384(0x22)),
            ("size", e::u(42)),
            ("root", e::id384(0x23)),
            ("cert", e::k(0x30)),
            ("epoch", e::u(3)),
            ("commitMs", e::u(1_000)),
            ("M", e::u(500)),
            ("tier", e::u(1)),
            ("state", e::u(1)),
        ])
    }

    fn pin() -> ReceiptPin {
        ReceiptPin {
            domain: [0xd0; 16],
            repo: [0xa0; 16],
            journal_log: [0x10; 16],
            repo_log: [0x11; 16],
        }
    }

    fn err(rec: &Rec) -> (WireErrorKind, usize) {
        let e = decode(&rec.bytes(), &ProfileSet::all(), &pin()).expect_err("must refuse");
        (e.kind, e.offset)
    }

    const INV: WireErrorKind = WireErrorKind::InvalidValue;
    const SCOPE: WireErrorKind = WireErrorKind::ScopeMismatch;

    #[test]
    fn positive_decodes_every_field_and_header_is_168_bytes() {
        assert_eq!(e::sh_composite(1).len(), 168);
        let r = decode(&receipt().bytes(), &ProfileSet::all(), &pin()).expect("valid");
        assert_eq!((r.seq, r.index, r.prefix_size, r.epoch), (41, 6, 42, 3));
        assert_eq!(r.entry, (b"sha384".to_vec(), vec![0x20; 48]));
        assert_eq!(r.deadline_ms(), 1_500);
        assert_eq!((r.tier, r.state), (1, 1));
        assert_eq!(r.header.key_ids.len(), 2);
    }

    #[test]
    fn single_field_negatives_report_exact_positions() {
        let r = receipt();
        let cases: Vec<(&str, Vec<u8>, WireErrorKind, usize)> = vec![
            ("domain", e::d(0xd1), SCOPE, r.b_at("domain")),
            ("repo", e::d(0xa1), SCOPE, r.b_at("repo")),
            ("journalLog", e::d(0x12), SCOPE, r.b_at("journalLog")),
            ("repoLog", e::d(0x13), SCOPE, r.b_at("repoLog")),
            ("size", e::u(41), INV, r.u_at("size")),
            ("size", e::u(43), INV, r.u_at("size")),
            ("tier", e::u(2), WireErrorKind::NotEnabled, r.u_at("tier")),
            ("tier", e::u(0), INV, r.u_at("tier")),
            ("tier", e::u(3), INV, r.u_at("tier")),
            ("state", e::u(0), INV, r.u_at("state")),
            ("state", e::u(2), INV, r.u_at("state")),
            ("M", e::u(u64::MAX), INV, r.u_at("M")),
            (
                "cert",
                e::b(&[0; 16]),
                WireErrorKind::Malformed,
                r.off("cert"),
            ),
            ("entry", e::b(b"md5"), INV, r.b_at("entry")),
        ];
        for (field, value, kind, at) in cases {
            assert_eq!(err(&r.with(field, value)), (kind, at), "field {field}");
        }
    }

    #[test]
    fn size_check_survives_u64_max_seq() {
        let r = receipt().with("seq", e::u(u64::MAX)).with("size", e::u(0));
        assert_eq!(err(&r), (INV, r.u_at("size")));
    }

    #[test]
    fn inactive_profile_is_not_enabled() {
        let only_strict = ProfileSet::singleton(pqvcs_server_foundation::config::Profile::Strict);
        let e = decode(&receipt().bytes(), &only_strict, &pin()).expect_err("off");
        assert_eq!(
            (e.kind, e.offset),
            (WireErrorKind::NotEnabled, receipt().b_at("SH"))
        );
    }

    #[test]
    fn truncation_trailing_and_tag() {
        let bytes = receipt().bytes();
        for len in 0..bytes.len() {
            let e = decode(&bytes[..len], &ProfileSet::all(), &pin()).expect_err("short");
            assert!(
                matches!(
                    e.kind,
                    WireErrorKind::Truncated
                        | WireErrorKind::Malformed
                        | WireErrorKind::UnknownRecord
                ),
                "len {len}: {e}"
            );
        }
        let mut extra = bytes.clone();
        extra.push(0);
        let e = decode(&extra, &ProfileSet::all(), &pin()).expect_err("trailing");
        assert_eq!(
            (e.kind, e.offset),
            (WireErrorKind::TrailingBytes, bytes.len())
        );
        let r = receipt().with("tag", b"pqvcs/land-receipt/v2\0".to_vec());
        assert_eq!(err(&r), (WireErrorKind::UnknownRecord, 0));
    }

    fn land() -> EnvelopeV2 {
        EnvelopeV2 {
            index: 6,
            prev_entry_hash: vec![0; 48],
            entry_id: vec![0x20; 48],
            signature_hash: vec![0x40; 48],
            server_time_ms: 1_000,
            identity_position: 1,
            domain: [0xd0; 16],
            journal: [0x10; 16],
            seq: 41,
            repo: [0xa0; 16],
            merge_record: Vec::new(),
            evidence_ref: vec![1; 48],
            policy_ref: vec![2; 48],
            time_ref: vec![3; 48],
            identity_size: 2,
            identity_root: vec![4; 48],
        }
    }

    #[test]
    fn check_land_binds_scope_entry_and_position() {
        let r = decode(&receipt().bytes(), &ProfileSet::all(), &pin()).expect("valid");
        let hash = vec![0x22; 48];
        assert_eq!(check_land(&r, &land(), &hash), Ok(()));
        let refuse = |l: EnvelopeV2, h: &[u8]| check_land(&r, &l, h).expect_err("refused");
        let mut l = land();
        l.seq = 40;
        assert_eq!(refuse(l, &hash).kind, WireErrorKind::MonotonicityViolation);
        let mut l = land();
        l.index = 5;
        assert_eq!(refuse(l, &hash).kind, WireErrorKind::MonotonicityViolation);
        let mut l = land();
        l.entry_id = vec![0x99; 48];
        assert_eq!(refuse(l, &hash).kind, SCOPE);
        let mut l = land();
        l.repo = [0xa1; 16];
        assert_eq!(refuse(l, &hash).kind, SCOPE);
        assert_eq!(refuse(land(), &[0x55; 48]).kind, SCOPE);
    }
}
