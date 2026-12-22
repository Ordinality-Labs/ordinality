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

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-13/AT-C11: envelope/v2 strict grammar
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
        fn b_at(&self, name: &str) -> usize {
            self.off(name) + 4
        }
    }

    fn merge_record() -> Vec<u8> {
        let mut v = MERGE_RECORD_TAG.to_vec();
        v.extend(e::b(b"engine"));
        v
    }

    fn env(w: usize, index: u64, merge: Vec<u8>) -> Rec {
        let prev = if index == 0 {
            vec![0; w]
        } else {
            vec![0x01; w]
        };
        Rec(vec![
            ("tag", TAG.to_vec()),
            ("index", e::u(index)),
            ("prevEntryHash", e::b(&prev)),
            ("entryID", e::b(&vec![0x02; w])),
            ("signatureHash", e::b(&vec![0x03; w])),
            ("serverTimeMs", e::u(1_700_000_000_000)),
            ("identityPosition", e::u(4)),
            ("m1Reserved", e::b(b"")),
            ("domain", e::d(0xd0)),
            ("journal", e::d(0x10)),
            ("seq", e::u(9)),
            ("repo", e::d(0x20)),
            ("mergeRecord", e::b(&merge)),
            ("evidenceRef", e::b(&vec![0x05; w])),
            ("policyRef", e::b(&vec![0x06; w])),
            ("timeRef", e::b(&vec![0x07; w])),
            ("identitySize", e::u(5)),
            ("identityRoot", e::b(&vec![0x08; w])),
        ])
    }

    fn valid() -> Vec<(Rec, NativeHash)> {
        vec![
            (env(48, 3, vec![]), NativeHash::Sha384),
            (env(48, 0, vec![]), NativeHash::Sha384),
            (env(48, 3, merge_record()), NativeHash::Sha384),
            (env(64, 3, merge_record()), NativeHash::Sha512),
            (
                env(48, 3, vec![]).with("signatureHash", e::b(b"")),
                NativeHash::Sha384,
            ),
        ]
    }

    fn err(rec: &Rec, h: NativeHash) -> (WireErrorKind, usize) {
        let e = decode(&rec.bytes(), h).expect_err("must refuse");
        (e.kind, e.offset)
    }

    const INV: WireErrorKind = WireErrorKind::InvalidValue;

    #[test]
    fn positive_decodes_every_field() {
        let env = decode(&env(48, 3, merge_record()).bytes(), NativeHash::Sha384).expect("valid");
        assert_eq!(env.index, 3);
        assert_eq!(env.entry_id, vec![0x02; 48]);
        assert_eq!(env.signature_hash, vec![0x03; 48]);
        assert_eq!(env.domain, [0xd0; 16]);
        assert_eq!(env.seq, 9);
        assert_eq!(env.merge_record, merge_record());
        assert_eq!(env.identity_root, vec![0x08; 48]);
        assert!(!env.is_generated());
        for (rec, h) in valid() {
            decode(&rec.bytes(), h).expect("valid variant");
        }
    }

    #[test]
    fn fixed_offsets_match_the_table() {
        let r = env(48, 3, vec![]);
        assert_eq!(TAG.len(), 18);
        assert_eq!(r.off("index"), 18);
        assert_eq!(r.off("prevEntryHash"), 26);
    }

    #[test]
    fn single_field_negatives() {
        let r = env(48, 3, vec![]);
        let h = NativeHash::Sha384;
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("prevEntryHash", e::b(&[1; 64])),
            ("entryID", e::b(&[1; 47])),
            ("signatureHash", e::b(&[1; 32])),
            ("m1Reserved", e::b(b"legacy-merge")),
            ("mergeRecord", e::b(&[0x44; 48])),
            ("mergeRecord", e::b(MERGE_RECORD_TAG)),
            ("mergeRecord", e::b(b"pqvcs/merge-record/v2\0xx")),
            ("evidenceRef", e::b(b"")),
            ("policyRef", e::b(&[1; 64])),
            ("timeRef", e::b(&[1; 1])),
            ("identityRoot", e::b(&[1; 49])),
        ];
        for (field, value) in cases {
            assert_eq!(
                err(&r.with(field, value), h),
                (INV, r.b_at(field)),
                "field {field}"
            );
        }
    }

    #[test]
    fn index_zero_needs_zero_prev() {
        let r = env(48, 0, vec![]).with("prevEntryHash", e::b(&[1; 48]));
        assert_eq!(err(&r, NativeHash::Sha384), (INV, r.b_at("prevEntryHash")));
    }

    #[test]
    fn width_follows_the_pinned_hash() {
        let r = env(64, 3, vec![]);
        assert_eq!(err(&r, NativeHash::Sha384), (INV, r.b_at("prevEntryHash")));
        let r = env(48, 3, vec![]);
        assert_eq!(err(&r, NativeHash::Sha512), (INV, r.b_at("prevEntryHash")));
    }

    #[test]
    fn domain_width_is_malformed_at_prefix() {
        let r = env(48, 3, vec![]).with("domain", e::b(&[0; 15]));
        assert_eq!(
            err(&r, NativeHash::Sha384),
            (WireErrorKind::Malformed, r.off("domain"))
        );
    }

    #[test]
    fn truncation_trailing_tag_and_cap() {
        for (rec, h) in valid() {
            let bytes = rec.bytes();
            for len in 0..bytes.len() {
                let e = decode(&bytes[..len], h).expect_err("truncated");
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
            let e = decode(&extra, h).expect_err("trailing");
            assert_eq!(
                (e.kind, e.offset),
                (WireErrorKind::TrailingBytes, bytes.len())
            );
        }
        let r = env(48, 3, vec![]).with("tag", b"pqvcs/envelope/v1\0".to_vec());
        assert_eq!(
            err(&r, NativeHash::Sha384),
            (WireErrorKind::UnknownRecord, 0)
        );
        let mut big = env(48, 3, vec![]).bytes();
        big.resize(MAX_ENVELOPE_BYTES + 1, 0);
        let e = decode(&big, NativeHash::Sha384).expect_err("cap");
        assert_eq!((e.kind, e.offset), (WireErrorKind::Malformed, 0));
    }

    #[test]
    fn length_overrun_is_malformed_at_prefix() {
        let r = env(48, 3, vec![]);
        let mut len = e::b(&[0; 48]);
        len[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        let bad = r.with("entryID", len);
        assert_eq!(
            err(&bad, NativeHash::Sha384),
            (WireErrorKind::Malformed, r.off("entryID"))
        );
    }

    #[test]
    fn receipt_shape() {
        let h = NativeHash::Sha384;
        let land = decode(&env(48, 3, merge_record()).bytes(), h).expect("land");
        let land_hash = vec![0x99; 48];
        let good = env(48, 4, vec![])
            .with("prevEntryHash", e::b(&land_hash))
            .with("seq", e::u(10));
        let receipt = decode(&good.bytes(), h).expect("receipt");
        assert_eq!(check_receipt(&land, &receipt, &land_hash), Ok(()));
        let cases: Vec<(&str, Vec<u8>, WireErrorKind)> = vec![
            ("index", e::u(5), WireErrorKind::MonotonicityViolation),
            ("seq", e::u(9), WireErrorKind::MonotonicityViolation),
            (
                "prevEntryHash",
                e::b(&[0x98; 48]),
                WireErrorKind::ScopeMismatch,
            ),
            ("domain", e::d(0xd1), WireErrorKind::ScopeMismatch),
            ("journal", e::d(0x11), WireErrorKind::ScopeMismatch),
            ("repo", e::d(0x21), WireErrorKind::ScopeMismatch),
            (
                "mergeRecord",
                e::b(&merge_record()),
                WireErrorKind::InvalidValue,
            ),
            (
                "evidenceRef",
                e::b(&[0x55; 48]),
                WireErrorKind::ScopeMismatch,
            ),
            ("policyRef", e::b(&[0x55; 48]), WireErrorKind::ScopeMismatch),
            ("timeRef", e::b(&[0x55; 48]), WireErrorKind::ScopeMismatch),
        ];
        for (field, value, kind) in cases {
            let bad = decode(&good.with(field, value).bytes(), h).expect("decodes");
            let e = check_receipt(&land, &bad, &land_hash).expect_err("refuse");
            assert_eq!((e.kind, e.field), (kind, field));
        }
    }
}
