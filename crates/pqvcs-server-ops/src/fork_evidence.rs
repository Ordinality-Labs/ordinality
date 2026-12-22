//! `fork-evidence/v1` (task 1.26): proof that one log published two
//! incompatible signed commitments.
//!
//! ```text
//! tag(fork-evidence/v1) + SH + D(domain) + B(origin) + U(kind) + B(left) + B(right)
//! ```
//!
//! `kind` 1 is two signed native heads of the same log and size with
//! incompatible roots; kind 2 is two witnessed notes of the same origin and
//! size with incompatible roots. `left < right` bytewise. Each nested item is
//! validated at its own lifecycle, independent of the reporter, through
//! [`ForkEvidence::check_nested`]. Missing consistency data is never fork
//! proof: an unresolved side yields `Incomplete`, not a verdict.
//!
//! Wire table row 1.26; design.md "Core dictionary". Status `core`; signed by
//! an enrolled reporter, so admission is by the signed header's profile only.

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_u64, Reader, RecordError, RecordErrorKind, SignedHeader,
    MAX_RECORD_BYTES,
};

/// The exact tag, including the terminal NUL (23 bytes).
pub const TAG: &[u8] = b"pqvcs/fork-evidence/v1\0";
/// Largest origin in bytes (table bound W5).
pub const MAX_ORIGIN_BYTES: usize = 4096;

/// What the two nested items are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ForkKind {
    /// Two signed native heads, same log and size, incompatible root.
    SignedHeads = 1,
    /// Two witnessed notes, same origin and size, incompatible root.
    WitnessedNotes = 2,
}

/// A decoded `fork-evidence/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkEvidence {
    /// Signed header of the reporter.
    pub header: SignedHeader,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Log or note origin the evidence is about.
    pub origin: Vec<u8>,
    /// Evidence kind.
    pub kind: ForkKind,
    /// Lexicographically smaller nested item.
    pub left: Vec<u8>,
    /// Lexicographically larger nested item.
    pub right: Vec<u8>,
}

/// The facts a caller learned by validating one nested item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedHead {
    /// Origin or log named by the item.
    pub origin: Vec<u8>,
    /// Tree size.
    pub size: u64,
    /// Root hash.
    pub root: Vec<u8>,
}

/// Result of validating one nested item at its own lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NestedLookup {
    /// The item or its inputs are not available.
    Missing,
    /// The item is present and fails its own validation.
    Invalid,
    /// The item is valid.
    Head(NestedHead),
}

impl ForkEvidence {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let header = r.signed_header()?;
        let domain = r.d()?;
        let origin = r.b_max(MAX_ORIGIN_BYTES)?;
        if origin.bytes.is_empty() {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                origin.start,
            ));
        }
        let kind = match r.u64_in(&[1, 2])? {
            1 => ForkKind::SignedHeads,
            _ => ForkKind::WitnessedNotes,
        };
        let left = r.b_max(MAX_RECORD_BYTES)?;
        let right = r.b_max(MAX_RECORD_BYTES)?;
        if left.bytes.is_empty() || left.bytes >= right.bytes {
            return Err(RecordError::new(RecordErrorKind::InvalidValue, left.start));
        }
        r.finish()?;
        Ok(Self {
            header,
            domain,
            origin: origin.bytes.to_vec(),
            kind,
            left: left.bytes.to_vec(),
            right: right.bytes.to_vec(),
        })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        put_b(&mut out, &self.domain)?;
        put_b(&mut out, &self.origin)?;
        put_u64(&mut out, self.kind as u64);
        put_b(&mut out, &self.left)?;
        put_b(&mut out, &self.right)?;
        Ok(out)
    }

    /// Admission: the reporter's profile must be active. An inactive profile is
    /// never admitted.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), RecordError> {
        self.header.admit(active)
    }

    fn item_offsets(&self) -> Result<(usize, usize), RecordError> {
        let mut prefix = Vec::from(TAG);
        self.header.encode(&mut prefix)?;
        put_b(&mut prefix, &self.domain)?;
        put_b(&mut prefix, &self.origin)?;
        put_u64(&mut prefix, 0);
        let left = prefix.len().saturating_add(4);
        let right = left.saturating_add(self.left.len()).saturating_add(4);
        Ok((left, right))
    }

    /// Checks the claim against independently validated nested items.
    ///
    /// `resolve` validates one nested item at its own lifecycle and reports what
    /// it found. Unavailable data is `Incomplete` (never proof of a fork); an
    /// invalid item, a different origin, a different size or equal roots is
    /// `ScopeMismatch` at that item's first content byte.
    pub fn check_nested(
        &self,
        resolve: &mut dyn FnMut(&[u8]) -> NestedLookup,
    ) -> Result<(), RecordError> {
        let (left_at, right_at) = self.item_offsets()?;
        let mismatch = |at| RecordError::new(RecordErrorKind::ScopeMismatch, at);
        let (l, r) = match (resolve(&self.left), resolve(&self.right)) {
            (NestedLookup::Invalid, _) => return Err(mismatch(left_at)),
            (_, NestedLookup::Invalid) => return Err(mismatch(right_at)),
            (NestedLookup::Head(l), NestedLookup::Head(r)) => (l, r),
            _ => return Err(RecordError::new(RecordErrorKind::Incomplete, 0)),
        };
        if l.origin != self.origin {
            return Err(mismatch(left_at));
        }
        if r.origin != self.origin || l.size != r.size || l.root == r.root {
            return Err(mismatch(right_at));
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::config::Profile;
    use pqvcs_wire_test_support::rec_codec as e;

    // Feature: m4-server-core, Property AT-13/AT-C11: fork-evidence/v1 positive and single-field negatives

    const ORIGIN: &[u8] = b"log.example/ord";

    /// Independent encoder: raw concatenation, no production writer.
    fn build(sh: Vec<u8>, kind: u64, left: &[u8], right: &[u8]) -> Vec<u8> {
        [
            TAG.to_vec(),
            sh,
            e::d(9),
            e::b(ORIGIN),
            e::u(kind),
            e::b(left),
            e::b(right),
        ]
        .concat()
    }

    fn good() -> Vec<u8> {
        build(e::sh_strict(), 1, b"head-a", b"head-b")
    }

    fn err(kind: RecordErrorKind, offset: usize) -> Result<ForkEvidence, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    // tag 23, SH 96 -> domain 119..139, origin N@139 content@143.
    const KIND_AT: usize = 143 + 15; // 158..166
    const LEFT_AT: usize = KIND_AT + 8 + 4;

    #[test]
    fn positive_case_decodes_and_reencodes_byte_for_byte() {
        let bytes = good();
        assert_eq!(TAG.len(), 23);
        let ev = ForkEvidence::decode(&bytes).unwrap();
        assert_eq!(ev.kind, ForkKind::SignedHeads);
        assert_eq!(ev.origin, ORIGIN);
        assert_eq!(ev.encode().unwrap(), bytes);
        let notes = build(e::sh_default(), 2, b"note-a", b"note-b");
        let ev = ForkEvidence::decode(&notes).unwrap();
        assert_eq!(ev.kind, ForkKind::WitnessedNotes);
        assert_eq!(ev.encode().unwrap(), notes);
    }

    #[test]
    fn single_field_negatives_assert_the_exact_error() {
        let ok = good();
        // tag: another version, another type, wrong case
        for tag in [
            &b"pqvcs/fork-evidence/v2\0"[..],
            b"pqvcs/Fork-evidence/v1\0",
        ] {
            let mut m = ok.clone();
            m[..23].copy_from_slice(tag);
            assert_eq!(
                ForkEvidence::decode(&m),
                err(RecordErrorKind::UnknownRecord, 0)
            );
        }
        // SH: unknown profile
        let mut m = ok.clone();
        m[27] ^= 1;
        assert_eq!(
            ForkEvidence::decode(&m),
            err(RecordErrorKind::InvalidValue, 27)
        );
        // domain: wrong width
        let mut m = ok.clone();
        m[122] = 15;
        assert_eq!(
            ForkEvidence::decode(&m),
            err(RecordErrorKind::Malformed, 119)
        );
        // origin: empty
        let m = [
            TAG.to_vec(),
            e::sh_strict(),
            e::d(9),
            e::b(b""),
            e::u(1),
            e::b(b"a"),
            e::b(b"b"),
        ]
        .concat();
        assert_eq!(
            ForkEvidence::decode(&m),
            err(RecordErrorKind::InvalidValue, 143)
        );
        // origin: beyond its bound
        let m = [TAG.to_vec(), e::sh_strict(), e::d(9), e::b(&[b'o'; 4097])].concat();
        assert_eq!(
            ForkEvidence::decode(&m),
            err(RecordErrorKind::Malformed, 139)
        );
        // kind: 0 and 3, error at the last byte of the U
        for kind in [0u64, 3] {
            let m = build(e::sh_strict(), kind, b"a", b"b");
            assert_eq!(
                ForkEvidence::decode(&m),
                err(RecordErrorKind::InvalidValue, KIND_AT + 7)
            );
        }
        // left >= right, and an empty left
        for (l, r) in [(&b"b"[..], &b"a"[..]), (b"a", b"a"), (b"", b"a")] {
            let m = build(e::sh_strict(), 1, l, r);
            assert_eq!(
                ForkEvidence::decode(&m),
                err(RecordErrorKind::InvalidValue, LEFT_AT)
            );
        }
        // right: length beyond the input
        let mut m = good();
        let right_prefix = m.len() - 6 - 4;
        m[right_prefix + 3] = 200;
        assert_eq!(
            ForkEvidence::decode(&m),
            err(RecordErrorKind::Malformed, right_prefix)
        );
        // trailing byte
        let mut m = good();
        m.push(0);
        assert_eq!(
            ForkEvidence::decode(&m),
            err(RecordErrorKind::TrailingBytes, ok.len())
        );
    }

    #[test]
    fn every_truncation_is_refused_without_a_panic() {
        let ok = good();
        for cut in 0..ok.len() {
            let got = ForkEvidence::decode(&ok[..cut]);
            let e = got.unwrap_err();
            match e.kind {
                RecordErrorKind::Truncated => assert_eq!(e.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed => assert!(e.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn inactive_profiles_are_never_admitted() {
        let strict = ForkEvidence::decode(&good()).unwrap();
        let default = ForkEvidence::decode(&build(e::sh_default(), 1, b"a", b"b")).unwrap();
        let only_strict = ProfileSet::singleton(Profile::Strict);
        let only_default = ProfileSet::singleton(Profile::Default);
        assert_eq!(strict.admit(&only_strict), Ok(()));
        assert_eq!(default.admit(&only_default), Ok(()));
        assert_eq!(
            strict.admit(&only_default),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 27))
        );
        assert_eq!(
            default.admit(&only_strict),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 27))
        );
    }

    fn head(origin: &[u8], size: u64, root: &[u8]) -> NestedLookup {
        NestedLookup::Head(NestedHead {
            origin: origin.to_vec(),
            size,
            root: root.to_vec(),
        })
    }

    fn run(left: NestedLookup, right: NestedLookup) -> Result<(), RecordError> {
        let ev = ForkEvidence::decode(&good()).unwrap();
        ev.check_nested(&mut |item| {
            if item == b"head-a" {
                left.clone()
            } else {
                right.clone()
            }
        })
    }

    #[test]
    fn inconsistent_signed_commitments_are_proof_and_missing_data_is_not() {
        assert_eq!(run(head(ORIGIN, 5, b"r1"), head(ORIGIN, 5, b"r2")), Ok(()));
        // missing consistency data is Incomplete, never a verdict
        let incomplete = Err(RecordError::new(RecordErrorKind::Incomplete, 0));
        assert_eq!(
            run(NestedLookup::Missing, head(ORIGIN, 5, b"r2")),
            incomplete
        );
        assert_eq!(
            run(head(ORIGIN, 5, b"r1"), NestedLookup::Missing),
            incomplete
        );
        let mismatch = |at| Err(RecordError::new(RecordErrorKind::ScopeMismatch, at));
        // an invalid nested item, on either side
        assert_eq!(
            run(NestedLookup::Invalid, head(ORIGIN, 5, b"r2")),
            mismatch(LEFT_AT)
        );
        let right_at = LEFT_AT + 6 + 4;
        assert_eq!(
            run(head(ORIGIN, 5, b"r1"), NestedLookup::Invalid),
            mismatch(right_at)
        );
        // same root is consistent, a different size is not the same cut
        assert_eq!(
            run(head(ORIGIN, 5, b"r1"), head(ORIGIN, 5, b"r1")),
            mismatch(right_at)
        );
        assert_eq!(
            run(head(ORIGIN, 5, b"r1"), head(ORIGIN, 6, b"r2")),
            mismatch(right_at)
        );
        // a different origin on either side
        assert_eq!(
            run(head(b"other", 5, b"r1"), head(ORIGIN, 5, b"r2")),
            mismatch(LEFT_AT)
        );
        assert_eq!(
            run(head(ORIGIN, 5, b"r1"), head(b"other", 5, b"r2")),
            mismatch(right_at)
        );
    }
}
