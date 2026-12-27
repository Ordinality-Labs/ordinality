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
