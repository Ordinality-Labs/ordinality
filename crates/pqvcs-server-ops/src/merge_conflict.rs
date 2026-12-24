//! `merge-conflict/v1` (task 1.23): the structured result of a conflicted merge.
//!
//! ```text
//! tag(merge-conflict/v1) + CTX + ID(main) + ID(source) + L(ID(base))
//!   + B(path) + L(term) + ID(policy)
//! term = U(side) || U(baseOrdinal) || U(mode) || B(objectDigest)
//! ```
//!
//! Side 1 is a base, 2 is main and 3 is source. Every sorted maximal base has
//! exactly one term, with ordinals `1..=n` in the same sorted order as
//! `bases`; main and source each have exactly one term with ordinal zero.
//! Modes are 0 absent/empty, 1 blob, 2 executable, 3 symlink, 4 gitlink and 5
//! directory. A nonzero mode has a nonempty object digest. Terms are sorted by
//! their exact encoded bytes and contain no duplicates. One record carries one
//! path; an API result containing several records is ordered by the exact
//! encoded record bytes ([`result_list_is_canonical_order`]).
//!
//! The fingerprint of a conflict is `ID(entire conflict)` per approved wire
//! table row 1.23. This crate deliberately has no hash implementation, so
//! [`MergeConflict::fingerprint`] injects the pinned log's native hash and
//! hashes the exact canonical encoding returned by [`MergeConflict::encode`].
//! The digest algorithm must be the pinned native hash of the target log; a
//! caller-supplied fingerprint is never trusted without recomputation.
//!
//! The object is evidence in a rejected API result only. It is not a journal
//! record, not a projection-log entry and never moves protected main. It has
//! no signed header and no signature; [`MergeConflict::admit`] therefore
//! refuses authority admission for every profile set, active or inactive, with
//! `NotEnabled` at tag offset 0. Producing or consuming the rejected API
//! result uses [`MergeConflict::encode`] and [`MergeConflict::decode`], never
//! authority admission. Recomputing maximal bases, object availability, policy
//! authority and merge semantics is outside this pure byte codec.
//!
//! Paths use the approved W3 wire form: at most 4,096 bytes, nonempty
//! `/`-separated segments of 1 through 255 ASCII letters, digits, `.`, `_` or
//! `-`, excluding `.` and `..` segments. A merge conflict is repository-scoped,
//! so an empty `CTX.repo`
//! domain scope is `InvalidValue` at the first content position of `repo`.
//! Where the table does not name a position for a missing or repeated semantic
//! term, this module uses the `terms` count prefix for the wrong count and the
//! last byte of a repeated ordinal for a repeated side/ordinal pair.

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_id_list, put_n, put_u64, Ctx, HashAlg, Reader,
    RecordError, RecordErrorKind, TypedId,
};

/// The exact tag, including the terminal NUL (24 bytes).
pub const TAG: &[u8] = b"pqvcs/merge-conflict/v1\0";
/// Largest path in bytes.
pub const MAX_PATH_BYTES: usize = crate::path::MAX_PATH_BYTES;

/// Smallest encoded term: three `U` scalars and an empty `B` digest.
const MIN_TERM_BYTES: usize = 28;

/// The side whose path state one term describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConflictSide {
    /// 1: one sorted maximal base.
    Base = 1,
    /// 2: actual main before the merge.
    Main = 2,
    /// 3: source being merged.
    Source = 3,
}

impl ConflictSide {
    const fn code(self) -> u64 {
        self as u64
    }
}

/// The kind of object present at the conflicted path on one side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConflictMode {
    /// 0: the path is absent or empty.
    AbsentOrEmpty = 0,
    /// 1: a regular blob.
    Blob = 1,
    /// 2: an executable blob.
    Executable = 2,
    /// 3: a symbolic link.
    Symlink = 3,
    /// 4: a gitlink/submodule entry.
    GitLink = 4,
    /// 5: a directory.
    Directory = 5,
}

impl ConflictMode {
    const fn code(self) -> u64 {
        self as u64
    }
}

/// One side/ordinal path term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictTerm {
    /// Base, main or source side.
    pub side: ConflictSide,
    /// One-based sorted base ordinal for a base, zero for main and source.
    pub base_ordinal: u64,
    /// Object mode at the path.
    pub mode: ConflictMode,
    /// Raw object digest. It is nonempty for modes 1 through 5. Mode 0 can
    /// carry an empty digest for absence or a digest for an empty object.
    pub object_digest: Vec<u8>,
}

impl ConflictTerm {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_u64(out, self.side.code());
        put_u64(out, self.base_ordinal);
        put_u64(out, self.mode.code());
        put_b(out, &self.object_digest)
    }
}

/// A decoded `merge-conflict/v1` object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConflict {
    /// Repository-scoped context.
    pub ctx: Ctx,
    /// ID of actual main before the merge.
    pub main: TypedId,
    /// ID of the source being merged.
    pub source: TypedId,
    /// Sorted unique maximal base IDs. Maximality is recomputed outside this codec.
    pub bases: Vec<TypedId>,
    /// One conflicted path in the approved W3 wire form.
    pub path: Vec<u8>,
    /// Byte-sorted unique terms covering every base, main and source exactly once.
    pub terms: Vec<ConflictTerm>,
    /// Policy under which the merge was evaluated.
    pub policy: TypedId,
}

/// Native hash implementation used to form a conflict fingerprint.
///
/// Implementations must be the pinned hash of the target log. The input is
/// exactly the canonical conflict encoding; no frame, transport wrapper or
/// signature bytes are included.
pub trait MergeConflictHash {
    /// Returns SHA-384 of `bytes`.
    fn sha384(&self, bytes: &[u8]) -> [u8; 48];
    /// Returns SHA-512 of `bytes`.
    fn sha512(&self, bytes: &[u8]) -> [u8; 64];
}

fn invalid(offset: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, offset)
}

fn valid_path(path: &[u8]) -> bool {
    crate::path::valid_wire_path(path)
}

struct ReadTerm {
    term: ConflictTerm,
    encoded: Vec<u8>,
    ordinal_last: usize,
}

fn read_term(r: &mut Reader<'_>, base_count: usize) -> Result<ReadTerm, RecordError> {
    let side = match r.u64_in(&[1, 2, 3])? {
        1 => ConflictSide::Base,
        2 => ConflictSide::Main,
        _ => ConflictSide::Source,
    };
    let ordinal_at = r.pos();
    let base_ordinal = r.u64()?;
    let base_count64 = u64::try_from(base_count).unwrap_or(u64::MAX);
    let bad_ordinal = match side {
        ConflictSide::Base => base_ordinal == 0 || base_ordinal > base_count64,
        ConflictSide::Main | ConflictSide::Source => base_ordinal != 0,
    };
    let ordinal_last = ordinal_at.saturating_add(7);
    if bad_ordinal {
        return Err(invalid(ordinal_last));
    }

    let mode = match r.u64_in(&[0, 1, 2, 3, 4, 5])? {
        0 => ConflictMode::AbsentOrEmpty,
        1 => ConflictMode::Blob,
        2 => ConflictMode::Executable,
        3 => ConflictMode::Symlink,
        4 => ConflictMode::GitLink,
        _ => ConflictMode::Directory,
    };
    let digest = r.b()?;
    if mode != ConflictMode::AbsentOrEmpty && digest.bytes.is_empty() {
        return Err(invalid(digest.start));
    }

    let term = ConflictTerm {
        side,
        base_ordinal,
        mode,
        object_digest: digest.bytes.to_vec(),
    };
    let mut encoded = Vec::new();
    term.write(&mut encoded)?;
    Ok(ReadTerm {
        term,
        encoded,
        ordinal_last,
    })
}

impl MergeConflict {
    /// Decodes exactly one canonical payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let ctx = r.ctx()?;
        if ctx.repo.is_none() {
            // Domain (20+20) and the repo length prefix (4) precede this position.
            return Err(invalid(TAG.len().saturating_add(44)));
        }
        let main = r.id()?;
        let source = r.id()?;
        let bases = r.id_list(false)?;
        let path = r.b_max(MAX_PATH_BYTES)?;
        if !valid_path(path.bytes) {
            return Err(invalid(path.start));
        }

        let count_at = r.pos();
        let count = r.count(MIN_TERM_BYTES)?;
        let expected_count = bases.len().saturating_add(2);
        if count != expected_count {
            return Err(invalid(count_at));
        }
        let mut terms: Vec<ConflictTerm> = Vec::new();
        let mut previous: Option<(Vec<u8>, ConflictSide, u64)> = None;
        for _ in 0..count {
            let item_at = r.pos();
            let read = read_term(&mut r, bases.len())?;
            if previous
                .as_ref()
                .is_some_and(|(encoded, _, _)| encoded.as_slice() >= read.encoded.as_slice())
            {
                return Err(invalid(item_at));
            }
            if previous.as_ref().is_some_and(|(_, side, ordinal)| {
                *side == read.term.side && *ordinal == read.term.base_ordinal
            }) {
                return Err(invalid(read.ordinal_last));
            }
            previous = Some((read.encoded, read.term.side, read.term.base_ordinal));
            terms.push(read.term);
        }

        let policy = r.id()?;
        r.finish()?;
        Ok(Self {
            ctx,
            main,
            source,
            bases,
            path: path.bytes.to_vec(),
            terms,
            policy,
        })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    ///
    /// The fields are public, so a caller can construct a non-canonical value.
    /// The encoder therefore decodes its own candidate bytes before returning
    /// them and refuses the first canonical error rather than emitting it.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.ctx.encode(&mut out)?;
        put_id(&mut out, &self.main)?;
        put_id(&mut out, &self.source)?;
        put_id_list(&mut out, &self.bases)?;
        put_b(&mut out, &self.path)?;
        put_n(&mut out, self.terms.len())?;
        for term in &self.terms {
            term.write(&mut out)?;
        }
        put_id(&mut out, &self.policy)?;
        Self::decode(&out)?;
        Ok(out)
    }

    /// The exact conflict fingerprint under the pinned native hash.
    ///
    /// The hash input is the complete canonical encoding returned by
    /// [`Self::encode`], including the tag. The returned `ID` is the typed
    /// digest a merge resolution signs; no signature or carrier framing ever
    /// enters it.
    pub fn fingerprint<H: MergeConflictHash + ?Sized>(
        &self,
        algorithm: HashAlg,
        hash: &H,
    ) -> Result<TypedId, RecordError> {
        let bytes = self.encode()?;
        let digest = match algorithm {
            HashAlg::Sha384 => hash.sha384(&bytes).to_vec(),
            HashAlg::Sha512 => hash.sha512(&bytes).to_vec(),
        };
        Ok(TypedId {
            alg: algorithm,
            digest,
        })
    }

    /// Authority admission: none. The wire-table carrier is an object in a
    /// rejected API result and never a log entry, so no active or inactive
    /// profile can admit it as authority. In particular, this gate cannot move
    /// or append to protected main. Canonical API-result bytes are produced
    /// with [`Self::encode`] and checked with [`Self::decode`] instead.
    pub fn admit(&self, _active: &ProfileSet) -> Result<(), RecordError> {
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    }
}

/// Whether an API result list of canonical conflict encodings is strictly
/// byte-sorted and duplicate-free.
///
/// This predicate is only about ordering; every byte string must still be
/// decoded with [`MergeConflict::decode`] separately. Empty and one-object
/// result lists are canonical.
pub fn result_list_is_canonical_order<T: AsRef<[u8]>>(encoded_conflicts: &[T]) -> bool {
    encoded_conflicts
        .iter()
        .zip(encoded_conflicts.iter().skip(1))
        .all(|(left, right)| left.as_ref() < right.as_ref())
}
