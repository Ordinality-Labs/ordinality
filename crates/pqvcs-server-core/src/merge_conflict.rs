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

use crate::config::ProfileSet;
use crate::rec_codec::{
    check_record_size, put_b, put_id, put_id_list, put_n, put_u64, Ctx, HashAlg, Reader,
    RecordError, RecordErrorKind, TypedId,
};

/// The exact tag, including the terminal NUL (24 bytes).
pub const TAG: &[u8] = b"pqvcs/merge-conflict/v1\0";
/// Largest path in bytes.
pub const MAX_PATH_BYTES: usize = crate::path::MAX_PATH_BYTES;

/// A merge-conflict never moves protected main.
pub const MOVES_MAIN: bool = false;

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

/// Computes a conflict fingerprint from an already validated canonical record.
pub(crate) fn fingerprint_canonical_bytes<H: MergeConflictHash + ?Sized>(
    bytes: &[u8],
    algorithm: HashAlg,
    hash: &H,
) -> TypedId {
    let digest = match algorithm {
        HashAlg::Sha384 => hash.sha384(bytes).to_vec(),
        HashAlg::Sha512 => hash.sha512(bytes).to_vec(),
    };
    TypedId {
        alg: algorithm,
        digest,
    }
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
        Ok(fingerprint_canonical_bytes(&bytes, algorithm, hash))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Profile;
    use crate::rec_codec::testenc::{self as e, Parts};
    use crate::rec_codec::MAX_RECORD_BYTES;

    // Feature: m4-server-core, Property AT-13/AT-C11: merge-conflict/v1 positive and single-field negatives

    const TOTAL_LEN: usize = 708;
    const SHA384_FINGERPRINT: [u8; 48] = [
        0xe6, 0x5e, 0xf6, 0xa5, 0x01, 0x01, 0x3f, 0x48, 0x0a, 0x63, 0x57, 0x68, 0x5d, 0xe9, 0x54,
        0xa0, 0xf3, 0xcb, 0xe2, 0x17, 0xcc, 0xa2, 0xe2, 0xae, 0x30, 0x92, 0xe4, 0x4d, 0xc0, 0x89,
        0xa1, 0x12, 0x97, 0xb2, 0x1f, 0x8b, 0x4e, 0x52, 0x54, 0x0f, 0x88, 0xba, 0x3b, 0xce, 0x8e,
        0xab, 0xf1, 0x64,
    ];

    fn term(side: u64, ordinal: u64, mode: u64, digest: &[u8]) -> Vec<u8> {
        [e::u(side), e::u(ordinal), e::u(mode), e::b(digest)].concat()
    }

    fn base1_term() -> Vec<u8> {
        term(1, 1, 1, &[0x41; 48])
    }

    fn base2_term() -> Vec<u8> {
        term(1, 2, 0, b"")
    }

    fn main_term() -> Vec<u8> {
        term(2, 0, 2, &[0x43; 48])
    }

    fn source_term() -> Vec<u8> {
        term(3, 0, 3, &[0x44; 48])
    }

    fn terms() -> Vec<Vec<u8>> {
        vec![base1_term(), base2_term(), main_term(), source_term()]
    }

    fn id512(fill: u8) -> Vec<u8> {
        [e::b(b"sha512"), e::b(&[fill; 64])].concat()
    }

    fn parts() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("ctx", e::ctx(3)),
            ("main", e::id384(6)),
            ("source", e::id384(7)),
            ("bases", e::list(&[e::id384(0x30), e::id384(0x31)])),
            ("path", e::b(b"src/conflicted.txt")),
            ("terms", e::list(&terms())),
            ("policy", e::id384(9)),
        ])
    }

    fn fail(kind: RecordErrorKind, offset: usize) -> Result<MergeConflict, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    fn dec(p: &Parts) -> Result<MergeConflict, RecordError> {
        MergeConflict::decode(&p.bytes())
    }

    fn first_term_at(p: &Parts) -> usize {
        p.at("terms") + 4
    }

    fn max_w3_path() -> Vec<u8> {
        let segment = vec![b'a'; 240];
        let mut path = Vec::new();
        for index in 0..17 {
            if index != 0 {
                path.push(b'/');
            }
            path.extend_from_slice(&segment);
        }
        assert_eq!(path.len(), MAX_PATH_BYTES);
        path
    }

    fn object_id(fill: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; 48],
        }
    }

    fn expected_record() -> MergeConflict {
        MergeConflict {
            ctx: Ctx {
                domain: [1; 16],
                journal: [2; 16],
                repo: Some([3; 16]),
                target_log: [4; 16],
                policy_epoch: 3,
            },
            main: object_id(6),
            source: object_id(7),
            bases: vec![object_id(0x30), object_id(0x31)],
            path: b"src/conflicted.txt".to_vec(),
            terms: vec![
                ConflictTerm {
                    side: ConflictSide::Base,
                    base_ordinal: 1,
                    mode: ConflictMode::Blob,
                    object_digest: vec![0x41; 48],
                },
                ConflictTerm {
                    side: ConflictSide::Base,
                    base_ordinal: 2,
                    mode: ConflictMode::AbsentOrEmpty,
                    object_digest: Vec::new(),
                },
                ConflictTerm {
                    side: ConflictSide::Main,
                    base_ordinal: 0,
                    mode: ConflictMode::Executable,
                    object_digest: vec![0x43; 48],
                },
                ConflictTerm {
                    side: ConflictSide::Source,
                    base_ordinal: 0,
                    mode: ConflictMode::Symlink,
                    object_digest: vec![0x44; 48],
                },
            ],
            policy: object_id(9),
        }
    }

    #[test]
    fn positive_vector_decodes_and_reencodes_byte_for_byte() {
        let p = parts();
        let bytes = p.bytes();
        assert_eq!(TAG.len(), 24);
        assert_eq!(bytes.len(), TOTAL_LEN);
        assert_eq!(
            ["tag", "ctx", "main", "source", "bases", "path", "terms", "policy"]
                .iter()
                .map(|name| p.at(name))
                .collect::<Vec<_>>(),
            [0, 24, 112, 174, 236, 364, 386, 646]
        );

        let conflict = dec(&p).unwrap();
        assert_eq!(conflict, expected_record());
        assert_eq!(conflict.encode().unwrap(), bytes);

        // Every mode is accepted in its correct side row.
        let mode_terms = vec![
            term(1, 1, 4, &[0x45; 48]),
            term(1, 2, 5, &[0x46; 48]),
            main_term(),
            source_term(),
        ];
        let modes = p.with("terms", e::list(&mode_terms));
        assert_eq!(dec(&modes).unwrap().encode().unwrap(), modes.bytes());

        // A zero-base conflict is structurally representable with only main and source rows.
        let zero_base = p
            .with("bases", e::list(&[]))
            .with("terms", e::list(&[main_term(), source_term()]));
        let conflict = dec(&zero_base).unwrap();
        assert_eq!(conflict.encode().unwrap(), zero_base.bytes());
        assert!(conflict.bases.is_empty());
        assert_eq!(conflict.terms.len(), 2);

        // Mode 0 may distinguish an empty object by carrying its digest; the
        // nonempty-digest requirement applies only to modes 1 through 5.
        let empty_object = term(1, 2, 0, &[0x42; 48]);
        let mode0_digest = p.with(
            "terms",
            e::list(&[base1_term(), empty_object, main_term(), source_term()]),
        );
        let conflict = dec(&mode0_digest).unwrap();
        assert_eq!(conflict.encode().unwrap(), mode0_digest.bytes());
        assert_eq!(conflict.terms[1].object_digest, vec![0x42; 48]);

        // The maximum path boundary is accepted.
        let max_path = p.with("path", e::b(&max_w3_path()));
        let conflict = dec(&max_path).unwrap();
        assert_eq!(conflict.encode().unwrap(), max_path.bytes());
        assert_eq!(conflict.path.len(), MAX_PATH_BYTES);
    }

    #[test]
    fn sha512_identifiers_roundtrip_byte_for_byte() {
        let p = parts()
            .with("main", id512(6))
            .with("source", id512(7))
            .with("policy", id512(9));
        let conflict = dec(&p).unwrap();
        assert_eq!(conflict.main.alg, HashAlg::Sha512);
        assert_eq!(conflict.main.digest, vec![6; 64]);
        assert_eq!(conflict.encode().unwrap(), p.bytes());
    }

    struct VectorHash {
        input: Vec<u8>,
    }

    impl MergeConflictHash for VectorHash {
        fn sha384(&self, bytes: &[u8]) -> [u8; 48] {
            assert_eq!(bytes, self.input.as_slice());
            SHA384_FINGERPRINT
        }

        fn sha512(&self, bytes: &[u8]) -> [u8; 64] {
            assert_eq!(bytes, self.input.as_slice());
            [0x52; 64]
        }
    }

    #[test]
    fn fingerprint_is_the_id_of_the_exact_entire_conflict() {
        let p = parts();
        let conflict = dec(&p).unwrap();
        let hash = VectorHash { input: p.bytes() };
        let fingerprint = conflict.fingerprint(HashAlg::Sha384, &hash).unwrap();
        // Independently computed SHA-384 of the 708-byte positive vector:
        // e65ef6a501013f480a6357685de954a0f3cbe217cca2e2ae3092e44dc089a11297b21f8b4e52540f88ba3bce8eabf164
        assert_eq!(fingerprint.alg, HashAlg::Sha384);
        assert_eq!(fingerprint.digest, SHA384_FINGERPRINT.to_vec());

        let sha512 = conflict.fingerprint(HashAlg::Sha512, &hash).unwrap();
        assert_eq!(sha512.alg, HashAlg::Sha512);
        assert_eq!(sha512.digest, vec![0x52; 64]);
    }

    #[test]
    fn no_profile_admits_merge_conflict_as_authority() {
        let conflict = dec(&parts()).unwrap();
        for active in [
            ProfileSet::singleton(Profile::Default),
            ProfileSet::singleton(Profile::Strict),
            ProfileSet::all(),
        ] {
            assert_eq!(
                conflict.admit(&active),
                Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
            );
        }
    }

    #[test]
    fn result_list_order_is_strictly_by_encoded_bytes() {
        let a = parts().bytes();
        let mut b = parts().bytes();
        let last = b.len() - 1;
        b[last] ^= 1;
        let (small, large) = if a < b { (a, b) } else { (b, a) };
        assert!(result_list_is_canonical_order(&[
            small.clone(),
            large.clone()
        ]));
        assert!(!result_list_is_canonical_order(&[
            large.clone(),
            small.clone()
        ]));
        assert!(!result_list_is_canonical_order(&[
            small.clone(),
            small.clone()
        ]));
        assert!(result_list_is_canonical_order(&[small]));
    }

    #[test]
    fn single_field_negatives_assert_the_exact_error() {
        let p = parts();
        assert_eq!(
            dec(&p.with("tag", b"pqvcs/merge-conflict/v2\0".to_vec())),
            fail(RecordErrorKind::UnknownRecord, 0)
        );

        let bad_width_ctx = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(3)].concat();
        assert_eq!(
            dec(&p.with("ctx", bad_width_ctx)),
            fail(RecordErrorKind::Malformed, p.at("ctx") + 40)
        );
        let domain_ctx = [e::d(1), e::d(2), e::b(&[]), e::d(4), e::u(3)].concat();
        assert_eq!(
            dec(&p.with("ctx", domain_ctx)),
            fail(RecordErrorKind::InvalidValue, TAG.len() + 44)
        );

        // Each ID field refuses an unknown algorithm at the first algorithm content
        // byte and a wrong digest width at the digest length prefix.
        for name in ["main", "source", "policy"] {
            let at = p.at(name);
            let bad_alg = [e::b(b"sha256"), e::b(&[1; 48])].concat();
            assert_eq!(
                dec(&p.with(name, bad_alg)),
                fail(RecordErrorKind::InvalidValue, at + 4),
                "{name}"
            );
            let bad_width = [e::b(b"sha384"), e::b(&[1; 47])].concat();
            assert_eq!(
                dec(&p.with(name, bad_width)),
                fail(RecordErrorKind::Malformed, at + 10),
                "{name}"
            );
        }

        // Base IDs are sorted by exact encoded bytes and unique; a count that cannot
        // fit the remaining input is malformed at its N prefix.
        let id_len = e::id384(0x30).len();
        let second_base_at = p.at("bases") + 4 + id_len;
        for list in [
            vec![e::id384(0x31), e::id384(0x30)],
            vec![e::id384(0x30), e::id384(0x30)],
        ] {
            assert_eq!(
                dec(&p.with("bases", e::list(&list))),
                fail(RecordErrorKind::InvalidValue, second_base_at)
            );
        }
        assert_eq!(
            dec(&p.with("bases", vec![0xff; 4])),
            fail(RecordErrorKind::Malformed, p.at("bases"))
        );

        // Exact path structure and length.
        for path in [
            &b""[..],
            b"/absolute",
            b"double//slash",
            b"dot/./x",
            b"dotdot/../x",
            b"my file.txt",
            b"line\nbreak",
            b"control/\x01",
            &[0xff][..],
            b"bad name",
        ] {
            assert_eq!(
                dec(&p.with("path", e::b(path))),
                fail(RecordErrorKind::InvalidValue, p.at("path") + 4),
                "path {path:?}"
            );
        }
        assert_eq!(
            dec(&p.with("path", e::b(&vec![b'a'; MAX_PATH_BYTES + 1]))),
            fail(RecordErrorKind::Malformed, p.at("path"))
        );
        assert_eq!(
            dec(&p.with("path", vec![0xff; 4])),
            fail(RecordErrorKind::Malformed, p.at("path"))
        );

        // The exact term count is len(bases)+2.
        let missing_source = e::list(&[base1_term(), base2_term(), main_term()]);
        assert_eq!(
            dec(&p.with("terms", missing_source)),
            fail(RecordErrorKind::InvalidValue, p.at("terms"))
        );
        assert_eq!(
            dec(&p.with("terms", vec![0xff; 4])),
            fail(RecordErrorKind::Malformed, p.at("terms"))
        );

        let first = first_term_at(&p);
        for (bad_term, offset) in [
            (term(0, 1, 1, &[0x41; 48]), first + 7),
            (term(4, 1, 1, &[0x41; 48]), first + 7),
            (term(1, 0, 1, &[0x41; 48]), first + 15),
            (term(1, 3, 1, &[0x41; 48]), first + 15),
            (term(1, 1, 6, &[0x41; 48]), first + 23),
            (term(1, 1, 1, b""), first + 28),
        ] {
            let list = e::list(&[bad_term, base2_term(), main_term(), source_term()]);
            assert_eq!(
                dec(&p.with("terms", list)),
                fail(RecordErrorKind::InvalidValue, offset)
            );
        }

        // Main and source rows must use ordinal zero.
        let bad_main = term(2, 1, 2, &[0x43; 48]);
        let main_at = first + base1_term().len() + base2_term().len();
        let list = e::list(&[base1_term(), base2_term(), bad_main, source_term()]);
        assert_eq!(
            dec(&p.with("terms", list)),
            fail(RecordErrorKind::InvalidValue, main_at + 15)
        );
        let bad_source = term(3, 1, 3, &[0x44; 48]);
        let source_at = main_at + main_term().len();
        let list = e::list(&[base1_term(), base2_term(), main_term(), bad_source]);
        assert_eq!(
            dec(&p.with("terms", list)),
            fail(RecordErrorKind::InvalidValue, source_at + 15)
        );

        // Terms are strictly byte-sorted. An exact duplicate is refused at the item
        // start; a repeated side/ordinal pair is refused at the repeated ordinal.
        let swapped = e::list(&[base2_term(), base1_term(), main_term(), source_term()]);
        assert_eq!(
            dec(&p.with("terms", swapped)),
            fail(RecordErrorKind::InvalidValue, first + base2_term().len())
        );
        let duplicate = e::list(&[base1_term(), base1_term(), main_term(), source_term()]);
        assert_eq!(
            dec(&p.with("terms", duplicate)),
            fail(RecordErrorKind::InvalidValue, first + base1_term().len())
        );
        let duplicate_pair = e::list(&[
            base1_term(),
            term(1, 1, 1, &[0x42; 48]),
            main_term(),
            source_term(),
        ]);
        let second_at = first + base1_term().len();
        assert_eq!(
            dec(&p.with("terms", duplicate_pair)),
            fail(RecordErrorKind::InvalidValue, second_at + 15)
        );

        let mut trailing = p.bytes();
        trailing.push(0);
        assert_eq!(
            MergeConflict::decode(&trailing),
            fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
        );
    }

    #[test]
    fn every_truncation_is_refused_at_or_before_the_cut() {
        let ok = parts().bytes();
        for cut in 0..ok.len() {
            let err = MergeConflict::decode(&ok[..cut]).unwrap_err();
            match err.kind {
                RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn oversized_input_and_counts_are_malformed_before_allocation() {
        let oversized = vec![0; MAX_RECORD_BYTES + 1];
        assert_eq!(
            MergeConflict::decode(&oversized),
            fail(RecordErrorKind::Malformed, 0)
        );

        let p = parts();
        assert_eq!(
            dec(&p.with("terms", vec![0xff; 4])),
            fail(RecordErrorKind::Malformed, p.at("terms"))
        );
        assert_eq!(
            dec(&p.with("bases", vec![0xff; 4])),
            fail(RecordErrorKind::Malformed, p.at("bases"))
        );
    }

    #[test]
    fn constructed_noncanonical_values_are_not_encoded() {
        let conflict = dec(&parts()).unwrap();

        let mut bad_path = conflict.clone();
        bad_path.path = b"bad name".to_vec();
        assert_eq!(
            bad_path.encode().unwrap_err().kind,
            RecordErrorKind::InvalidValue
        );
        for path in [b"my file.txt".as_slice(), b"line\nbreak", &[0xff][..]] {
            let mut bad = conflict.clone();
            bad.path = path.to_vec();
            assert_eq!(
                bad.encode().unwrap_err().kind,
                RecordErrorKind::InvalidValue
            );
        }

        let mut wrong_width = conflict.clone();
        wrong_width.main.digest.pop();
        assert_eq!(
            wrong_width.encode().unwrap_err().kind,
            RecordErrorKind::Malformed
        );

        let mut missing = conflict.clone();
        missing.terms.remove(0);
        let err = missing.encode().unwrap_err();
        assert_eq!(err.kind, RecordErrorKind::InvalidValue);
    }
}
