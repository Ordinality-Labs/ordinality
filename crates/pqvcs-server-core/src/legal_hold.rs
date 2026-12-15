//! `legalhold/v1` (task 1.39): a monotone legal-hold acquire or release.
//!
//! ```text
//! tag(legalhold/v1) + SH + CTX + U(op) + D(holdID) + B(region) + U(targetCut)
//!   + L(ID(original) || U(originalSeq)) + B(acquireDigest)
//! ```
//!
//! `op` is 1 acquire or 2 release. `region` is a region tag of 2 to 32 bytes
//! from `[a-z0-9-]`. The target list is the exact nonempty object set at
//! `targetCut`, sorted by encoded item bytes and unique. An acquire carries an
//! empty `acquireDigest`; a release carries the exact 48- or 64-byte digest of
//! the acquire it releases, so there is no unsigned unlock.
//!
//! Open holds are a monotone union, never last-writer-wins. A release covers
//! the same targets and scope as its acquire and removes exactly that open
//! hold. The carrier is an authority-entry `LegalHoldCommitted` projection and
//! the role-1/role-3 detached packages sign outside this payload.
//!
//! Status `core` (wire table row 1.39; design "Regional deletion", type 6):
//! [`LegalHold::admit`] admits an active signed-header profile and refuses an
//! inactive one. The core has no hash function, so [`OpenHolds::apply`] takes
//! the caller-computed digest of an acquire record.

use std::collections::BTreeMap;

use crate::config::ProfileSet;
use crate::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, Ctx, Reader, RecordError, RecordErrorKind,
    SignedHeader, TypedId,
};

/// The exact tag, including the terminal NUL (19 bytes).
pub const TAG: &[u8] = b"pqvcs/legalhold/v1\0";

/// Minimum encoded bytes of one target item: the shortest `ID` is 62 bytes
/// (`B(sha384)` plus `B(48-byte digest)`), followed by `U(originalSeq)`.
const MIN_TARGET_ITEM_BYTES: usize = 70;

/// Acquire or release operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HoldOp {
    /// 1: acquire a hold.
    Acquire = 1,
    /// 2: release a previously acquired hold.
    Release = 2,
}

/// One held object version at `targetCut`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HoldTarget {
    /// Original object ID.
    pub original: TypedId,
    /// Sequence number of the original object.
    pub original_seq: u64,
}

impl HoldTarget {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_id(out, &self.original)?;
        put_u64(out, self.original_seq);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FieldOffsets {
    ctx: usize,
    hold_id: usize,
    region: usize,
    targets: usize,
    acquire_digest: usize,
}

/// A decoded `legalhold/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalHold {
    /// Signed header of the signing keys; the detached packages are outside this payload.
    pub header: SignedHeader,
    /// Scope of the hold.
    pub ctx: Ctx,
    /// Acquire or release.
    pub op: HoldOp,
    /// Hold identifier.
    pub hold_id: [u8; 16],
    /// Region tag, 2 to 32 bytes from `[a-z0-9-]`.
    pub region: Vec<u8>,
    /// Log cut at which `targets` is exact.
    pub target_cut: u64,
    /// Target object versions, sorted by encoded item bytes and unique.
    pub targets: Vec<HoldTarget>,
    /// Empty for acquire; the exact prior acquire digest for release.
    pub acquire_digest: Vec<u8>,
    offsets: FieldOffsets,
}

fn region_ok(bytes: &[u8]) -> bool {
    (2..=32).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn read_targets(r: &mut Reader<'_>) -> Result<(Vec<HoldTarget>, usize), RecordError> {
    let count_at = r.pos();
    let count = r.count(MIN_TARGET_ITEM_BYTES)?;
    if count == 0 {
        return Err(RecordError::new(RecordErrorKind::InvalidValue, count_at));
    }
    let mut targets = Vec::new();
    let mut previous: Option<Vec<u8>> = None;
    for _ in 0..count {
        let item_at = r.pos();
        let original = r.id()?;
        let original_seq = r.u64()?;
        let encoded = r.since(item_at).to_vec();
        if previous
            .as_ref()
            .is_some_and(|prev| prev.as_slice() >= encoded.as_slice())
        {
            return Err(RecordError::new(RecordErrorKind::InvalidValue, item_at));
        }
        previous = Some(encoded);
        targets.push(HoldTarget {
            original,
            original_seq,
        });
    }
    Ok((targets, count_at))
}

impl LegalHold {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let header = r.signed_header()?;
        let ctx_at = r.pos();
        let ctx = r.ctx()?;
        let op = match r.u64_range(1, 2)? {
            1 => HoldOp::Acquire,
            _ => HoldOp::Release,
        };
        let hold_id_at = r.pos().saturating_add(4);
        let hold_id = r.d()?;
        let region = r.b()?;
        if !region_ok(region.bytes) {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                region.start,
            ));
        }
        let target_cut = r.u64()?;
        let (targets, targets_at) = read_targets(&mut r)?;
        let acquire_digest = r.b()?;
        match op {
            HoldOp::Acquire if !acquire_digest.bytes.is_empty() => {
                return Err(RecordError::new(
                    RecordErrorKind::InvalidValue,
                    acquire_digest.start,
                ));
            }
            HoldOp::Release if acquire_digest.bytes.is_empty() => {
                return Err(RecordError::new(
                    RecordErrorKind::InvalidValue,
                    acquire_digest.prefix(),
                ));
            }
            HoldOp::Release if !matches!(acquire_digest.bytes.len(), 48 | 64) => {
                return Err(RecordError::new(
                    RecordErrorKind::Malformed,
                    acquire_digest.prefix(),
                ));
            }
            _ => {}
        }
        r.finish()?;
        Ok(Self {
            header,
            ctx,
            op,
            hold_id,
            region: region.bytes.to_vec(),
            target_cut,
            targets,
            acquire_digest: acquire_digest.bytes.to_vec(),
            offsets: FieldOffsets {
                ctx: ctx_at,
                hold_id: hold_id_at,
                region: region.start,
                targets: targets_at,
                acquire_digest: acquire_digest.start,
            },
        })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        put_u64(&mut out, self.op as u64);
        put_b(&mut out, &self.hold_id)?;
        put_b(&mut out, &self.region)?;
        put_u64(&mut out, self.target_cut);
        put_n(&mut out, self.targets.len())?;
        for target in &self.targets {
            target.write(&mut out)?;
        }
        put_b(&mut out, &self.acquire_digest)?;
        Ok(out)
    }

    /// Admission of this core format: the signed-header profile must be active.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), RecordError> {
        self.header.admit(active)
    }
}

/// The monotone union of currently open legal holds, keyed by hold ID.
///
/// The digest stored with each acquire is supplied by the caller because the
/// core deliberately has no hash function. A release never overwrites or
/// downgrades the union: it must name the open hold's exact acquire digest,
/// scope, region and targets before the one matching hold is removed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenHolds {
    open: BTreeMap<[u8; 16], (LegalHold, Vec<u8>)>,
}

impl OpenHolds {
    /// Applies one decoded acquire or release without partial mutation.
    ///
    /// A duplicate acquire is `MonotonicityViolation` at the first content
    /// byte of `holdID`. A release with an unknown or mismatched acquire
    /// digest is `InvalidValue` at the first content byte of `acquireDigest`.
    /// A release whose scope, region or targets differ from its acquire is
    /// `ScopeMismatch` at the release record's corresponding field. Every
    /// refusal leaves the set unchanged.
    pub fn apply(&mut self, hold: &LegalHold, digest: &[u8]) -> Result<(), RecordError> {
        match hold.op {
            HoldOp::Acquire => {
                if self.open.contains_key(&hold.hold_id) {
                    return Err(RecordError::new(
                        RecordErrorKind::MonotonicityViolation,
                        hold.offsets.hold_id,
                    ));
                }
                self.open
                    .insert(hold.hold_id, (hold.clone(), digest.to_vec()));
                Ok(())
            }
            HoldOp::Release => {
                let Some((acquire, acquire_digest)) = self.open.get(&hold.hold_id) else {
                    return Err(RecordError::new(
                        RecordErrorKind::InvalidValue,
                        hold.offsets.acquire_digest,
                    ));
                };
                if acquire_digest.as_slice() != hold.acquire_digest.as_slice() {
                    return Err(RecordError::new(
                        RecordErrorKind::InvalidValue,
                        hold.offsets.acquire_digest,
                    ));
                }
                // The release may be signed under a later policy epoch (the old
                // policy at release time); the hold scope is the rest of CTX.
                let same_scope = acquire.ctx.domain == hold.ctx.domain
                    && acquire.ctx.journal == hold.ctx.journal
                    && acquire.ctx.repo == hold.ctx.repo
                    && acquire.ctx.target_log == hold.ctx.target_log;
                if !same_scope {
                    return Err(RecordError::new(
                        RecordErrorKind::ScopeMismatch,
                        hold.offsets.ctx,
                    ));
                }
                if acquire.region != hold.region {
                    return Err(RecordError::new(
                        RecordErrorKind::ScopeMismatch,
                        hold.offsets.region,
                    ));
                }
                if acquire.targets != hold.targets {
                    return Err(RecordError::new(
                        RecordErrorKind::ScopeMismatch,
                        hold.offsets.targets,
                    ));
                }
                self.open.remove(&hold.hold_id);
                Ok(())
            }
        }
    }

    /// Whether any open hold covers `original`. Coverage is a union: releasing
    /// one of two overlapping holds does not release the object while the
    /// other hold remains open.
    pub fn is_held(&self, original: &TypedId) -> bool {
        self.open.values().any(|(hold, _)| {
            hold.targets
                .iter()
                .any(|target| target.original == *original)
        })
    }

    /// Whether any open hold covers one exact original object version.
    ///
    /// Hold targets are `ID(original)||U(originalSeq)`; the broader
    /// [`Self::is_held`] object-ID query is useful for coarse reader fences,
    /// while purge ordering must not treat a different sequence number as the
    /// same target.
    pub fn is_held_version(&self, original: &TypedId, original_seq: u64) -> bool {
        self.open.values().any(|(hold, _)| {
            hold.targets
                .iter()
                .any(|target| target.original == *original && target.original_seq == original_seq)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Profile;
    use crate::rec_codec::testenc as e;
    use crate::rec_codec::HashAlg;

    // Feature: m4-server-core, Property AT-13/AT-C11: legalhold/v1 positive and single-field negatives

    /// A record laid out as named fields (local test helper; the shared
    /// `rec_codec.rs` belongs to the W3 lane).
    #[derive(Clone)]
    struct Parts(Vec<(&'static str, Vec<u8>)>);

    impl Parts {
        fn bytes(&self) -> Vec<u8> {
            self.0.iter().flat_map(|(_, v)| v.clone()).collect()
        }
        fn at(&self, name: &str) -> usize {
            self.0
                .iter()
                .take_while(|(n, _)| *n != name)
                .map(|(_, v)| v.len())
                .sum()
        }
        fn with(&self, name: &str, v: Vec<u8>) -> Parts {
            let mut p = self.clone();
            p.0.iter_mut().find(|(n, _)| *n == name).unwrap().1 = v;
            p
        }
    }

    fn item(fill: u8, seq: u64) -> Vec<u8> {
        [e::id384(fill), e::u(seq)].concat()
    }

    fn parts() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("sh", e::sh_strict()),
            ("ctx", e::ctx(2)),
            ("op", e::u(1)),
            ("holdID", e::d(9)),
            ("region", e::b(b"us-east-1")),
            ("targetCut", e::u(42)),
            ("targets", e::list(&[item(1, 7), item(2, 8)])),
            ("acquireDigest", e::b(b"")),
        ])
    }

    fn release_parts(digest: &[u8]) -> Parts {
        parts()
            .with("op", e::u(2))
            .with("acquireDigest", e::b(digest))
    }

    fn list_count(count: u32, items: &[Vec<u8>]) -> Vec<u8> {
        [count.to_be_bytes().to_vec(), items.concat()].concat()
    }

    fn typed_id(fill: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; 48],
        }
    }

    fn fail(kind: RecordErrorKind, offset: usize) -> Result<LegalHold, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    fn dec(p: &Parts) -> Result<LegalHold, RecordError> {
        LegalHold::decode(&p.bytes())
    }

    #[test]
    fn positive_cases_roundtrip() {
        let p = parts();
        assert_eq!(TAG.len(), 19);
        assert_eq!(p.at("ctx"), 115);
        assert_eq!(p.at("op"), 203);
        assert_eq!(p.at("holdID"), 211);
        assert_eq!(p.at("region"), 231);
        assert_eq!(p.at("targetCut"), 244);
        assert_eq!(p.at("targets"), 252);
        assert_eq!(p.at("acquireDigest"), 396);
        assert_eq!(p.bytes().len(), 400);

        let mut cases = vec![
            p.clone(),
            p.with("sh", e::sh_default()),
            p.with("region", e::b(b"aa")),
            p.with("region", e::b(b"0123456789abcdefghijklmnopqrstuv")),
            release_parts(&[0x5a; 48]),
            release_parts(&[0x5a; 64]),
        ];
        cases.push(p.with("targetCut", e::u(u64::MAX)));
        for q in cases {
            let hold = dec(&q).unwrap();
            assert_eq!(hold.encode().unwrap(), q.bytes());
        }
        assert_eq!(dec(&p).unwrap().op, HoldOp::Acquire);
        assert_eq!(
            dec(&release_parts(&[0x5a; 48])).unwrap().op,
            HoldOp::Release
        );
    }

    #[test]
    fn single_field_negatives_assert_the_exact_error() {
        let p = parts();
        assert_eq!(
            dec(&p.with("tag", b"pqvcs/legalhold/v2\0".to_vec())),
            fail(RecordErrorKind::UnknownRecord, 0)
        );

        // bad signed headers: unknown profile and wrong strict Key_ID count
        let mut bad_profile = e::sh_strict();
        bad_profile[4] ^= 1;
        assert_eq!(
            dec(&p.with("sh", bad_profile)),
            fail(RecordErrorKind::InvalidValue, p.at("sh") + 4)
        );
        let bad_count = [
            e::b(b"pqvcs-profile-strict-v1"),
            e::b(b"ML-DSA-87"),
            e::list(&[]),
        ]
        .concat();
        assert_eq!(
            dec(&p.with("sh", bad_count)),
            fail(RecordErrorKind::InvalidValue, p.at("sh") + 40)
        );

        // a CTX repo of neither 0 nor 16 bytes is malformed at its N prefix
        let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(2)].concat();
        assert_eq!(
            dec(&p.with("ctx", bad_ctx)),
            fail(RecordErrorKind::Malformed, p.at("ctx") + 40)
        );

        // op is the closed set 1 acquire, 2 release
        for op in [0u64, 3] {
            assert_eq!(
                dec(&p.with("op", e::u(op))),
                fail(RecordErrorKind::InvalidValue, p.at("op") + 7)
            );
        }

        // holdID is D, exactly 16 bytes
        for width in [15usize, 17] {
            assert_eq!(
                dec(&p.with("holdID", e::b(&vec![9; width]))),
                fail(RecordErrorKind::Malformed, p.at("holdID"))
            );
        }

        // region is [a-z0-9-]{2,32}; every violation is at the first content byte
        for region in [
            b"a".to_vec(),
            b"US".to_vec(),
            b"us_east".to_vec(),
            vec![b'a'; 33],
            vec![0xff, b'a'],
        ] {
            assert_eq!(
                dec(&p.with("region", e::b(&region))),
                fail(RecordErrorKind::InvalidValue, p.at("region") + 4),
                "region {region:?}"
            );
        }

        // the exact target object set is nonempty, sorted and unique
        assert_eq!(
            dec(&p.with("targets", e::list(&[]))),
            fail(RecordErrorKind::InvalidValue, p.at("targets"))
        );
        let first = item(1, 7);
        let second = item(2, 8);
        let second_item_at = p.at("targets") + 4 + first.len();
        for items in [
            vec![second.clone(), first.clone()],
            vec![first.clone(), first.clone()],
        ] {
            assert_eq!(
                dec(&p.with("targets", e::list(&items))),
                fail(RecordErrorKind::InvalidValue, second_item_at)
            );
        }

        // target IDs use a registered algorithm and the algorithm's digest width
        let bad_alg_id = [e::b(b"md5"), e::b(&[1; 48])].concat();
        let bad_alg_item = [bad_alg_id, e::u(7)].concat();
        assert_eq!(
            dec(&p.with("targets", e::list(&[bad_alg_item]))),
            fail(RecordErrorKind::InvalidValue, p.at("targets") + 4 + 4)
        );
        let bad_width_id = [e::b(b"sha384"), e::b(&[1; 47])].concat();
        let bad_width_item = [bad_width_id, e::u(7)].concat();
        assert_eq!(
            dec(&p.with("targets", e::list(&[bad_width_item]))),
            fail(RecordErrorKind::Malformed, p.at("targets") + 4 + 10)
        );

        // a high count cannot fit the minimum item width in the remaining input
        assert_eq!(
            dec(&p.with("targets", list_count(3, &[first.clone(), second.clone()]))),
            fail(RecordErrorKind::Malformed, p.at("targets"))
        );
        // a count of 2^32-1 with no items is refused before any allocation
        assert_eq!(
            dec(&p.with("targets", vec![0xff; 4])),
            fail(RecordErrorKind::Malformed, p.at("targets"))
        );

        // acquireDigest is empty exactly for acquire; release names a 48/64-byte digest
        assert_eq!(
            dec(&p.with("acquireDigest", e::b(&[1]))),
            fail(RecordErrorKind::InvalidValue, p.at("acquireDigest") + 4)
        );
        assert_eq!(
            dec(&release_parts(b"")),
            fail(RecordErrorKind::InvalidValue, p.at("acquireDigest"))
        );
        for width in [1usize, 47, 65] {
            assert_eq!(
                dec(&release_parts(&vec![0x5a; width])),
                fail(RecordErrorKind::Malformed, p.at("acquireDigest")),
                "width {width}"
            );
        }

        // bytes after acquireDigest are trailing bytes
        let mut trailing = p.bytes();
        trailing.push(0);
        assert_eq!(
            LegalHold::decode(&trailing),
            fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
        );
    }

    #[test]
    fn truncation_is_refused_at_or_before_every_cut() {
        let ok = parts().bytes();
        for cut in 0..ok.len() {
            let err = LegalHold::decode(&ok[..cut]).unwrap_err();
            match err.kind {
                RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
        // targetCut has no forbidden value; cutting inside its U is the field negative
        let cut = parts().at("targetCut") + 4;
        assert_eq!(
            LegalHold::decode(&ok[..cut]),
            fail(RecordErrorKind::Truncated, cut)
        );
    }

    #[test]
    fn admission_is_core_but_requires_an_active_profile() {
        let p = parts();
        let hold = dec(&p).unwrap();
        assert_eq!(hold.admit(&ProfileSet::singleton(Profile::Strict)), Ok(()));
        assert_eq!(hold.admit(&ProfileSet::all()), Ok(()));
        assert_eq!(
            hold.admit(&ProfileSet::singleton(Profile::Default)),
            Err(RecordError::new(
                RecordErrorKind::NotEnabled,
                p.at("sh") + 4
            ))
        );

        let default_parts = p.with("sh", e::sh_default());
        let default_hold = dec(&default_parts).unwrap();
        assert_eq!(
            default_hold.admit(&ProfileSet::singleton(Profile::Default)),
            Ok(())
        );
        assert_eq!(
            default_hold.admit(&ProfileSet::singleton(Profile::Strict)),
            Err(RecordError::new(
                RecordErrorKind::NotEnabled,
                default_parts.at("sh") + 4
            ))
        );
    }

    #[test]
    fn open_holds_apply_rules_and_refusals_leave_the_set_unchanged() {
        let p = parts();
        let acquire = dec(&p).unwrap();
        let digest = vec![0x5a; 48];
        let mut holds = OpenHolds::default();
        assert_eq!(holds.apply(&acquire, &digest), Ok(()));
        assert!(holds.is_held(&typed_id(1)));
        assert!(holds.is_held(&typed_id(2)));
        assert!(!holds.is_held(&typed_id(3)));
        assert!(holds.is_held_version(&typed_id(1), 7));
        assert!(!holds.is_held_version(&typed_id(1), 8));
        assert!(holds.is_held_version(&typed_id(2), 8));

        // an existing open holdID is never last-writer-wins
        let before = holds.clone();
        assert_eq!(
            holds.apply(&acquire, &digest),
            Err(RecordError::new(
                RecordErrorKind::MonotonicityViolation,
                p.at("holdID") + 4
            ))
        );
        assert_eq!(holds, before);

        // a digest that does not match the open acquire is an unknown unlock
        let rp = release_parts(&digest);
        let bad_digest = dec(&release_parts(&[0x33; 48])).unwrap();
        assert_eq!(
            holds.apply(&bad_digest, &digest),
            Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                rp.at("acquireDigest") + 4
            ))
        );
        assert_eq!(holds, before);

        // scope, region and targets must be exactly those of the acquire
        let other_domain = [e::d(9), e::d(2), e::b(&[3; 16]), e::d(4), e::u(2)].concat();
        let wrong_ctx = dec(&rp.with("ctx", other_domain)).unwrap();
        assert_eq!(
            holds.apply(&wrong_ctx, &digest),
            Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                rp.at("ctx")
            ))
        );
        assert_eq!(holds, before);
        let wrong_region = dec(&rp.with("region", e::b(b"eu-west-1"))).unwrap();
        assert_eq!(
            holds.apply(&wrong_region, &digest),
            Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                rp.at("region") + 4
            ))
        );
        assert_eq!(holds, before);
        let wrong_targets = dec(&rp.with("targets", e::list(&[item(1, 7)]))).unwrap();
        assert_eq!(
            holds.apply(&wrong_targets, &digest),
            Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                rp.at("targets")
            ))
        );
        assert_eq!(holds, before);

        // the exact digest, scope, region and targets remove the one hold;
        // a later policy epoch alone is not a scope change
        let release = dec(&rp.with("ctx", e::ctx(5))).unwrap();
        assert_eq!(holds.apply(&release, &digest), Ok(()));
        assert!(!holds.is_held(&typed_id(1)));
        assert!(!holds.is_held(&typed_id(2)));

        // with no open holdID the same digest is unknown; the empty set is unchanged
        let empty = holds.clone();
        assert_eq!(
            holds.apply(&release, &digest),
            Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                rp.at("acquireDigest") + 4
            ))
        );
        assert_eq!(holds, empty);
    }

    #[test]
    fn releasing_one_of_two_overlapping_holds_keeps_the_object_held() {
        let first_digest = vec![0x41; 48];
        let second_digest = vec![0x42; 48];
        let first_parts = parts()
            .with("holdID", e::d(10))
            .with("targets", e::list(&[item(1, 7), item(2, 8)]));
        let second_parts = parts()
            .with("holdID", e::d(11))
            .with("targets", e::list(&[item(2, 8), item(3, 9)]));
        let first_acquire = dec(&first_parts).unwrap();
        let second_acquire = dec(&second_parts).unwrap();

        let mut holds = OpenHolds::default();
        holds.apply(&first_acquire, &first_digest).unwrap();
        holds.apply(&second_acquire, &second_digest).unwrap();
        assert!(holds.is_held(&typed_id(2)));

        let first_release_parts = first_parts
            .with("op", e::u(2))
            .with("acquireDigest", e::b(&first_digest));
        let first_release = dec(&first_release_parts).unwrap();
        assert_eq!(holds.apply(&first_release, &first_digest), Ok(()));
        assert!(!holds.is_held(&typed_id(1)));
        assert!(holds.is_held(&typed_id(2)));
        assert!(holds.is_held(&typed_id(3)));

        let second_release_parts = second_parts
            .with("op", e::u(2))
            .with("acquireDigest", e::b(&second_digest));
        let second_release = dec(&second_release_parts).unwrap();
        assert_eq!(holds.apply(&second_release, &second_digest), Ok(()));
        assert!(!holds.is_held(&typed_id(2)));
        assert!(!holds.is_held(&typed_id(3)));
    }
}
