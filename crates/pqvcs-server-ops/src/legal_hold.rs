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

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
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
