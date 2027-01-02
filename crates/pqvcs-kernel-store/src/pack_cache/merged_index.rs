//! Merged, fanout-accelerated in-memory pack index across packfiles.

use std::cmp::Ordering as CmpOrdering;
use std::collections::HashSet;
use std::io;
use std::path::Path;
#[cfg(debug_assertions)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::super::pack::{LoadedPackIndex, LookupHit};
use super::handle_pool::PackHandleSlot;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

/// Number of entries in the first-byte fanout table (`fanout[b]..fanout[b + 1]`).
const FANOUT_LEN: usize = 257;

#[derive(Debug, Clone, Copy)]
struct MergedLocation {
    pack_slot: usize,
    hit: LookupHit,
}

fn build_fanout(counts: &[usize; 256]) -> [usize; FANOUT_LEN] {
    let mut fanout = [0usize; FANOUT_LEN];
    let mut running: usize = 0;
    for (i, &c) in counts.iter().enumerate() {
        if let Some(slot) = fanout.get_mut(i) {
            *slot = running;
        }
        running = running.saturating_add(c);
    }
    if let Some(last) = fanout.get_mut(256) {
        *last = running;
    }
    fanout
}

fn push_merged_entry(
    digests: &mut Vec<u8>,
    locations: &mut Vec<MergedLocation>,
    counts: &mut [usize; 256],
    digest: &[u8],
    loc: MergedLocation,
) -> io::Result<()> {
    let first_byte = *digest
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty digest in pack index"))?;
    if let Some(bucket) = counts.get_mut(usize::from(first_byte)) {
        *bucket = bucket.saturating_add(1);
    }
    digests.extend_from_slice(digest);
    locations.push(loc);
    Ok(())
}

fn remap_location(loc: MergedLocation, slot_remap: Option<&[usize]>) -> io::Result<MergedLocation> {
    let Some(remap) = slot_remap else {
        return Ok(loc);
    };
    let &pack_slot = remap.get(loc.pack_slot).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "pack slot remap out of bounds")
    })?;
    Ok(MergedLocation {
        pack_slot,
        hit: loc.hit,
    })
}

/// Merged, sorted, fanout-accelerated index table for a single [`HashAlgorithm`].
#[derive(Debug, Clone)]
struct MergedAlgIndex {
    digest_len: usize,
    count: usize,
    fanout: [usize; FANOUT_LEN],
    digests: Vec<u8>,
    locations: Vec<MergedLocation>,
}

impl MergedAlgIndex {
    fn empty(alg: HashAlgorithm) -> Self {
        Self {
            digest_len: alg.len(),
            count: 0,
            fanout: [0; FANOUT_LEN],
            digests: Vec::new(),
            locations: Vec::new(),
        }
    }

    fn validate_layout(&self) -> io::Result<()> {
        if self.digest_len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "merged index digest length must be non-zero",
            ));
        }
        let expected_bytes = self.count.checked_mul(self.digest_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "merged digest buffer overflow")
        })?;
        if self.digests.len() != expected_bytes || self.locations.len() != self.count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "merged index layout invariant violated",
            ));
        }
        Ok(())
    }

    fn from_single_pack(
        alg: HashAlgorithm,
        pack_slot: usize,
        idx: &LoadedPackIndex,
    ) -> io::Result<Self> {
        let count = idx.entry_count();
        if count == 0 {
            return Ok(Self::empty(alg));
        }
        let digest_len = alg.len();
        let digests_cap = count.checked_mul(digest_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "merged digest buffer overflow")
        })?;
        let mut digests = Vec::with_capacity(digests_cap);
        let mut locations = Vec::with_capacity(count);
        let mut counts = [0usize; 256];

        for i in 0..count {
            let (digest, hit) = idx.entry_at(i)?;
            if digest.len() != digest_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "merged index digest length mismatch",
                ));
            }
            push_merged_entry(
                &mut digests,
                &mut locations,
                &mut counts,
                digest,
                MergedLocation { pack_slot, hit },
            )?;
        }

        let fanout = build_fanout(&counts);
        Ok(Self {
            digest_len,
            count: locations.len(),
            fanout,
            digests,
            locations,
        })
    }

    /// Linearly merges two sorted digest tables, keeping the lower `pack_slot`
    /// on duplicate digests and computing the 257-entry `fanout` table in one pass.
    fn merge_two(&self, right: Self) -> io::Result<Self> {
        self.merge_two_with_remap(None, right)
    }

    fn merge_two_with_remap(
        &self,
        left_slot_remap: Option<&[usize]>,
        right: Self,
    ) -> io::Result<Self> {
        self.validate_layout()?;
        right.validate_layout()?;
        if self.digest_len != right.digest_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "merged index digest length mismatch",
            ));
        }
        if self.count == 0 {
            return Ok(right);
        }
        if right.count == 0 {
            let Some(remap) = left_slot_remap else {
                return Ok(self.clone());
            };
            let mut remapped_locations = Vec::with_capacity(self.locations.len());
            for &loc in &self.locations {
                remapped_locations.push(remap_location(loc, Some(remap))?);
            }
            return Ok(Self {
                digest_len: self.digest_len,
                count: self.count,
                fanout: self.fanout,
                digests: self.digests.clone(),
                locations: remapped_locations,
            });
        }

        let digest_len = self.digest_len;
        let max_entries = self.count.checked_add(right.count).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "merged index count overflow")
        })?;
        let digests_cap = max_entries.checked_mul(digest_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "merged digest buffer overflow")
        })?;
        let mut digests = Vec::with_capacity(digests_cap);
        let mut locations = Vec::with_capacity(max_entries);
        let mut counts = [0usize; 256];

        let mut left_iter = self
            .digests
            .chunks_exact(digest_len)
            .zip(self.locations.iter().copied());
        let mut right_iter = right
            .digests
            .chunks_exact(digest_len)
            .zip(right.locations.iter().copied());

        let mut left_cur = left_iter.next();
        let mut right_cur = right_iter.next();

        while let (Some((ld, ll)), Some((rd, rl))) = (left_cur, right_cur) {
            let (digest, loc) = match ld.cmp(rd) {
                CmpOrdering::Less => {
                    left_cur = left_iter.next();
                    (ld, remap_location(ll, left_slot_remap)?)
                }
                CmpOrdering::Greater => {
                    right_cur = right_iter.next();
                    (rd, rl)
                }
                CmpOrdering::Equal => {
                    left_cur = left_iter.next();
                    right_cur = right_iter.next();
                    let remapped_left = remap_location(ll, left_slot_remap)?;
                    let winner = if remapped_left.pack_slot <= rl.pack_slot {
                        remapped_left
                    } else {
                        rl
                    };
                    (ld, winner)
                }
            };
            push_merged_entry(&mut digests, &mut locations, &mut counts, digest, loc)?;
        }

        if let Some((ld, ll)) = left_cur {
            push_merged_entry(
                &mut digests,
                &mut locations,
                &mut counts,
                ld,
                remap_location(ll, left_slot_remap)?,
            )?;
            for (ld, ll) in left_iter {
                push_merged_entry(
                    &mut digests,
                    &mut locations,
                    &mut counts,
                    ld,
                    remap_location(ll, left_slot_remap)?,
                )?;
            }
        }
        if let Some((rd, rl)) = right_cur {
            push_merged_entry(&mut digests, &mut locations, &mut counts, rd, rl)?;
            for (rd, rl) in right_iter {
                push_merged_entry(&mut digests, &mut locations, &mut counts, rd, rl)?;
            }
        }

        let fanout = build_fanout(&counts);
        Ok(Self {
            digest_len,
            count: locations.len(),
            fanout,
            digests,
            locations,
        })
    }

    fn build_for_slots<'a, I>(alg: HashAlgorithm, slot_indexes: I) -> io::Result<Self>
    where
        I: IntoIterator<Item = (usize, &'a LoadedPackIndex)>,
    {
        let mut tables: Vec<Self> = Vec::new();
        for (pack_slot, idx) in slot_indexes {
            if idx.alg() == alg && idx.entry_count() > 0 {
                tables.push(Self::from_single_pack(alg, pack_slot, idx)?);
            }
        }
        if tables.is_empty() {
            return Ok(Self::empty(alg));
        }

        // Bottom-up pairwise 2-way merge tree over already-sorted pack tables.
        while tables.len() > 1 {
            let mut next_level = Vec::with_capacity(tables.len().div_ceil(2));
            let mut iter = tables.into_iter();
            while let Some(left) = iter.next() {
                if let Some(right) = iter.next() {
                    next_level.push(left.merge_two(right)?);
                } else {
                    next_level.push(left);
                }
            }
            tables = next_level;
        }
        Ok(tables
            .into_iter()
            .next()
            .unwrap_or_else(|| Self::empty(alg)))
    }

    fn build(alg: HashAlgorithm, indexes: &[Arc<LoadedPackIndex>]) -> io::Result<Self> {
        Self::build_for_slots(
            alg,
            indexes
                .iter()
                .enumerate()
                .map(|(pack_slot, idx)| (pack_slot, idx.as_ref())),
        )
    }

    fn lookup(&self, digest: &[u8]) -> Option<MergedLocation> {
        if self.count == 0 || digest.len() != self.digest_len {
            return None;
        }
        let first = usize::from(*digest.first()?);
        let mut lo = *self.fanout.get(first)?;
        let mut hi = *self.fanout.get(first.saturating_add(1))?;
        while lo < hi {
            let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
            let rec_start = mid.checked_mul(self.digest_len)?;
            let rec_end = rec_start.checked_add(self.digest_len)?;
            let rec_digest = self.digests.get(rec_start..rec_end)?;
            match rec_digest.cmp(digest) {
                CmpOrdering::Less => lo = mid.saturating_add(1),
                CmpOrdering::Greater => hi = mid,
                CmpOrdering::Equal => return self.locations.get(mid).copied(),
            }
        }
        None
    }
}

/// Immutable merged index snapshot shared by [`super::PackIndexState`],
/// [`super::PackIndexSnapshot`], and [`super::PackReadSnapshot`].
#[derive(Debug)]
pub(super) struct MergedPackSnapshot {
    indexes: Arc<[Arc<LoadedPackIndex>]>,
    slots: Arc<[Arc<PackHandleSlot>]>,
    sha384: MergedAlgIndex,
    sha512: MergedAlgIndex,
    #[cfg(debug_assertions)]
    probes: Arc<AtomicUsize>,
}

impl MergedPackSnapshot {
    pub(super) fn empty() -> Self {
        Self {
            indexes: Arc::from([]),
            slots: Arc::from([]),
            sha384: MergedAlgIndex::empty(HashAlgorithm::Sha384),
            sha512: MergedAlgIndex::empty(HashAlgorithm::Sha512),
            #[cfg(debug_assertions)]
            probes: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[cfg(debug_assertions)]
    pub(super) fn with_probe_counter(mut self, probes: Arc<AtomicUsize>) -> Self {
        self.probes = probes;
        self
    }

    pub(super) fn build(
        indexes: Arc<[Arc<LoadedPackIndex>]>,
        slots: Arc<[Arc<PackHandleSlot>]>,
    ) -> io::Result<Self> {
        let sha384 = MergedAlgIndex::build(HashAlgorithm::Sha384, &indexes)?;
        let sha512 = MergedAlgIndex::build(HashAlgorithm::Sha512, &indexes)?;
        Ok(Self {
            indexes,
            slots,
            sha384,
            sha512,
            #[cfg(debug_assertions)]
            probes: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub(super) fn append_packs(
        &self,
        indexes: Arc<[Arc<LoadedPackIndex>]>,
        slots: Arc<[Arc<PackHandleSlot>]>,
        slot_remap: &[usize],
        added_slots: &[(usize, Arc<LoadedPackIndex>)],
    ) -> io::Result<Self> {
        if slot_remap.len() != self.indexes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pack slot remap length mismatch",
            ));
        }
        let added_sha384 = MergedAlgIndex::build_for_slots(
            HashAlgorithm::Sha384,
            added_slots
                .iter()
                .map(|(pack_slot, idx)| (*pack_slot, idx.as_ref())),
        )?;
        let added_sha512 = MergedAlgIndex::build_for_slots(
            HashAlgorithm::Sha512,
            added_slots
                .iter()
                .map(|(pack_slot, idx)| (*pack_slot, idx.as_ref())),
        )?;
        let sha384 = self
            .sha384
            .merge_two_with_remap(Some(slot_remap), added_sha384)?;
        let sha512 = self
            .sha512
            .merge_two_with_remap(Some(slot_remap), added_sha512)?;
        Ok(Self {
            indexes,
            slots,
            sha384,
            sha512,
            #[cfg(debug_assertions)]
            probes: Arc::clone(&self.probes),
        })
    }

    #[inline]
    fn record_probe(&self) {
        #[cfg(debug_assertions)]
        self.probes.fetch_add(1, Ordering::Relaxed);
    }

    fn alg_index(&self, alg: HashAlgorithm) -> &MergedAlgIndex {
        match alg {
            HashAlgorithm::Sha384 => &self.sha384,
            HashAlgorithm::Sha512 => &self.sha512,
        }
    }

    pub(super) fn contains(&self, id: &ObjectId) -> bool {
        self.record_probe();
        self.alg_index(id.alg()).lookup(id.digest()).is_some()
    }

    pub(super) fn lookup_uncompressed_len(&self, id: &ObjectId) -> Option<u32> {
        self.record_probe();
        self.alg_index(id.alg())
            .lookup(id.digest())
            .map(|loc| loc.hit.uncompressed_len())
    }

    pub(super) fn lookup(&self, id: &ObjectId) -> Option<(&Arc<PackHandleSlot>, LookupHit)> {
        self.record_probe();
        let loc = self.alg_index(id.alg()).lookup(id.digest())?;
        let slot = self.slots.get(loc.pack_slot)?;
        Some((slot, loc.hit))
    }

    pub(super) fn pack_count(&self) -> usize {
        self.indexes.len()
    }

    pub(super) fn count_unreachable(
        &self,
        reachable: &HashSet<ObjectId>,
    ) -> Result<u64, KernelError> {
        let mut total: u64 = 0;
        for idx in self.indexes.iter() {
            total = total.saturating_add(idx.count_unreachable(reachable)?);
        }
        Ok(total)
    }

    pub(super) fn reachable_objects_exclusive_to_packs(
        &self,
        superseded_pack_paths: &HashSet<&Path>,
        retained_pack_paths: &HashSet<&Path>,
        reachable: &HashSet<ObjectId>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        if superseded_pack_paths.is_empty() || reachable.is_empty() {
            return Ok(Vec::new());
        }

        let mut superseded_idxs: Vec<&LoadedPackIndex> = Vec::new();
        let mut retained_idxs: Vec<&LoadedPackIndex> = Vec::new();
        for idx in self.indexes.iter() {
            let path = idx.pack_path();
            if superseded_pack_paths.contains(path) {
                superseded_idxs.push(idx.as_ref());
            } else if retained_pack_paths.contains(path) && idx.entry_count() > 0 {
                retained_idxs.push(idx.as_ref());
            }
        }

        let mut retained_membership: Option<RetainedMembership<'_>> = None;
        let mut seen: HashSet<ObjectId> = HashSet::new();
        let mut out: Vec<ObjectId> = Vec::new();
        for idx in superseded_idxs {
            let alg = idx.alg();
            for i in 0..idx.entry_count() {
                let (digest, _) = idx.entry_at(i)?;
                let id = ObjectId::from_digest(alg, digest).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "index digest length mismatch")
                })?;
                if !reachable.contains(&id) || !seen.insert(id.clone()) {
                    continue;
                }
                let membership = match &retained_membership {
                    Some(m) => m,
                    None => retained_membership.insert(RetainedMembership::build(&retained_idxs)?),
                };
                if !membership.contains(&id)? {
                    out.push(id);
                }
            }
        }

        Ok(out)
    }
}

#[derive(Debug)]
enum RetainedMembership<'a> {
    Empty,
    Single(&'a LoadedPackIndex),
    Indexed(HashSet<(HashAlgorithm, &'a [u8])>),
}

impl<'a> RetainedMembership<'a> {
    fn build(retained_idxs: &[&'a LoadedPackIndex]) -> io::Result<Self> {
        match retained_idxs {
            [] => Ok(Self::Empty),
            [single] => Ok(Self::Single(single)),
            many => {
                let total_entries = many
                    .iter()
                    .fold(0usize, |acc, idx| acc.saturating_add(idx.entry_count()));
                let mut entries = HashSet::with_capacity(total_entries);
                for idx in many {
                    let alg = idx.alg();
                    for i in 0..idx.entry_count() {
                        let (digest, _) = idx.entry_at(i)?;
                        entries.insert((alg, digest));
                    }
                }
                Ok(Self::Indexed(entries))
            }
        }
    }

    fn contains(&self, id: &ObjectId) -> io::Result<bool> {
        match self {
            Self::Empty => Ok(false),
            Self::Single(retained) => Ok(retained.lookup(id)?.is_some()),
            Self::Indexed(entries) => Ok(entries.contains(&(id.alg(), id.digest()))),
        }
    }
}
