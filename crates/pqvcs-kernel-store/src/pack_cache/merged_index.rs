//! Merged, fanout-accelerated in-memory pack index across packfiles.

use std::cmp::Ordering as CmpOrdering;
use std::collections::HashSet;
use std::io;
use std::path::Path;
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

/// Merged, sorted, fanout-accelerated index table for a single [`HashAlgorithm`].
#[derive(Debug)]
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

    fn build(alg: HashAlgorithm, indexes: &[Arc<LoadedPackIndex>]) -> io::Result<Self> {
        let digest_len = alg.len();
        let mut total_entries: usize = 0;
        for idx in indexes {
            if idx.alg() == alg {
                total_entries = total_entries
                    .checked_add(idx.entry_count())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "merged index count overflow")
                    })?;
            }
        }
        if total_entries == 0 {
            return Ok(Self::empty(alg));
        }

        let mut entries: Vec<(&[u8], MergedLocation)> = Vec::with_capacity(total_entries);
        for (pack_slot, idx) in indexes.iter().enumerate() {
            if idx.alg() != alg {
                continue;
            }
            for i in 0..idx.entry_count() {
                let (digest, hit) = idx.entry_at(i)?;
                if digest.len() != digest_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "merged index digest length mismatch",
                    ));
                }
                entries.push((digest, MergedLocation { pack_slot, hit }));
            }
        }

        // Stable run-aware merge sort preserves lowest `pack_slot` order for duplicate digests.
        entries.sort_by(|a, b| a.0.cmp(b.0));

        let digests_cap = entries.len().checked_mul(digest_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "merged digest buffer overflow")
        })?;
        let mut digests = Vec::with_capacity(digests_cap);
        let mut locations = Vec::with_capacity(entries.len());
        let mut counts = [0usize; 256];
        let mut prev_digest: Option<&[u8]> = None;

        for (digest, loc) in entries {
            if prev_digest == Some(digest) {
                continue;
            }
            prev_digest = Some(digest);
            let first_byte = *digest.first().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "empty digest in pack index")
            })?;
            if let Some(bucket) = counts.get_mut(usize::from(first_byte)) {
                *bucket = bucket.saturating_add(1);
            }
            digests.extend_from_slice(digest);
            locations.push(loc);
        }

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

        Ok(Self {
            digest_len,
            count: locations.len(),
            fanout,
            digests,
            locations,
        })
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
}

impl MergedPackSnapshot {
    pub(super) fn empty() -> Self {
        Self {
            indexes: Arc::from([]),
            slots: Arc::from([]),
            sha384: MergedAlgIndex::empty(HashAlgorithm::Sha384),
            sha512: MergedAlgIndex::empty(HashAlgorithm::Sha512),
        }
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
        })
    }

    fn alg_index(&self, alg: HashAlgorithm) -> &MergedAlgIndex {
        match alg {
            HashAlgorithm::Sha384 => &self.sha384,
            HashAlgorithm::Sha512 => &self.sha512,
        }
    }

    pub(super) fn contains(&self, id: &ObjectId) -> bool {
        self.alg_index(id.alg()).lookup(id.digest()).is_some()
    }

    pub(super) fn lookup_uncompressed_len(&self, id: &ObjectId) -> Option<u32> {
        self.alg_index(id.alg())
            .lookup(id.digest())
            .map(|loc| loc.hit.uncompressed_len())
    }

    pub(super) fn lookup(&self, id: &ObjectId) -> Option<(&Arc<PackHandleSlot>, LookupHit)> {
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
        if superseded_pack_paths.is_empty() {
            return Ok(Vec::new());
        }

        let mut superseded_idxs: Vec<&LoadedPackIndex> = Vec::new();
        let mut retained_idxs: Vec<&LoadedPackIndex> = Vec::new();
        for idx in self.indexes.iter() {
            let path = idx.pack_path();
            if superseded_pack_paths.contains(path) {
                superseded_idxs.push(idx.as_ref());
            } else if retained_pack_paths.contains(path) {
                retained_idxs.push(idx.as_ref());
            }
        }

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
                let mut present_in_retained = false;
                for retained in &retained_idxs {
                    if retained.lookup(&id)?.is_some() {
                        present_in_retained = true;
                        break;
                    }
                }
                if !present_in_retained {
                    out.push(id);
                }
            }
        }

        Ok(out)
    }
}
