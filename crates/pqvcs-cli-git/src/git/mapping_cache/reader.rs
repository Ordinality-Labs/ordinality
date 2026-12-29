//! Digest-verified random-access reader for `.ord/git/mapping-cache` (v3).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use pqvcs_kernel::git::{GitId, GitSyncRecord, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::{
    by_git_entry_len, by_rev_entry_len, compute_page_digest, page_entry_count,
    CachedSyncPointHeader, BY_REV_FLAG_OBSERVED, TABLE_BY_GIT, TABLE_BY_REV,
};

/// Maximum number of verified pages retained in memory per [`MappingCacheReader`].
const MAX_CACHED_PAGES: usize = 64;

/// Result of a point lookup in the `by_rev` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevLookupEntry {
    /// Most recently recorded Git commit ID for this revision.
    pub git_id: GitId,
    /// `GitCommitRecord` object ID (`Origin::Observed` when `has_observed_record` is true).
    pub commit_record_id: ObjectId,
    /// Whether `commit_record_id` is the `Origin::Observed` import record for this revision.
    pub has_observed_record: bool,
}

/// Result of a point lookup in the `by_git` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLookupEntry {
    /// Ordinality revision ID mapped from this Git commit.
    pub revision_id: ObjectId,
    /// `GitCommitRecord` object ID for this Git commit.
    pub commit_record_id: ObjectId,
}

/// Error returned when a random-access cache page fails I/O or digest verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheCorrupt;

/// Strictly read-only, digest-verifying random-access reader for `.ord/git/mapping-cache` (v3).
#[derive(Debug)]
pub struct MappingCacheReader {
    file: File,
    hash_alg: HashAlgorithm,
    obj_alg: HashAlgorithm,
    git_fmt: ObjectFormat,
    page_entries: usize,
    by_rev_count: usize,
    by_git_count: usize,
    by_rev_offset: u64,
    by_git_offset: u64,
    header_digest: Vec<u8>,
    sync_point: GitSyncRecord,
    remote_branches: BTreeMap<Vec<u8>, ObjectId>,
    pages: HashMap<(u8, u32), Vec<u8>>,
    page_order: VecDeque<(u8, u32)>,
}

impl MappingCacheReader {
    pub(crate) fn from_parts(
        file: File,
        hash_alg: HashAlgorithm,
        header: CachedSyncPointHeader,
    ) -> Self {
        Self {
            file,
            hash_alg,
            obj_alg: header.obj_alg,
            git_fmt: header.git_fmt,
            page_entries: header.page_entries,
            by_rev_count: header.by_rev_count,
            by_git_count: header.by_git_count,
            by_rev_offset: header.by_rev_offset,
            by_git_offset: header.by_git_offset,
            header_digest: header.header_digest,
            sync_point: header.sync_point,
            remote_branches: header.remote_branches,
            pages: HashMap::new(),
            page_order: VecDeque::new(),
        }
    }

    /// The `GitSyncRecord` of the cached sync point.
    pub fn sync_point(&self) -> &GitSyncRecord {
        &self.sync_point
    }

    /// The Git object format (`Sha1` or `Sha256`) of the cached mapping.
    pub fn object_format(&self) -> ObjectFormat {
        self.git_fmt
    }

    /// Resolved remote-tracking branches (`<remote>/<branch>` -> revision `ObjectId`)
    /// read directly from the checksummed cache header.
    pub fn remote_branches(&self) -> &BTreeMap<Vec<u8>, ObjectId> {
        &self.remote_branches
    }

    /// Performs a digest-verified binary search in the `by_rev` table for `revision`.
    pub fn lookup_by_revision(
        &mut self,
        revision: &ObjectId,
    ) -> Result<Option<RevLookupEntry>, CacheCorrupt> {
        if self.by_rev_count == 0 || revision.alg() != self.obj_alg {
            return Ok(None);
        }
        let obj_len = self.obj_alg.len();
        let git_len = self.git_fmt.digest_len();
        let entry_len = by_rev_entry_len(obj_len, git_len).ok_or(CacheCorrupt)?;
        let Some(entry) = self.search_table(
            TABLE_BY_REV,
            self.by_rev_offset,
            self.by_rev_count,
            entry_len,
            obj_len,
            revision.digest(),
        )?
        else {
            return Ok(None);
        };
        let git_end = obj_len.checked_add(git_len).ok_or(CacheCorrupt)?;
        let rec_end = git_end.checked_add(obj_len).ok_or(CacheCorrupt)?;
        let git_slice = entry.get(obj_len..git_end).ok_or(CacheCorrupt)?;
        let rec_slice = entry.get(git_end..rec_end).ok_or(CacheCorrupt)?;
        let flags = *entry.get(rec_end).ok_or(CacheCorrupt)?;
        if flags & !BY_REV_FLAG_OBSERVED != 0 {
            return Err(CacheCorrupt);
        }
        let git_id = GitId::new(self.git_fmt, git_slice).map_err(|_| CacheCorrupt)?;
        let commit_record_id =
            ObjectId::from_digest(self.obj_alg, rec_slice).map_err(|_| CacheCorrupt)?;
        Ok(Some(RevLookupEntry {
            git_id,
            commit_record_id,
            has_observed_record: (flags & BY_REV_FLAG_OBSERVED) != 0,
        }))
    }

    /// Performs a digest-verified binary search in the `by_git` table for `git`.
    pub fn lookup_by_git(&mut self, git: &GitId) -> Result<Option<GitLookupEntry>, CacheCorrupt> {
        if self.by_git_count == 0 || git.format() != self.git_fmt {
            return Ok(None);
        }
        let obj_len = self.obj_alg.len();
        let git_len = self.git_fmt.digest_len();
        let entry_len = by_git_entry_len(obj_len, git_len).ok_or(CacheCorrupt)?;
        let Some(entry) = self.search_table(
            TABLE_BY_GIT,
            self.by_git_offset,
            self.by_git_count,
            entry_len,
            git_len,
            git.bytes(),
        )?
        else {
            return Ok(None);
        };
        let rev_end = git_len.checked_add(obj_len).ok_or(CacheCorrupt)?;
        let rec_end = rev_end.checked_add(obj_len).ok_or(CacheCorrupt)?;
        let rev_slice = entry.get(git_len..rev_end).ok_or(CacheCorrupt)?;
        let rec_slice = entry.get(rev_end..rec_end).ok_or(CacheCorrupt)?;
        let revision_id =
            ObjectId::from_digest(self.obj_alg, rev_slice).map_err(|_| CacheCorrupt)?;
        let commit_record_id =
            ObjectId::from_digest(self.obj_alg, rec_slice).map_err(|_| CacheCorrupt)?;
        Ok(Some(GitLookupEntry {
            revision_id,
            commit_record_id,
        }))
    }

    fn search_table(
        &mut self,
        table_tag: u8,
        table_offset: u64,
        total_entries: usize,
        entry_len: usize,
        key_len: usize,
        target_key: &[u8],
    ) -> Result<Option<Vec<u8>>, CacheCorrupt> {
        let page_count = total_entries.div_ceil(self.page_entries);
        let mut lo = 0usize;
        let mut hi = page_count;
        while lo < hi {
            let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
            let entries_in_page =
                page_entry_count(mid, page_count, total_entries, self.page_entries);
            let page = self.load_page(table_tag, table_offset, mid, entries_in_page, entry_len)?;
            let first_key = page.get(..key_len).ok_or(CacheCorrupt)?;
            let last_idx = entries_in_page.checked_sub(1).ok_or(CacheCorrupt)?;
            let last_start = last_idx.checked_mul(entry_len).ok_or(CacheCorrupt)?;
            let last_end = last_start.checked_add(key_len).ok_or(CacheCorrupt)?;
            let last_key = page.get(last_start..last_end).ok_or(CacheCorrupt)?;
            if first_key > last_key {
                return Err(CacheCorrupt);
            }
            if target_key < first_key {
                hi = mid;
            } else if target_key > last_key {
                lo = mid.saturating_add(1);
            } else {
                let mut e_lo = 0usize;
                let mut e_hi = entries_in_page;
                while e_lo < e_hi {
                    let e_mid = e_lo.saturating_add(e_hi.saturating_sub(e_lo) / 2);
                    let start = e_mid.checked_mul(entry_len).ok_or(CacheCorrupt)?;
                    let key_end = start.checked_add(key_len).ok_or(CacheCorrupt)?;
                    let key = page.get(start..key_end).ok_or(CacheCorrupt)?;
                    match key.cmp(target_key) {
                        std::cmp::Ordering::Less => e_lo = e_mid.saturating_add(1),
                        std::cmp::Ordering::Greater => e_hi = e_mid,
                        std::cmp::Ordering::Equal => {
                            let entry_end = start.checked_add(entry_len).ok_or(CacheCorrupt)?;
                            let found = page.get(start..entry_end).ok_or(CacheCorrupt)?;
                            return Ok(Some(found.to_vec()));
                        }
                    }
                }
                return Ok(None);
            }
        }
        Ok(None)
    }

    fn load_page(
        &mut self,
        table_tag: u8,
        table_offset: u64,
        page_index: usize,
        entries_in_page: usize,
        entry_len: usize,
    ) -> Result<&[u8], CacheCorrupt> {
        let page_idx_u32 = u32::try_from(page_index).map_err(|_| CacheCorrupt)?;
        let cache_key = (table_tag, page_idx_u32);
        if !self.pages.contains_key(&cache_key) {
            let digest_len = self.hash_alg.len();
            let full_page_bytes = self
                .page_entries
                .checked_mul(entry_len)
                .and_then(|n| n.checked_add(digest_len))
                .ok_or(CacheCorrupt)?;
            let rel_offset = u64::try_from(page_index)
                .ok()
                .and_then(|p| p.checked_mul(u64::try_from(full_page_bytes).ok()?))
                .ok_or(CacheCorrupt)?;
            let abs_offset = table_offset.checked_add(rel_offset).ok_or(CacheCorrupt)?;

            let payload_len = entries_in_page.checked_mul(entry_len).ok_or(CacheCorrupt)?;
            let disk_len = payload_len.checked_add(digest_len).ok_or(CacheCorrupt)?;
            let mut raw = vec![0u8; disk_len];
            self.file
                .seek(SeekFrom::Start(abs_offset))
                .map_err(|_| CacheCorrupt)?;
            self.file.read_exact(&mut raw).map_err(|_| CacheCorrupt)?;

            #[cfg(debug_assertions)]
            super::record_page_read();

            let (payload, expected_digest) =
                raw.split_at_checked(payload_len).ok_or(CacheCorrupt)?;
            let computed = compute_page_digest(
                self.hash_alg,
                &self.header_digest,
                table_tag,
                page_idx_u32,
                payload,
            );
            if computed.as_slice() != expected_digest {
                return Err(CacheCorrupt);
            }

            raw.truncate(payload_len);
            if self.pages.len() >= MAX_CACHED_PAGES
                && let Some(evict_key) = self.page_order.pop_front()
            {
                self.pages.remove(&evict_key);
            }
            self.page_order.push_back(cache_key);
            self.pages.insert(cache_key, raw);
        }
        self.pages
            .get(&cache_key)
            .map(Vec::as_slice)
            .ok_or(CacheCorrupt)
    }
}
