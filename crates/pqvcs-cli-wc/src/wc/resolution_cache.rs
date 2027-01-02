//! Local conflict resolution cache stored under `.ord/resolution-cache/`.
//!
//! Records manual resolutions from `ord resolve` keyed by a canonical hash of
//! the [`MultiConflict`] `(bases, adds)` multisets (ignoring `ConflictOrigin`
//! and side ordering) so repeated identical conflicts during rebases, stack
//! pulls, and PR syncs can be replayed automatically without altering any
//! `pqvcs-kernel` object or signed-record format.

pub mod bundle;

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::prefs::LayeredPreferences;
use pqvcs_cli_core::repo::{flush_dir, try_syncfs_dir};
use pqvcs_cli_core::temp_name::create_prefixed_temp_file;
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_kernel::atomic_rename::{atomic_publish_file, rename_with_retry, AtomicPublishOptions};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ConflictSide, EntryKind, MultiConflict};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_kernel::store::ObjectStore;

/// Subdirectory under `.ord/` holding cached conflict resolution records.
pub(crate) const RESOLUTION_CACHE_DIR: &str = "resolution-cache";

/// Default maximum number of cached resolution entries kept on disk.
pub(crate) const DEFAULT_MAX_CACHE_ENTRIES: usize = 512;

/// Default maximum age of a cached resolution entry (30 days, in seconds).
pub(crate) const DEFAULT_MAX_CACHE_AGE_SECS: u64 = 30 * 24 * 60 * 60;

/// Maximum byte length of a single cache file read from disk.
const MAX_CACHE_FILE_LEN: u64 = 4096;

/// Domain separation prefix for canonical conflict cache keys.
const CACHE_KEY_DOMAIN: &[u8] = b"ord/resolution-cache-key/v1\0";

/// File extension for resolution cache entries.
const CACHE_FILE_EXT: &str = ".cache";

/// A resolved tree entry outcome stored in `.ord/resolution-cache/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CachedResolution {
    /// The conflict was resolved by deleting the path.
    Absent,
    /// The conflict was resolved to a concrete non-conflict tree entry.
    Entry(Entry),
}

impl CachedResolution {
    /// Converts this cached resolution into an optional [`Entry`].
    pub fn into_entry(self) -> Option<Entry> {
        match self {
            Self::Absent => None,
            Self::Entry(entry) => Some(entry),
        }
    }

    /// Stable label describing the resolved entry kind.
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Entry(entry) => entry_kind_str(entry.kind),
        }
    }

    /// Target [`ObjectId`], if this resolution is not a deletion.
    pub fn target(&self) -> Option<&ObjectId> {
        match self {
            Self::Absent => None,
            Self::Entry(entry) => Some(&entry.target),
        }
    }
}

/// Metadata for one entry in `.ord/resolution-cache/` returned by [`ResolutionCache::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedEntryInfo {
    /// Hex cache key derived from canonical `(bases, adds)`.
    pub key: String,
    /// Unix timestamp (seconds) when the resolution was recorded.
    pub created_at: u64,
    /// Recorded resolution outcome.
    pub resolution: CachedResolution,
    /// Optional repository-relative path hint captured when the resolution was recorded.
    pub path_hint: Option<Vec<u8>>,
}

/// One committed conflict resolution passed to [`ResolutionCache::record_batch`].
#[derive(Debug, Clone, Copy)]
pub struct BatchRecordEntry<'a> {
    /// The resolved conflict whose canonical `(bases, adds)` form the cache key.
    pub conflict: &'a MultiConflict,
    /// Optional repository-relative path hint captured when the resolution was recorded.
    pub path_hint: Option<&'a [u8]>,
    /// Recorded resolution outcome.
    pub resolution: &'a CachedResolution,
}

/// Handle to a repository's local `.ord/resolution-cache/` directory.
#[derive(Debug, Clone)]
pub struct ResolutionCache {
    dir: PathBuf,
    max_entries: usize,
    max_age_secs: u64,
}

impl ResolutionCache {
    /// Opens a cache handle for `<repo_dir>/resolution-cache` using default
    /// entry-count and age bounds.
    pub fn open(repo_dir: &Path) -> Self {
        Self::with_limits(
            repo_dir,
            DEFAULT_MAX_CACHE_ENTRIES,
            DEFAULT_MAX_CACHE_AGE_SECS,
        )
    }

    /// Opens a cache handle with explicit `max_entries` and `max_age_secs` bounds.
    pub fn with_limits(repo_dir: &Path, max_entries: usize, max_age_secs: u64) -> Self {
        Self {
            dir: repo_dir.join(RESOLUTION_CACHE_DIR),
            max_entries,
            max_age_secs,
        }
    }

    /// Path to the `.ord/resolution-cache` directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns `true` if a cache entry recorded at `created_at` is expired at `now`.
    pub(crate) fn is_expired_at(&self, created_at: u64, now: u64) -> bool {
        is_expired(created_at, now, self.max_age_secs)
    }

    /// Returns the cache file path for a canonical `key`.
    pub fn entry_path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}{CACHE_FILE_EXT}"))
    }

    /// Writes a validated cache entry atomically under `.ord/resolution-cache/`
    /// preserving `created_at` and `path_hint` without modifying Views, refs,
    /// or the operation log.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn write_entry(
        &self,
        key: &str,
        created_at: u64,
        resolution: &CachedResolution,
        path_hint: Option<&[u8]>,
    ) -> Result<(), CliError> {
        validate_entry_for_write(key, resolution)?;

        fs::create_dir_all(&self.dir).map_err(|source| CliError::Io {
            path: self.dir.clone(),
            source,
        })?;

        let rendered = render_entry(created_at, resolution, path_hint);
        let target_path = self.entry_path(key);
        atomic_publish_file(
            &target_path,
            rendered.as_bytes(),
            AtomicPublishOptions::default()
                .with_temp_prefix("resolution.tmp")
                .with_sync_parent_dir(false),
        )
        .map_err(|err| CliError::Io {
            path: err.path,
            source: err.source,
        })?;
        flush_dir(&self.dir)?;
        Ok(())
    }

    /// Writes a batch of validated cache entries atomically under
    /// `.ord/resolution-cache/` using a single durability barrier (`syncfs(2)`
    /// when available, falling back to per-file `sync_all`) and a single
    /// `flush_dir` call after all renames complete.
    pub(crate) fn write_entries_batch(&self, entries: &[&CachedEntryInfo]) -> Result<(), CliError> {
        if entries.is_empty() {
            return Ok(());
        }

        for entry in entries {
            validate_entry_for_write(&entry.key, &entry.resolution)?;
        }

        fs::create_dir_all(&self.dir).map_err(|source| CliError::Io {
            path: self.dir.clone(),
            source,
        })?;

        struct StagedBatchCleanup {
            entries: VecDeque<(PathBuf, PathBuf)>,
        }

        impl Drop for StagedBatchCleanup {
            fn drop(&mut self) {
                for (temp_path, _) in &self.entries {
                    let _ = fs::remove_file(temp_path);
                }
            }
        }

        let mut staged = StagedBatchCleanup {
            entries: VecDeque::with_capacity(entries.len()),
        };

        for entry in entries {
            let (temp_path, mut file) = create_prefixed_temp_file(&self.dir, "resolution.tmp-")
                .map_err(|(path, source)| CliError::Io { path, source })?;
            let target_path = self.entry_path(&entry.key);
            staged.entries.push_back((temp_path.clone(), target_path));

            let rendered = render_entry(
                entry.created_at,
                &entry.resolution,
                entry.path_hint.as_deref(),
            );
            let write_res = file.write_all(rendered.as_bytes());
            drop(file);
            if let Err(source) = write_res {
                return Err(CliError::Io {
                    path: temp_path,
                    source,
                });
            }
        }

        if !try_syncfs_dir(&self.dir)? && !crate::wc::sync_policy::wc_skip_os_fsync() {
            for (temp_path, _) in &staged.entries {
                let file = OpenOptions::new()
                    .write(true)
                    .open(temp_path)
                    .map_err(|source| CliError::Io {
                        path: temp_path.clone(),
                        source,
                    })?;
                let sync_res = file.sync_all();
                drop(file);
                if let Err(source) = sync_res {
                    return Err(CliError::Io {
                        path: temp_path.clone(),
                        source,
                    });
                }
            }
        }

        while let Some((temp_path, target_path)) = staged.entries.front() {
            rename_with_retry(temp_path, target_path).map_err(|source| CliError::Io {
                path: target_path.clone(),
                source,
            })?;
            staged.entries.pop_front();
        }

        flush_dir(&self.dir)?;
        Ok(())
    }

    /// Records a committed resolution for `conflict` atomically and prunes
    /// expired or excess entries so local disk usage stays bounded.
    pub fn record(
        &self,
        conflict: &MultiConflict,
        path_hint: Option<&[u8]>,
        resolution: &CachedResolution,
        now: u64,
    ) -> Result<String, CliError> {
        if let CachedResolution::Entry(entry) = resolution
            && entry.kind == EntryKind::Conflict
        {
            return Err(CliError::Resolve(
                "cannot cache an unresolved conflict entry".to_owned(),
            ));
        }

        let key = multi_conflict_cache_key(conflict);
        fs::create_dir_all(&self.dir).map_err(|source| CliError::Io {
            path: self.dir.clone(),
            source,
        })?;

        let rendered = render_entry(now, resolution, path_hint);
        let target_path = self.entry_path(&key);
        atomic_publish_file(
            &target_path,
            rendered.as_bytes(),
            AtomicPublishOptions::default()
                .with_temp_prefix("resolution.tmp")
                .with_sync_parent_dir(false),
        )
        .map_err(|err| CliError::Io {
            path: err.path,
            source: err.source,
        })?;
        flush_dir(&self.dir)?;

        // Best-effort pruning of expired or excess entries.
        self.prune(now);
        Ok(key)
    }

    /// Records a batch of committed resolutions atomically using a single
    /// directory flush and a single prune pass.
    ///
    /// Returns the deduplicated canonical cache keys written. If multiple
    /// entries share the same canonical conflict key, the last entry wins.
    pub fn record_batch(
        &self,
        entries: &[BatchRecordEntry<'_>],
        now: u64,
    ) -> Result<Vec<String>, CliError> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }

        for entry in entries {
            if let CachedResolution::Entry(resolved) = entry.resolution
                && resolved.kind == EntryKind::Conflict
            {
                return Err(CliError::Resolve(
                    "cannot cache an unresolved conflict entry".to_owned(),
                ));
            }
        }

        let mut key_to_idx: HashMap<String, usize> = HashMap::with_capacity(entries.len());
        let mut deduped: Vec<CachedEntryInfo> = Vec::with_capacity(entries.len());
        for entry in entries {
            let key = multi_conflict_cache_key(entry.conflict);
            let info = CachedEntryInfo {
                key: key.clone(),
                created_at: now,
                resolution: entry.resolution.clone(),
                path_hint: entry.path_hint.map(<[u8]>::to_vec),
            };
            if let Some(&idx) = key_to_idx.get(&key) {
                if let Some(slot) = deduped.get_mut(idx) {
                    *slot = info;
                }
            } else {
                key_to_idx.insert(key, deduped.len());
                deduped.push(info);
            }
        }

        let refs: Vec<&CachedEntryInfo> = deduped.iter().collect();
        self.write_entries_batch(&refs)?;

        // Best-effort pruning of expired or excess entries once per batch.
        self.prune(now);
        Ok(deduped.into_iter().map(|entry| entry.key).collect())
    }

    /// Looks up a cached resolution for `(bases, adds)` and verifies that any
    /// referenced target object still exists in `store`.
    ///
    /// Missing, expired, corrupt, unreadable, or dangling cache entries are
    /// silently treated as cache misses (`None`).
    pub fn lookup(
        &self,
        store: &dyn ObjectStore,
        bases: &[ConflictSide],
        adds: &[ConflictSide],
        now: u64,
    ) -> Option<CachedResolution> {
        let key = conflict_cache_key(bases, adds);
        let path = self.entry_path(&key);
        let parsed = read_and_parse_entry(&path)?;
        if is_expired(parsed.created_at, now, self.max_age_secs) {
            return None;
        }
        match &parsed.resolution {
            CachedResolution::Absent => Some(CachedResolution::Absent),
            CachedResolution::Entry(entry) => {
                if store.contains(&entry.target).unwrap_or(false) {
                    Some(parsed.resolution)
                } else {
                    None
                }
            }
        }
    }

    /// Lists all valid, non-expired cached resolution entries sorted by
    /// `created_at` descending, then `key` ascending.
    pub fn list(&self, now: u64) -> Vec<CachedEntryInfo> {
        let mut items = self.scan_valid_entries();
        items.retain(|item| !is_expired(item.created_at, now, self.max_age_secs));
        items.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.key.cmp(&b.key))
        });
        items
    }

    /// Removes all cached resolution files under `.ord/resolution-cache/` and
    /// returns the number of cache files removed.
    pub fn clear(&self) -> Result<usize, CliError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(source) => {
                return Err(CliError::Io {
                    path: self.dir.clone(),
                    source,
                });
            }
        };

        let mut removed: usize = 0;
        for dir_entry in entries {
            let dir_entry = dir_entry.map_err(|source| CliError::Io {
                path: self.dir.clone(),
                source,
            })?;
            let path = dir_entry.path();
            if is_cache_file_name(&path) {
                match fs::remove_file(&path) {
                    Ok(()) => removed = removed.saturating_add(1),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(source) => return Err(CliError::Io { path, source }),
                }
            }
        }
        if removed > 0 {
            let _ = flush_dir(&self.dir);
        }
        Ok(removed)
    }

    /// Best-effort pruning of expired entries and oldest entries above `max_entries`.
    pub fn prune(&self, now: u64) {
        let Ok(read_dir) = fs::read_dir(&self.dir) else {
            return;
        };

        let mut valid: Vec<(u64, String, PathBuf)> = Vec::new();
        for entry in read_dir.flatten() {
            let path = entry.path();
            let Some(key) = cache_key_from_path(&path) else {
                continue;
            };
            match read_and_parse_entry(&path) {
                Some(parsed) if !is_expired(parsed.created_at, now, self.max_age_secs) => {
                    valid.push((parsed.created_at, key, path));
                }
                _ => {
                    let _ = fs::remove_file(&path);
                }
            }
        }

        if valid.len() > self.max_entries {
            // Sort oldest first; tie-break by key for determinism.
            valid.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let excess = valid.len().saturating_sub(self.max_entries);
            for (_, _, path) in valid.into_iter().take(excess) {
                let _ = fs::remove_file(&path);
            }
        }
    }

    fn scan_valid_entries(&self) -> Vec<CachedEntryInfo> {
        let Ok(read_dir) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in read_dir.flatten() {
            let path = entry.path();
            let Some(key) = cache_key_from_path(&path) else {
                continue;
            };
            if let Some(parsed) = read_and_parse_entry(&path) {
                out.push(CachedEntryInfo {
                    key,
                    created_at: parsed.created_at,
                    resolution: parsed.resolution,
                    path_hint: parsed.path_hint,
                });
            }
        }
        out
    }
}

/// Opens the repository's [`ResolutionCache`] unless disabled by either
/// `no_reuse_flag` (`--no-reuse-resolutions`) or the layered
/// `merge.reuse_resolutions` preference.
pub fn open_resolution_cache_if_enabled(
    repo_dir: &Path,
    no_reuse_flag: bool,
) -> Option<ResolutionCache> {
    if no_reuse_flag {
        return None;
    }
    let enabled = LayeredPreferences::load(Some(repo_dir))
        .map(|prefs| prefs.merge_reuse_resolutions())
        .unwrap_or(true);
    enabled.then(|| ResolutionCache::open(repo_dir))
}

/// Computes the canonical lowercase-hex cache key for a [`MultiConflict`].
///
/// Ignores [`MultiConflict::origin`] and side ordering while preserving
/// multiset multiplicity of both `bases` and `adds`.
pub(crate) fn multi_conflict_cache_key(conflict: &MultiConflict) -> String {
    conflict_cache_key(&conflict.bases, &conflict.adds)
}

/// Computes the canonical lowercase-hex cache key for `(bases, adds)` multisets.
pub(crate) fn conflict_cache_key(bases: &[ConflictSide], adds: &[ConflictSide]) -> String {
    let mut base_terms: Vec<Vec<u8>> = bases.iter().map(encode_side_canonical).collect();
    let mut add_terms: Vec<Vec<u8>> = adds.iter().map(encode_side_canonical).collect();
    base_terms.sort();
    add_terms.sort();

    let mut buf = Vec::new();
    buf.extend_from_slice(CACHE_KEY_DOMAIN);
    push_term_list(&mut buf, &base_terms);
    push_term_list(&mut buf, &add_terms);

    let digest = HashAlgorithm::Sha384.digest(&buf);
    hex::encode(digest)
}

fn push_term_list(buf: &mut Vec<u8>, terms: &[Vec<u8>]) {
    let count = u64::try_from(terms.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&count.to_be_bytes());
    for term in terms {
        let len = u64::try_from(term.len()).unwrap_or(u64::MAX);
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(term);
    }
}

fn encode_side_canonical(side: &ConflictSide) -> Vec<u8> {
    let mut out = Vec::new();
    match (side.kind, &side.target) {
        (None, None) => {
            out.push(0);
        }
        (Some(kind), Some(target)) => {
            let code = match kind {
                EntryKind::File => 1u8,
                EntryKind::Executable => 2u8,
                EntryKind::Symlink => 3u8,
                EntryKind::Directory => 4u8,
                EntryKind::Conflict => 5u8,
                EntryKind::Submodule => 6u8,
            };
            out.push(code);
            let alg_name = target.alg().name().as_bytes();
            let alg_len = u8::try_from(alg_name.len()).unwrap_or(u8::MAX);
            out.push(alg_len);
            out.extend_from_slice(alg_name);
            out.extend_from_slice(target.digest());
        }
        _ => {
            // Invalid side representation; encode distinctly so it never aliases valid sides.
            out.push(0xff);
        }
    }
    out
}

struct ParsedCacheEntry {
    created_at: u64,
    resolution: CachedResolution,
    path_hint: Option<Vec<u8>>,
}

fn validate_entry_for_write(key: &str, resolution: &CachedResolution) -> Result<(), CliError> {
    if !is_valid_cache_key(key) {
        return Err(CliError::Resolve(format!(
            "invalid resolution cache key '{key}'"
        )));
    }
    if let CachedResolution::Entry(entry) = resolution
        && entry.kind == EntryKind::Conflict
    {
        return Err(CliError::Resolve(
            "cannot cache an unresolved conflict entry".to_owned(),
        ));
    }
    Ok(())
}

fn render_entry(
    created_at: u64,
    resolution: &CachedResolution,
    path_hint: Option<&[u8]>,
) -> String {
    let mut out = String::new();
    out.push_str("version = 1\n");
    out.push_str(&format!("created_at = {created_at}\n"));
    out.push_str(&format!("kind = {}\n", resolution.kind_label()));
    if let Some(target) = resolution.target() {
        out.push_str(&format!("target = {}\n", target.render()));
    }
    if let Some(path) = path_hint
        && !path.is_empty()
    {
        out.push_str(&format!("path_hex = {}\n", hex::encode(path)));
    }
    out
}

fn read_and_parse_entry(path: &Path) -> Option<ParsedCacheEntry> {
    let bytes = match regular_file::read_bounded_following_symlinks(path, MAX_CACHE_FILE_LEN) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        _ => return None,
    };
    parse_entry(&bytes)
}

fn parse_entry(bytes: &[u8]) -> Option<ParsedCacheEntry> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut version: Option<u64> = None;
    let mut created_at: Option<u64> = None;
    let mut kind_str: Option<&str> = None;
    let mut target_str: Option<&str> = None;
    let mut path_hint: Option<Vec<u8>> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(" = ")?;
        match k {
            "version" => {
                if version.is_some() {
                    return None;
                }
                version = Some(v.parse::<u64>().ok()?);
            }
            "created_at" => {
                if created_at.is_some() {
                    return None;
                }
                created_at = Some(v.parse::<u64>().ok()?);
            }
            "kind" => {
                if kind_str.is_some() {
                    return None;
                }
                kind_str = Some(v);
            }
            "target" => {
                if target_str.is_some() {
                    return None;
                }
                target_str = Some(v);
            }
            "path_hex" => {
                if path_hint.is_some() {
                    return None;
                }
                path_hint = Some(hex::decode(v).ok()?);
            }
            _ => return None,
        }
    }

    if version != Some(1) {
        return None;
    }
    let created_at = created_at?;
    let resolution = match (kind_str?, target_str) {
        ("absent", None) => CachedResolution::Absent,
        (other, Some(target_raw)) => {
            let kind = parse_entry_kind(other)?;
            let target = ObjectId::parse(target_raw).ok()?;
            CachedResolution::Entry(Entry { kind, target })
        }
        _ => return None,
    };

    Some(ParsedCacheEntry {
        created_at,
        resolution,
        path_hint,
    })
}

fn entry_kind_str(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Executable => "executable",
        EntryKind::Symlink => "symlink",
        EntryKind::Directory => "directory",
        EntryKind::Conflict => "conflict",
        EntryKind::Submodule => "submodule",
    }
}

pub(crate) fn parse_entry_kind(s: &str) -> Option<EntryKind> {
    match s {
        "file" => Some(EntryKind::File),
        "executable" => Some(EntryKind::Executable),
        "symlink" => Some(EntryKind::Symlink),
        "directory" => Some(EntryKind::Directory),
        "submodule" => Some(EntryKind::Submodule),
        _ => None,
    }
}

fn is_expired(created_at: u64, now: u64, max_age_secs: u64) -> bool {
    now.saturating_sub(created_at) > max_age_secs
}

fn is_cache_file_name(path: &Path) -> bool {
    cache_key_from_path(path).is_some()
}

/// Returns `true` if `key` is a valid 96-character lowercase hex SHA-384 cache key.
pub(crate) fn is_valid_cache_key(key: &str) -> bool {
    key.len() == 96
        && key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn cache_key_from_path(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let key = name.strip_suffix(CACHE_FILE_EXT)?;
    if !is_valid_cache_key(key) {
        return None;
    }
    Some(key.to_owned())
}

#[cfg(test)]
mod tests;
