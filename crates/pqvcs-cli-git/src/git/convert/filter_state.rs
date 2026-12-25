//! Persistent filter-configuration fingerprinting and reuse policy for
//! incremental export and import of custom Git filters.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::atomic_write::{atomic_write_with_retry, WriteDurability};
use super::super::attributes::{Attributes, PathAttrs};
use super::super::config::GitConfig;
use pqvcs_cli_core::repo::Repo;

/// Maximum on-disk size for `.ord/git/filter-state`.
const MAX_FILTER_STATE_BYTES: u64 = 1024 * 1024;
/// Maximum number of recent tree snapshots retained in `.ord/git/filter-state`.
const MAX_FILTER_STATE_ENTRIES: usize = 256;
/// Maximum local filter script size hashed by contents; larger files are keyed
/// by size and modification timestamp.
const MAX_SCRIPT_CONTENT_HASH_BYTES: u64 = 256 * 1024;

/// Fingerprint of external attribute sources and configured filter drivers for
/// one exported or imported tree.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct FilterSnapshot {
    global_attrs_hash: String,
    info_attrs_hash: String,
    drivers: BTreeMap<Vec<u8>, String>,
}

/// Persisted mapping of recent exported/imported trees to the filter and
/// external-attribute fingerprints they were converted under.
#[derive(Debug, Default)]
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct FilterState {
    entries: Vec<(String, FilterSnapshot)>,
    dirty: bool,
}

impl FilterState {
    fn path(repo: &Repo) -> PathBuf {
        repo.dir().join("git").join("filter-state")
    }

    /// Loads `.ord/git/filter-state`, returning an empty state if absent or
    /// unreadable (fail-closed for custom-filter reuse).
    #[doc(hidden)]
    pub fn load(repo: &Repo) -> Self {
        let path = Self::path(repo);
        let Ok(BoundedFile::Bytes(bytes)) = read_bounded(&path, MAX_FILTER_STATE_BYTES) else {
            return Self::default();
        };
        parse_state(&bytes).unwrap_or_default()
    }

    /// Persists changes to `.ord/git/filter-state` atomically if modified.
    ///
    /// This file is a derived optimization cache; write failures are ignored
    /// so read-only or ephemeral contexts never fail an export or import.
    pub(crate) fn save_best_effort(&mut self, repo: &Repo) {
        if !self.dirty {
            return;
        }
        let path = Self::path(repo);
        let rendered = render_state(&self.entries);
        // Derived optimization cache: unsynced atomic rename avoids fsync
        // overhead, and the trailing `end = 1` marker ensures a zero-filled or
        // tail-truncated file after power loss fails closed on load.
        if atomic_write_with_retry(&path, rendered.as_bytes(), WriteDurability::NONE).is_ok() {
            self.dirty = false;
        }
    }

    pub(crate) fn get_export(&self, ord_tree: &ObjectId) -> Option<&FilterSnapshot> {
        let key = export_key(ord_tree);
        self.get(&key)
    }

    pub(crate) fn get_import(&self, git_tree: &GitId) -> Option<&FilterSnapshot> {
        let key = import_key(git_tree);
        self.get(&key)
    }

    pub(crate) fn record_export(&mut self, ord_tree: &ObjectId, snapshot: FilterSnapshot) {
        self.insert(export_key(ord_tree), snapshot);
    }

    pub(crate) fn record_import(&mut self, git_tree: &GitId, snapshot: FilterSnapshot) {
        self.insert(import_key(git_tree), snapshot);
    }

    fn get(&self, key: &str) -> Option<&FilterSnapshot> {
        self.entries
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    fn insert(&mut self, key: String, snapshot: FilterSnapshot) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == &key) {
            if self.entries.get(pos).is_some_and(|(_, v)| v == &snapshot) {
                return;
            }
            self.entries.remove(pos);
        }
        self.entries.push((key, snapshot));
        if self.entries.len() > MAX_FILTER_STATE_ENTRIES {
            let excess = self.entries.len().saturating_sub(MAX_FILTER_STATE_ENTRIES);
            self.entries.drain(..excess);
        }
        self.dirty = true;
    }
}

/// Computes the current per-driver filter fingerprints once for a session.
#[doc(hidden)]
pub fn compute_driver_fingerprints(repo_root: &Path, cfg: &GitConfig) -> BTreeMap<Vec<u8>, String> {
    let mut drivers: BTreeSet<Vec<u8>> = cfg.filter_required.iter().cloned().collect();
    for key in cfg.filters.keys() {
        if let Some(driver) = filter_command_driver(key) {
            drivers.insert(driver.to_vec());
        }
    }
    let mut fingerprints = BTreeMap::new();
    for driver in drivers {
        let fp = fingerprint_driver(repo_root, cfg, &driver);
        fingerprints.insert(driver, fp);
    }
    fingerprints
}

/// Builds a [`FilterSnapshot`] for `attrs` using precomputed `driver_fingerprints`.
#[doc(hidden)]
pub fn snapshot_for_attrs(
    attrs: &Attributes,
    driver_fingerprints: &BTreeMap<Vec<u8>, String>,
) -> FilterSnapshot {
    FilterSnapshot {
        global_attrs_hash: sha256_hex(attrs.global_bytes()),
        info_attrs_hash: sha256_hex(attrs.info_bytes()),
        drivers: driver_fingerprints.clone(),
    }
}

/// Per-commit reuse policy deciding which delegated rules (`filter`, `ident`,
/// `working-tree-encoding`) can safely reuse parent blobs and subtrees.
#[derive(Debug, Clone)]
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct FilterReusePolicy {
    external_attrs_match: bool,
    current_drivers: BTreeMap<Vec<u8>, String>,
    parent_drivers: Option<BTreeMap<Vec<u8>, String>>,
    non_deterministic: BTreeSet<Vec<u8>>,
    /// Fallback check for standard Git LFS when no parent `FilterSnapshot` is
    /// recorded in `.ord/git/filter-state`.
    standard_lfs_drivers: BTreeSet<Vec<u8>>,
}

impl FilterReusePolicy {
    /// Constructs a reuse policy comparing `current` against `parent` (if
    /// known from `.ord/git/filter-state`).
    #[doc(hidden)]
    pub fn new(cfg: &GitConfig, current: &FilterSnapshot, parent: Option<&FilterSnapshot>) -> Self {
        let empty_hash = sha256_hex(b"");
        let (external_attrs_match, parent_drivers) = match parent {
            Some(prev) => (
                prev.global_attrs_hash == current.global_attrs_hash
                    && prev.info_attrs_hash == current.info_attrs_hash,
                Some(prev.drivers.clone()),
            ),
            None => (
                current.global_attrs_hash == empty_hash && current.info_attrs_hash == empty_hash,
                None,
            ),
        };
        let mut standard_lfs_drivers = BTreeSet::new();
        for driver in current.drivers.keys() {
            if super::is_standard_git_lfs_clean_filter(driver, cfg) {
                standard_lfs_drivers.insert(driver.clone());
            }
        }
        Self {
            external_attrs_match,
            current_drivers: current.drivers.clone(),
            parent_drivers,
            non_deterministic: cfg.non_deterministic_filters.clone(),
            standard_lfs_drivers,
        }
    }

    /// Whether external attribute files (`.git/info/attributes` and
    /// `core.attributesFile`) match the parent snapshot (or no parent snapshot
    /// was recorded).
    pub(crate) fn external_attrs_match(&self) -> bool {
        self.external_attrs_match
    }

    /// Whether the named Git filter driver can reuse parent blobs/subtrees
    /// under this policy.
    pub(crate) fn is_driver_reusable(&self, driver: &[u8]) -> bool {
        if driver.is_empty() || !self.external_attrs_match {
            return false;
        }
        if self.non_deterministic.contains(driver) {
            return false;
        }
        match &self.parent_drivers {
            Some(parent_drivers) => self.current_drivers.get(driver) == parent_drivers.get(driver),
            None => self.standard_lfs_drivers.contains(driver),
        }
    }

    /// Whether a path with resolved `attrs` can reuse its parent blob.
    pub(crate) fn is_path_reusable(&self, attrs: &PathAttrs) -> bool {
        if !self.external_attrs_match {
            return false;
        }
        match attrs.filter.as_deref() {
            None => true,
            Some(driver) => self.is_driver_reusable(driver),
        }
    }
}

fn export_key(ord_tree: &ObjectId) -> String {
    format!("export:{}", hex::encode(ord_tree.digest()))
}

fn import_key(git_tree: &GitId) -> String {
    format!("import:{}", hex::encode(git_tree.bytes()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let id = git_object_id(ObjectFormat::Sha256, GitObjectType::Blob, bytes);
    hex::encode(id.bytes())
}

fn filter_command_driver(key: &[u8]) -> Option<&[u8]> {
    let rest = key.strip_prefix(b"filter.")?;
    let name = rest
        .strip_suffix(b".clean")
        .or_else(|| rest.strip_suffix(b".smudge"))
        .or_else(|| rest.strip_suffix(b".process"))?;
    (!name.is_empty()).then_some(name)
}

fn driver_key(driver: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(
        b"filter."
            .len()
            .saturating_add(driver.len())
            .saturating_add(suffix.len()),
    );
    key.extend_from_slice(b"filter.");
    key.extend_from_slice(driver);
    key.extend_from_slice(suffix);
    key
}

fn push_field(buf: &mut Vec<u8>, tag: &[u8], value: Option<&[u8]>) {
    buf.extend_from_slice(tag);
    match value {
        Some(bytes) => {
            buf.push(1);
            buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            buf.extend_from_slice(bytes);
        }
        None => buf.push(0),
    }
}

fn fingerprint_driver(repo_root: &Path, cfg: &GitConfig, driver: &[u8]) -> String {
    let clean = cfg.filters.get(&driver_key(driver, b".clean"));
    let smudge = cfg.filters.get(&driver_key(driver, b".smudge"));
    let process = cfg.filters.get(&driver_key(driver, b".process"));
    let required = cfg.filter_required.contains(driver);

    let mut payload = Vec::new();
    push_field(&mut payload, b"clean", clean.map(Vec::as_slice));
    push_field(&mut payload, b"smudge", smudge.map(Vec::as_slice));
    push_field(&mut payload, b"process", process.map(Vec::as_slice));
    payload.extend_from_slice(b"required");
    payload.push(u8::from(required));

    for cmd in [clean, smudge, process].into_iter().flatten() {
        fingerprint_referenced_scripts(repo_root, cmd, &mut payload);
    }

    sha256_hex(&payload)
}

fn fingerprint_referenced_scripts(repo_root: &Path, cmd: &[u8], out: &mut Vec<u8>) {
    for raw_token in cmd
        .split(u8::is_ascii_whitespace)
        .filter(|tok| !tok.is_empty())
    {
        let token = strip_matching_quotes(raw_token);
        if token.is_empty() || token.starts_with(b"-") || token == b"%f" {
            continue;
        }
        let Ok(token_str) = std::str::from_utf8(token) else {
            continue;
        };
        let candidate = Path::new(token_str);
        let resolved = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            repo_root.join(candidate)
        };
        let Ok(meta) = fs::metadata(&resolved) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        out.extend_from_slice(b"script:");
        out.extend_from_slice(&(token.len() as u64).to_be_bytes());
        out.extend_from_slice(token);
        if meta.len() <= MAX_SCRIPT_CONTENT_HASH_BYTES
            && let Ok(bytes) = fs::read(&resolved)
        {
            let digest = git_object_id(ObjectFormat::Sha256, GitObjectType::Blob, &bytes);
            out.push(b'C');
            out.extend_from_slice(digest.bytes());
            continue;
        }
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0u128, |d| d.as_nanos());
        out.push(b'M');
        out.extend_from_slice(&meta.len().to_be_bytes());
        out.extend_from_slice(&mtime_ns.to_be_bytes());
    }
}

fn strip_matching_quotes(token: &[u8]) -> &[u8] {
    if token.len() >= 2 {
        let first = token.first().copied();
        let last = token.last().copied();
        if (first == Some(b'\'') && last == Some(b'\''))
            || (first == Some(b'"') && last == Some(b'"'))
        {
            return token.get(1..token.len().saturating_sub(1)).unwrap_or(token);
        }
    }
    token
}

fn render_state(entries: &[(String, FilterSnapshot)]) -> String {
    let mut out = String::from("format = 1\n");
    for (key, snap) in entries {
        out.push_str("entry = ");
        out.push_str(key);
        out.push(' ');
        out.push_str(&snap.global_attrs_hash);
        out.push(' ');
        out.push_str(&snap.info_attrs_hash);
        for (driver, fp) in &snap.drivers {
            out.push(' ');
            out.push_str(&hex::encode(driver));
            out.push(':');
            out.push_str(fp);
        }
        out.push('\n');
    }
    out.push_str("end = 1\n");
    out
}

fn parse_state(bytes: &[u8]) -> Option<FilterState> {
    let text = std::str::from_utf8(bytes).ok()?;
    let body = text.strip_suffix('\n')?;
    let mut lines = body.split('\n');
    if lines.next()? != "format = 1" {
        return None;
    }
    let mut entries = Vec::new();
    let mut saw_end = false;
    for line in lines {
        if saw_end {
            return None;
        }
        if line == "end = 1" {
            saw_end = true;
            continue;
        }
        let rest = line.strip_prefix("entry = ")?;
        let mut parts = rest.split(' ');
        let key = parts.next()?.to_owned();
        let global_attrs_hash = parts.next()?.to_owned();
        let info_attrs_hash = parts.next()?.to_owned();
        if key.is_empty() || global_attrs_hash.len() != 64 || info_attrs_hash.len() != 64 {
            return None;
        }
        let mut drivers = BTreeMap::new();
        for pair in parts {
            let (driver_hex, fp) = pair.split_once(':')?;
            let driver = hex::decode(driver_hex).ok()?;
            if driver.is_empty() || fp.len() != 64 {
                return None;
            }
            drivers.insert(driver, fp.to_owned());
        }
        entries.push((
            key,
            FilterSnapshot {
                global_attrs_hash,
                info_attrs_hash,
                drivers,
            },
        ));
    }
    if !saw_end {
        return None;
    }
    Some(FilterState {
        entries,
        dirty: false,
    })
}
