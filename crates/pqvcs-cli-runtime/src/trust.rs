//! Local signer label and trust store (early preview draft format).
//!
//! Stores human-readable signer labels and local trust flags in two scopes:
//! - **User-global**: `<device_key_dir>/key-trust`, located beside the device
//!   key files (`crate::keys::device_key_store()`, honoring `PQVCS_KEY_DIR`).
//! - **Repo-local**: `<repo_dir>/key-trust`, inside the repository metadata
//!   directory.
//!
//! Repo-local entries override user-global entries per field (`label` and
//! `trusted`) for the same `Key_ID`.
//!
//! This store is an early preview draft and does not promise permanent format
//! compatibility. All writes are atomic (sibling temp file, `sync_all`,
//! `rename`, and parent directory flush) and all reads are bounded.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io;
#[cfg(test)]
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::crypto::KeyId;
use pqvcs_keystore::KeyStore;

use crate::display::escape;
use crate::error::CliError;
use crate::helpers::read_bounded;
use crate::repo::{flush_dir, Repo};

/// File name of the local label and trust store in both scopes.
pub const TRUST_STORE_FILE: &str = "key-trust";
/// Draft format version header.
const FORMAT_HEADER: &str = "format = 1";
/// Maximum trust store file size read (1 MiB).
pub const MAX_TRUST_STORE_LEN: u64 = 1024 * 1024;
/// Maximum label length in UTF-8 bytes.
pub const MAX_LABEL_LEN: usize = 256;
/// Maximum revocation reason length in UTF-8 bytes.
const MAX_REASON_LEN: usize = 256;

/// Which scope an entry or resolved setting came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TrustScope {
    /// Defined or overridden in the repository-local store.
    Local,
    /// Defined in the user-global store.
    Global,
    /// Not present in either trust store.
    #[default]
    None,
}

impl TrustScope {
    /// Stable lowercase scope name for text and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Global => "global",
            Self::None => "none",
        }
    }
}

/// One raw entry in a single-scope trust store file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustEntry {
    /// Optional human-readable label.
    pub label: Option<String>,
    /// Optional trust decision (`Some(true)` = trusted, `Some(false)` =
    /// explicitly untrusted or revoked, `None` = unset in this scope).
    pub trusted: Option<bool>,
    /// Whether this key has been explicitly revoked in this scope.
    pub revoked: bool,
    /// Optional revocation reason (only meaningful when `revoked` is `true`).
    pub revocation_reason: Option<String>,
}

impl TrustEntry {
    /// Returns `true` when this entry carries neither a label, trust flag, nor revocation.
    pub fn is_empty(&self) -> bool {
        self.label.is_none() && self.trusted.is_none() && !self.revoked
    }
}

/// The effective label, trust status, revocation status, and scope for a
/// `Key_ID` after merging repo-local overrides over user-global entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTrust {
    /// Effective human-readable label, if any.
    pub label: Option<String>,
    /// Whether this key is locally trusted (always `false` when `revoked` is `true`).
    pub trusted: bool,
    /// Whether this key is revoked.
    pub revoked: bool,
    /// Optional revocation reason when `revoked` is `true`.
    pub revocation_reason: Option<String>,
    /// Scope providing the highest-precedence entry for this key.
    pub scope: TrustScope,
}

/// A single-scope trust store loaded from disk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeStore {
    entries: BTreeMap<KeyId, TrustEntry>,
}

impl ScopeStore {
    /// Loads a scope store from `path`, returning an empty store if `path`
    /// does not exist.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let bytes = match read_bounded(path, MAX_TRUST_STORE_LEN) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return Err(CliError::Key(format!(
                    "trust store {} exceeds maximum size ({MAX_TRUST_STORE_LEN} bytes)",
                    escape(path.as_os_str().as_encoded_bytes())
                )));
            }
            Err(source) => {
                return Err(CliError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        Self::parse(&bytes, path)
    }

    /// Parses draft v1 trust store bytes.
    pub fn parse(bytes: &[u8], path: &Path) -> Result<Self, CliError> {
        let shown_path = escape(path.as_os_str().as_encoded_bytes());
        let text = std::str::from_utf8(bytes)
            .map_err(|_| CliError::Key(format!("trust store {shown_path} is not valid UTF-8")))?;
        let mut lines = text.lines();
        let Some(header) = lines.next() else {
            return Err(CliError::Key(format!(
                "trust store {shown_path} is empty (expected '{FORMAT_HEADER}')"
            )));
        };
        if header != FORMAT_HEADER {
            return Err(CliError::Key(format!(
                "unsupported trust store format in {shown_path}: '{}'",
                escape(header.as_bytes())
            )));
        }

        let mut entries = BTreeMap::new();
        for (idx, line) in lines.enumerate() {
            let line_no = idx.saturating_add(2);
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split(' ');
            let Some(key_hex) = parts.next() else {
                return Err(malformed_line(&shown_path, line_no));
            };
            let Some(trust_str) = parts.next() else {
                return Err(malformed_line(&shown_path, line_no));
            };
            let label_col = parts.next();
            let reason_col = parts.next();
            if parts.next().is_some() {
                return Err(malformed_line(&shown_path, line_no));
            }

            let key_id = parse_key_id(key_hex).map_err(|_| {
                CliError::Key(format!(
                    "trust store {shown_path} line {line_no}: invalid Key_ID"
                ))
            })?;
            let (trusted, revoked) = match trust_str {
                "trusted" => (Some(true), false),
                "untrusted" => (Some(false), false),
                "unset" => (None, false),
                "revoked" => (Some(false), true),
                _ => {
                    return Err(CliError::Key(format!(
                        "trust store {shown_path} line {line_no}: invalid trust value"
                    )));
                }
            };
            if !revoked && reason_col.is_some() {
                return Err(malformed_line(&shown_path, line_no));
            }
            let label = match label_col {
                None => None,
                Some("-") if revoked && reason_col.is_some() => None,
                Some(hex_str) => {
                    let raw = hex::decode(hex_str).map_err(|_| {
                        CliError::Key(format!(
                            "trust store {shown_path} line {line_no}: invalid label encoding"
                        ))
                    })?;
                    let label = String::from_utf8(raw).map_err(|_| {
                        CliError::Key(format!(
                            "trust store {shown_path} line {line_no}: label is not valid UTF-8"
                        ))
                    })?;
                    validate_label(&label)?;
                    Some(label)
                }
            };
            let revocation_reason = match reason_col {
                None => None,
                Some(hex_str) => {
                    let raw = hex::decode(hex_str).map_err(|_| {
                        CliError::Key(format!(
                            "trust store {shown_path} line {line_no}: invalid revocation reason encoding"
                        ))
                    })?;
                    let reason = String::from_utf8(raw).map_err(|_| {
                        CliError::Key(format!(
                            "trust store {shown_path} line {line_no}: revocation reason is not valid UTF-8"
                        ))
                    })?;
                    validate_reason(&reason)?;
                    Some(reason)
                }
            };

            if entries
                .insert(
                    key_id,
                    TrustEntry {
                        label,
                        trusted,
                        revoked,
                        revocation_reason,
                    },
                )
                .is_some()
            {
                return Err(CliError::Key(format!(
                    "trust store {shown_path} line {line_no}: duplicate Key_ID"
                )));
            }
        }
        Ok(Self { entries })
    }

    /// Serializes this store in deterministic sorted order.
    pub fn render(&self) -> String {
        let mut out = String::from(FORMAT_HEADER);
        out.push('\n');
        for (key_id, entry) in &self.entries {
            if entry.is_empty() {
                continue;
            }
            if entry.revoked {
                let _ = write!(out, "{} revoked", hex::encode(key_id.as_bytes()));
                match (&entry.label, &entry.revocation_reason) {
                    (None, None) => {}
                    (Some(label), None) => {
                        out.push(' ');
                        out.push_str(&hex::encode(label.as_bytes()));
                    }
                    (None, Some(reason)) => {
                        out.push_str(" - ");
                        out.push_str(&hex::encode(reason.as_bytes()));
                    }
                    (Some(label), Some(reason)) => {
                        out.push(' ');
                        out.push_str(&hex::encode(label.as_bytes()));
                        out.push(' ');
                        out.push_str(&hex::encode(reason.as_bytes()));
                    }
                }
                out.push('\n');
                continue;
            }
            let trust_str = match entry.trusted {
                Some(true) => "trusted",
                Some(false) => "untrusted",
                None => "unset",
            };
            let _ = write!(out, "{} {trust_str}", hex::encode(key_id.as_bytes()));
            if let Some(label) = &entry.label {
                out.push(' ');
                out.push_str(&hex::encode(label.as_bytes()));
            }
            out.push('\n');
        }
        out
    }

    /// Saves this store atomically to `path`. When `private_dir` is `true`,
    /// creates the parent directory with mode `0700` and the file with mode
    /// `0600` on Unix so it stays compatible with [`KeyStore`].
    pub fn save(&self, path: &Path, private_dir: bool) -> Result<(), CliError> {
        let parent = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        if private_dir {
            create_private_dir(parent)?;
        }
        let rendered = self.render();
        write_atomic(path, rendered.as_bytes(), private_dir)
    }

    /// Returns a reference to all entries in this scope.
    pub fn entries(&self) -> &BTreeMap<KeyId, TrustEntry> {
        &self.entries
    }

    /// Sets the label for `id` in this scope.
    pub fn set_label(&mut self, id: KeyId, label: String) -> Result<(), CliError> {
        validate_label(&label)?;
        let entry = self.entries.entry(id).or_default();
        entry.label = Some(label);
        Ok(())
    }

    /// Marks `id` as trusted in this scope, optionally setting its label.
    /// Clears any prior revocation state in this scope.
    pub fn set_trusted(&mut self, id: KeyId, label: Option<String>) -> Result<(), CliError> {
        if let Some(ref l) = label {
            validate_label(l)?;
        }
        let entry = self.entries.entry(id).or_default();
        entry.trusted = Some(true);
        entry.revoked = false;
        entry.revocation_reason = None;
        if let Some(label) = label {
            entry.label = Some(label);
        }
        Ok(())
    }

    /// Marks `id` as explicitly revoked in this scope with an optional reason.
    pub fn set_revoked(
        &mut self,
        id: KeyId,
        reason: Option<String>,
        label: Option<String>,
    ) -> Result<(), CliError> {
        if let Some(ref r) = reason {
            validate_reason(r)?;
        }
        if let Some(ref l) = label {
            validate_label(l)?;
        }
        let entry = self.entries.entry(id).or_default();
        entry.trusted = Some(false);
        entry.revoked = true;
        entry.revocation_reason = reason;
        if let Some(label) = label {
            entry.label = Some(label);
        }
        Ok(())
    }

    /// Clears trust for `id` in this scope.
    ///
    /// When `record_explicit_untrust` is `true` (used for repo-local overrides),
    /// writes `trusted = Some(false)` so it overrides any user-global trust.
    /// When `false` (used for user-global), clears `trusted` to `None` and
    /// removes the entry if it has no label.
    pub fn clear_trust(&mut self, id: KeyId, record_explicit_untrust: bool) -> bool {
        if record_explicit_untrust {
            let entry = self.entries.entry(id).or_default();
            let changed = entry.trusted != Some(false) || entry.revoked;
            entry.trusted = Some(false);
            entry.revoked = false;
            entry.revocation_reason = None;
            return changed;
        }
        let Some(entry) = self.entries.get_mut(&id) else {
            return false;
        };
        let changed = entry.trusted.is_some() || entry.revoked;
        entry.trusted = None;
        entry.revoked = false;
        entry.revocation_reason = None;
        if entry.is_empty() {
            self.entries.remove(&id);
        }
        changed
    }
}

/// Merged view of user-global and repo-local trust stores.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustStore {
    entries: BTreeMap<KeyId, ResolvedTrust>,
    explicitly_untrusted: BTreeSet<KeyId>,
}

impl TrustStore {
    /// Loads and merges the user-global store (if `key_store` is `Some`) and
    /// the repo-local store (if `repo` is `Some`).
    pub fn load_merged(
        repo: Option<&Repo>,
        key_store: Option<&KeyStore>,
    ) -> Result<Self, CliError> {
        let global = match key_store {
            Some(store) => ScopeStore::load(&global_store_path(store))?,
            None => ScopeStore::default(),
        };
        let local = match repo {
            Some(repo) => ScopeStore::load(&local_store_path(repo))?,
            None => ScopeStore::default(),
        };
        Ok(Self::merge(&global, &local))
    }

    /// Loads the merged local trust store for listing labels, warning and falling
    /// back to repo-local or empty entries if the global key store or trust store
    /// cannot be read.
    pub fn load_merged_or_warn(repo: &Repo) -> Self {
        Self::load_merged_or_warn_with_sink(repo, crate::keys::device_key_store(), |msg| {
            crate::helpers::write_warning(msg);
        })
    }

    #[cfg(test)]
    fn load_merged_or_warn_with(
        repo: &Repo,
        global_store: Result<KeyStore, pqvcs_keystore::KeyStoreError>,
        err_out: &mut dyn Write,
    ) -> Self {
        Self::load_merged_or_warn_with_sink(repo, global_store, |msg| {
            let _ = writeln!(err_out, "ord: warning: {msg}");
        })
    }

    fn load_merged_or_warn_with_sink(
        repo: &Repo,
        global_store: Result<KeyStore, pqvcs_keystore::KeyStoreError>,
        mut warn: impl FnMut(&str),
    ) -> Self {
        let global_store = match global_store {
            Ok(store) => Some(store),
            Err(e) => {
                warn(&format!(
                    "can't locate the global key store, so global signer labels are not shown: {e}"
                ));
                None
            }
        };
        match Self::load_merged(Some(repo), global_store.as_ref()) {
            Ok(store) => store,
            Err(e) => {
                warn(&format!(
                    "can't read the local trust store, so signer labels are not shown: {e}"
                ));
                Self::default()
            }
        }
    }

    /// Merges `local` over `global` so repo-local fields override user-global
    /// fields for the same `Key_ID`.
    pub fn merge(global: &ScopeStore, local: &ScopeStore) -> Self {
        let mut entries = BTreeMap::new();
        let mut explicitly_untrusted = BTreeSet::new();
        for (id, g) in global.entries() {
            if !g.revoked && g.trusted == Some(false) {
                explicitly_untrusted.insert(*id);
            }
            entries.insert(
                *id,
                ResolvedTrust {
                    label: g.label.clone(),
                    trusted: !g.revoked && g.trusted.unwrap_or(false),
                    revoked: g.revoked,
                    revocation_reason: if g.revoked {
                        g.revocation_reason.clone()
                    } else {
                        None
                    },
                    scope: TrustScope::Global,
                },
            );
        }
        for (id, l) in local.entries() {
            let base = entries.get(id).cloned();
            let label = l
                .label
                .clone()
                .or_else(|| base.as_ref().and_then(|b| b.label.clone()));
            let (trusted, revoked, revocation_reason) = if l.revoked {
                explicitly_untrusted.remove(id);
                (
                    false,
                    true,
                    l.revocation_reason
                        .clone()
                        .or_else(|| base.as_ref().and_then(|b| b.revocation_reason.clone())),
                )
            } else if let Some(local_trusted) = l.trusted {
                if local_trusted {
                    explicitly_untrusted.remove(id);
                } else {
                    explicitly_untrusted.insert(*id);
                }
                (local_trusted, false, None)
            } else if let Some(b) = &base {
                (b.trusted, b.revoked, b.revocation_reason.clone())
            } else {
                (false, false, None)
            };
            entries.insert(
                *id,
                ResolvedTrust {
                    label,
                    trusted,
                    revoked,
                    revocation_reason,
                    scope: TrustScope::Local,
                },
            );
        }
        Self {
            entries,
            explicitly_untrusted,
        }
    }

    /// Returns the resolved trust entry for `id`, if present in either store.
    #[cfg(test)]
    pub(crate) fn get(&self, id: &KeyId) -> Option<&ResolvedTrust> {
        self.entries.get(id)
    }

    /// Returns the effective human-readable label for `id`, if any.
    pub fn label(&self, id: &KeyId) -> Option<&str> {
        self.entries.get(id).and_then(|e| e.label.as_deref())
    }

    /// Returns whether `id` is locally trusted (always `false` if revoked).
    pub fn is_trusted(&self, id: &KeyId) -> bool {
        self.entries
            .get(id)
            .is_some_and(|e| e.trusted && !e.revoked)
    }

    /// Returns whether `id` is explicitly revoked.
    pub fn is_revoked(&self, id: &KeyId) -> bool {
        self.entries.get(id).is_some_and(|e| e.revoked)
    }

    /// Returns whether `id` must be excluded as a repository signer trust anchor
    /// (revoked or explicitly marked untrusted in the winning scope).
    pub fn is_excluded_signer(&self, id: &KeyId) -> bool {
        self.is_revoked(id) || self.explicitly_untrusted.contains(id)
    }

    /// Returns the revocation reason for `id`, if revoked with a reason.
    pub fn revocation_reason(&self, id: &KeyId) -> Option<&str> {
        self.entries
            .get(id)
            .filter(|e| e.revoked)
            .and_then(|e| e.revocation_reason.as_deref())
    }

    /// Returns all merged entries in sorted `Key_ID` order.
    pub fn entries(&self) -> &BTreeMap<KeyId, ResolvedTrust> {
        &self.entries
    }
}

/// Path to the user-global trust store file beside the device key files.
pub fn global_store_path(store: &KeyStore) -> PathBuf {
    store.dir().join(TRUST_STORE_FILE)
}

/// Path to the repo-local trust store file inside the repository metadata dir.
pub fn local_store_path(repo: &Repo) -> PathBuf {
    repo.dir().join(TRUST_STORE_FILE)
}

/// Parses a 96-character hex `Key_ID` (case-insensitive).
pub fn parse_key_id(text: &str) -> Result<KeyId, CliError> {
    if text.len() != KeyId::LEN.saturating_mul(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliError::Key(format!(
            "invalid Key_ID '{}': expected 96 hex characters",
            escape(text.as_bytes())
        )));
    }
    let mut bytes = [0u8; KeyId::LEN];
    hex::decode_to_slice(text, &mut bytes).map_err(|_| {
        CliError::Key(format!(
            "invalid Key_ID '{}': expected 96 hex characters",
            escape(text.as_bytes())
        ))
    })?;
    Ok(KeyId(bytes))
}

/// Validates a human-readable signer label.
pub fn validate_label(label: &str) -> Result<(), CliError> {
    if label.is_empty() {
        return Err(CliError::Key("label must not be empty".to_owned()));
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(CliError::Key(format!(
            "label is too long ({} bytes; maximum is {MAX_LABEL_LEN} bytes)",
            label.len()
        )));
    }
    Ok(())
}

/// Validates a human-readable revocation reason.
fn validate_reason(reason: &str) -> Result<(), CliError> {
    if reason.is_empty() {
        return Err(CliError::Key(
            "revocation reason must not be empty".to_owned(),
        ));
    }
    if reason.len() > MAX_REASON_LEN {
        return Err(CliError::Key(format!(
            "revocation reason is too long ({} bytes; maximum is {MAX_REASON_LEN} bytes)",
            reason.len()
        )));
    }
    Ok(())
}

/// Writes `bytes` atomically to `path` via a sibling temp file, `sync_all`,
/// `rename_with_retry`, and `flush_dir` on the parent directory.
pub fn write_atomic(path: &Path, bytes: &[u8], private_mode: bool) -> Result<(), CliError> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(TRUST_STORE_FILE);
    let prefix = format!("{file_name}.tmp");
    atomic_publish_file(
        path,
        bytes,
        AtomicPublishOptions::default()
            .with_temp_prefix(&prefix)
            .with_private_mode(private_mode)
            .with_sync_parent_dir(false),
    )
    .map_err(|err| CliError::Io {
        path: path.to_path_buf(),
        source: err.source,
    })?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    flush_dir(parent)
}

fn create_private_dir(dir: &Path) -> Result<(), CliError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|source| CliError::Io {
        path: dir.to_path_buf(),
        source,
    })
}

fn malformed_line(path: &str, line_no: usize) -> CliError {
    CliError::Key(format!(
        "trust store {path} line {line_no}: malformed entry"
    ))
}

#[cfg(test)]
#[path = "trust_tests.rs"]
mod tests;
