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

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
#[cfg(test)]
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::crypto::{KeyId, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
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
pub const MAX_REASON_LEN: usize = 256;
/// Maximum team trust manifest file size read (4 MiB).
pub const MAX_MANIFEST_LEN: u64 = 4 * 1024 * 1024;
/// Maximum public key file size read when resolving manifest keys (16 KiB).
const MAX_MANIFEST_PUBLIC_KEY_LEN: u64 = 16 * 1024;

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
        for (id, g) in global.entries() {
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
                (
                    false,
                    true,
                    l.revocation_reason
                        .clone()
                        .or_else(|| base.as_ref().and_then(|b| b.revocation_reason.clone())),
                )
            } else if let Some(local_trusted) = l.trusted {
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
        Self { entries }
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
pub fn validate_reason(reason: &str) -> Result<(), CliError> {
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

/// Signer status declared in a team trust manifest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ManifestStatus {
    /// Active team signer to be trusted on import.
    #[default]
    Active,
    /// Revoked team signer to be marked revoked on import.
    Revoked,
}

impl ManifestStatus {
    /// Stable lowercase status string for manifest files and output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }
}

/// Optional public key source carried by a team trust manifest entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestPublicKey {
    /// Inline `pqvcs/publickey/v1` bytes (serialized as lowercase hex in the manifest).
    Inline(Vec<u8>),
    /// Relative path to a `pqvcs/publickey/v1` file, resolved relative to the manifest directory.
    Path(String),
}

/// One signer entry in a plain-text team trust manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Signer `Key_ID`.
    pub key_id: KeyId,
    /// Human-readable teammate or device label.
    pub label: String,
    /// Declared signer status (`active` or `revoked`).
    pub status: ManifestStatus,
    /// Optional revocation reason (only valid when `status == ManifestStatus::Revoked`).
    pub reason: Option<String>,
    /// Optional inline or relative `pqvcs/publickey/v1` public key data.
    pub public_key: Option<ManifestPublicKey>,
}

/// Deterministic plain-text team signer manifest (`format = 1`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustManifest {
    entries: BTreeMap<KeyId, ManifestEntry>,
}

impl TrustManifest {
    /// Loads and parses a team trust manifest from `path`.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let bytes = match read_bounded(path, MAX_MANIFEST_LEN) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return Err(CliError::Key(format!(
                    "trust manifest {} exceeds maximum size ({MAX_MANIFEST_LEN} bytes)",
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

    /// Parses a deterministic plain-text `format = 1` team trust manifest.
    pub fn parse(bytes: &[u8], path: &Path) -> Result<Self, CliError> {
        let shown_path = escape(path.as_os_str().as_encoded_bytes());
        let text = std::str::from_utf8(bytes).map_err(|_| {
            CliError::Key(format!("trust manifest {shown_path} is not valid UTF-8"))
        })?;
        if text.contains("pqvcs-secret-key-v1:") || text.contains("pqvcs/secretkey") {
            return Err(CliError::Key(format!(
                "trust manifest {shown_path} must not contain secret key material"
            )));
        }

        let mut header_seen = false;
        let mut entries = BTreeMap::new();
        let mut current: Option<PendingManifestEntry> = None;

        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx.saturating_add(1);
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !header_seen {
                if line != FORMAT_HEADER {
                    return Err(CliError::Key(format!(
                        "trust manifest {shown_path} line {line_no}: expected '{FORMAT_HEADER}', found '{}'",
                        escape(line.as_bytes())
                    )));
                }
                header_seen = true;
                continue;
            }
            if line == "[signer]" {
                if let Some(pending) = current.take() {
                    let entry = pending.finish(&shown_path)?;
                    if entries.insert(entry.key_id, entry).is_some() {
                        return Err(CliError::Key(format!(
                            "trust manifest {shown_path} line {line_no}: duplicate Key_ID in manifest"
                        )));
                    }
                }
                current = Some(PendingManifestEntry::new(line_no));
                continue;
            }
            let Some(pending) = current.as_mut() else {
                return Err(CliError::Key(format!(
                    "trust manifest {shown_path} line {line_no}: expected '[signer]' section header"
                )));
            };
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                return Err(CliError::Key(format!(
                    "trust manifest {shown_path} line {line_no}: expected 'key = value'"
                )));
            };
            let field = raw_key.trim();
            let value = raw_val.trim();
            match field {
                "key_id" => {
                    if pending.key_id.is_some() {
                        return Err(CliError::Key(format!(
                            "trust manifest {shown_path} line {line_no}: duplicate 'key_id' field"
                        )));
                    }
                    let id = parse_key_id(value).map_err(|_| {
                        CliError::Key(format!(
                            "trust manifest {shown_path} line {line_no}: invalid Key_ID"
                        ))
                    })?;
                    pending.key_id = Some(id);
                }
                "label" => {
                    if pending.label.is_some() {
                        return Err(CliError::Key(format!(
                            "trust manifest {shown_path} line {line_no}: duplicate 'label' field"
                        )));
                    }
                    validate_label(value)?;
                    pending.label = Some(value.to_owned());
                }
                "status" => {
                    if pending.status.is_some() {
                        return Err(CliError::Key(format!(
                            "trust manifest {shown_path} line {line_no}: duplicate 'status' field"
                        )));
                    }
                    let status = match value {
                        "active" => ManifestStatus::Active,
                        "revoked" => ManifestStatus::Revoked,
                        _ => {
                            return Err(CliError::Key(format!(
                                "trust manifest {shown_path} line {line_no}: invalid status '{}' (expected 'active' or 'revoked')",
                                escape(value.as_bytes())
                            )));
                        }
                    };
                    pending.status = Some(status);
                }
                "reason" => {
                    if pending.reason.is_some() {
                        return Err(CliError::Key(format!(
                            "trust manifest {shown_path} line {line_no}: duplicate 'reason' field"
                        )));
                    }
                    validate_reason(value)?;
                    pending.reason = Some(value.to_owned());
                }
                "public_key" => {
                    if pending.public_key.is_some() {
                        return Err(CliError::Key(format!(
                            "trust manifest {shown_path} line {line_no}: duplicate public key specification"
                        )));
                    }
                    let max_hex = usize::try_from(MAX_MANIFEST_PUBLIC_KEY_LEN)
                        .unwrap_or(usize::MAX)
                        .saturating_mul(2);
                    if value.is_empty() || value.len() > max_hex {
                        return Err(CliError::Key(format!(
                            "trust manifest {shown_path} line {line_no}: invalid inline public_key length"
                        )));
                    }
                    let raw = hex::decode(value).map_err(|_| {
                        CliError::Key(format!(
                            "trust manifest {shown_path} line {line_no}: invalid inline public_key hex"
                        ))
                    })?;
                    pending.public_key = Some(ManifestPublicKey::Inline(raw));
                }
                "public_key_path" => {
                    if pending.public_key.is_some() {
                        return Err(CliError::Key(format!(
                            "trust manifest {shown_path} line {line_no}: duplicate public key specification"
                        )));
                    }
                    validate_manifest_relative_path(value, &shown_path, line_no)?;
                    pending.public_key = Some(ManifestPublicKey::Path(value.to_owned()));
                }
                _ => {
                    return Err(CliError::Key(format!(
                        "trust manifest {shown_path} line {line_no}: unknown field '{}'",
                        escape(field.as_bytes())
                    )));
                }
            }
        }

        if !header_seen {
            return Err(CliError::Key(format!(
                "trust manifest {shown_path} is empty (expected '{FORMAT_HEADER}')"
            )));
        }
        if let Some(pending) = current.take() {
            let entry = pending.finish(&shown_path)?;
            if entries.insert(entry.key_id, entry).is_some() {
                return Err(CliError::Key(format!(
                    "trust manifest {shown_path}: duplicate Key_ID in manifest"
                )));
            }
        }
        Ok(Self { entries })
    }

    /// Renders this manifest deterministically in sorted `Key_ID` order.
    pub fn render(&self) -> String {
        let mut out = String::from(FORMAT_HEADER);
        out.push('\n');
        for entry in self.entries.values() {
            out.push('\n');
            out.push_str("[signer]\n");
            let _ = writeln!(out, "key_id = {}", hex::encode(entry.key_id.as_bytes()));
            let _ = writeln!(out, "label = {}", sanitize_manifest_line(&entry.label));
            let _ = writeln!(out, "status = {}", entry.status.as_str());
            if entry.status == ManifestStatus::Revoked
                && let Some(reason) = &entry.reason
            {
                let _ = writeln!(out, "reason = {}", sanitize_manifest_line(reason));
            }
            match &entry.public_key {
                Some(ManifestPublicKey::Inline(bytes)) => {
                    let _ = writeln!(out, "public_key = {}", hex::encode(bytes));
                }
                Some(ManifestPublicKey::Path(rel)) => {
                    let _ = writeln!(out, "public_key_path = {rel}");
                }
                None => {}
            }
        }
        out
    }

    /// Saves this manifest atomically to `path`.
    pub fn save(&self, path: &Path) -> Result<(), CliError> {
        let rendered = self.render();
        write_atomic(path, rendered.as_bytes(), false)
    }

    /// Returns all entries in deterministic `Key_ID` order.
    pub fn entries(&self) -> &BTreeMap<KeyId, ManifestEntry> {
        &self.entries
    }

    /// Inserts or updates a signer entry by `Key_ID`.
    pub fn upsert(&mut self, entry: ManifestEntry) -> Result<(), CliError> {
        validate_label(&entry.label)?;
        if let Some(ref reason) = entry.reason {
            if entry.status != ManifestStatus::Revoked {
                return Err(CliError::Key(
                    "revocation reason is only allowed for revoked manifest entries".to_owned(),
                ));
            }
            validate_reason(reason)?;
        }
        self.entries.insert(entry.key_id, entry);
        Ok(())
    }

    /// Decodes and validates the optional public key attached to `entry`,
    /// resolving any `public_key_path` relative to `manifest_dir`.
    pub fn resolve_public_key(
        entry: &ManifestEntry,
        manifest_dir: &Path,
    ) -> Result<Option<PublicKey>, CliError> {
        let Some(pk) = &entry.public_key else {
            return Ok(None);
        };
        let bytes = match pk {
            ManifestPublicKey::Inline(bytes) => bytes.clone(),
            ManifestPublicKey::Path(rel) => {
                let full_path = manifest_dir.join(rel);
                match read_bounded(&full_path, MAX_MANIFEST_PUBLIC_KEY_LEN) {
                    Ok(bytes) => bytes,
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                        return Err(CliError::Key(format!(
                            "public key file {} exceeds maximum size ({MAX_MANIFEST_PUBLIC_KEY_LEN} bytes)",
                            escape(full_path.as_os_str().as_encoded_bytes())
                        )));
                    }
                    Err(source) => {
                        return Err(CliError::Io {
                            path: full_path,
                            source,
                        });
                    }
                }
            }
        };
        let key_file = PublicKeyFile::decode(&bytes).map_err(|err| {
            CliError::Key(format!(
                "invalid pqvcs/publickey/v1 data for {}: {err}",
                hex::encode(entry.key_id.as_bytes())
            ))
        })?;
        if key_file.key.key_id() != entry.key_id {
            return Err(CliError::Key(format!(
                "public key Key_ID mismatch for manifest entry {}: decoded {}",
                hex::encode(entry.key_id.as_bytes()),
                hex::encode(key_file.key.key_id().as_bytes())
            )));
        }
        Ok(Some(key_file.key))
    }
}

struct PendingManifestEntry {
    start_line: usize,
    key_id: Option<KeyId>,
    label: Option<String>,
    status: Option<ManifestStatus>,
    reason: Option<String>,
    public_key: Option<ManifestPublicKey>,
}

impl PendingManifestEntry {
    fn new(start_line: usize) -> Self {
        Self {
            start_line,
            key_id: None,
            label: None,
            status: None,
            reason: None,
            public_key: None,
        }
    }

    fn finish(self, shown_path: &str) -> Result<ManifestEntry, CliError> {
        let key_id = self.key_id.ok_or_else(|| {
            CliError::Key(format!(
                "trust manifest {shown_path} section at line {}: missing required 'key_id'",
                self.start_line
            ))
        })?;
        let label = self.label.ok_or_else(|| {
            CliError::Key(format!(
                "trust manifest {shown_path} section at line {}: missing required 'label'",
                self.start_line
            ))
        })?;
        let status = self.status.unwrap_or(ManifestStatus::Active);
        if status == ManifestStatus::Active && self.reason.is_some() {
            return Err(CliError::Key(format!(
                "trust manifest {shown_path} section at line {}: 'reason' is only valid when status = revoked",
                self.start_line
            )));
        }
        Ok(ManifestEntry {
            key_id,
            label,
            status,
            reason: self.reason,
            public_key: self.public_key,
        })
    }
}

fn validate_manifest_relative_path(
    value: &str,
    shown_path: &str,
    line_no: usize,
) -> Result<(), CliError> {
    if value.is_empty() || value.contains('\0') {
        return Err(CliError::Key(format!(
            "trust manifest {shown_path} line {line_no}: invalid public_key_path"
        )));
    }
    let rel = Path::new(value);
    if rel.is_absolute() {
        return Err(CliError::Key(format!(
            "trust manifest {shown_path} line {line_no}: public_key_path must be relative"
        )));
    }
    for comp in rel.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(CliError::Key(format!(
                "trust manifest {shown_path} line {line_no}: public_key_path must not traverse parent directories"
            )));
        }
    }
    Ok(())
}

fn sanitize_manifest_line(text: &str) -> String {
    if text.bytes().all(|b| b >= 0x20 && b != 0x7f) {
        text.to_owned()
    } else {
        escape(text.as_bytes())
    }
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
mod tests {
    use super::*;

    fn key_id(byte: u8) -> KeyId {
        KeyId([byte; 48])
    }

    #[test]
    fn round_trip_preserves_labels_with_control_chars_and_trust_states() {
        let mut store = ScopeStore::default();
        let a = key_id(0xaa);
        let b = key_id(0xbb);
        let c = key_id(0xcc);

        store
            .set_trusted(a, Some("laptop\x1b[31m\nwith spaces".to_owned()))
            .unwrap();
        store.set_label(b, "untrusted-collab".to_owned()).unwrap();
        store.clear_trust(c, true);

        let rendered = store.render();
        let parsed = ScopeStore::parse(rendered.as_bytes(), Path::new("key-trust")).unwrap();
        assert_eq!(parsed, store);
    }

    #[test]
    fn merge_prefers_local_overrides_per_field_over_global() {
        let a = key_id(0x11);
        let b = key_id(0x22);
        let c = key_id(0x33);

        let mut global = ScopeStore::default();
        global.set_trusted(a, Some("global-a".to_owned())).unwrap();
        global.set_trusted(b, Some("global-b".to_owned())).unwrap();

        let mut local = ScopeStore::default();
        // Local overrides only the label for `a`: trust remains true from global.
        local.set_label(a, "local-a".to_owned()).unwrap();
        // Local explicitly untrusts `b`: label remains from global, trust becomes false.
        local.clear_trust(b, true);
        // Local-only entry `c`.
        local.set_trusted(c, Some("local-c".to_owned())).unwrap();

        let merged = TrustStore::merge(&global, &local);
        assert_eq!(
            merged.get(&a),
            Some(&ResolvedTrust {
                label: Some("local-a".to_owned()),
                trusted: true,
                revoked: false,
                revocation_reason: None,
                scope: TrustScope::Local,
            })
        );
        assert_eq!(
            merged.get(&b),
            Some(&ResolvedTrust {
                label: Some("global-b".to_owned()),
                trusted: false,
                revoked: false,
                revocation_reason: None,
                scope: TrustScope::Local,
            })
        );
        assert_eq!(
            merged.get(&c),
            Some(&ResolvedTrust {
                label: Some("local-c".to_owned()),
                trusted: true,
                revoked: false,
                revocation_reason: None,
                scope: TrustScope::Local,
            })
        );
    }

    #[test]
    fn revocation_round_trips_and_merges_with_backward_compatible_format_1() {
        let a = key_id(0x11);
        let b = key_id(0x22);
        let c = key_id(0x33);

        let mut global = ScopeStore::default();
        global.set_trusted(a, Some("alice".to_owned())).unwrap();
        global
            .set_revoked(
                b,
                Some("lost laptop".to_owned()),
                Some("bob-old".to_owned()),
            )
            .unwrap();
        global
            .set_revoked(c, Some("compromised key".to_owned()), None)
            .unwrap();

        let rendered = global.render();
        assert!(rendered.starts_with("format = 1\n"), "{rendered}");
        let parsed = ScopeStore::parse(rendered.as_bytes(), Path::new("key-trust")).unwrap();
        assert_eq!(parsed, global);

        // Local label-only override preserves global revocation; local revocation overrides global trust.
        let mut local = ScopeStore::default();
        local.set_label(b, "bob-renamed".to_owned()).unwrap();
        local
            .set_revoked(a, Some("rotated".to_owned()), None)
            .unwrap();

        let merged = TrustStore::merge(&global, &local);
        assert!(merged.is_revoked(&a));
        assert!(!merged.is_trusted(&a));
        assert_eq!(merged.label(&a), Some("alice"));
        assert_eq!(merged.revocation_reason(&a), Some("rotated"));

        assert!(merged.is_revoked(&b));
        assert!(!merged.is_trusted(&b));
        assert_eq!(merged.label(&b), Some("bob-renamed"));
        assert_eq!(merged.revocation_reason(&b), Some("lost laptop"));

        assert!(merged.is_revoked(&c));
        assert_eq!(merged.label(&c), None);
        assert_eq!(merged.revocation_reason(&c), Some("compromised key"));
    }

    #[test]
    fn trust_manifest_round_trip_and_validation() {
        let pair_a =
            pqvcs_kernel::crypto::KeyPair::generate(pqvcs_kernel::crypto::Profile::Default)
                .unwrap();
        let pub_a = PublicKeyFile {
            key: pair_a.public().clone(),
        }
        .encode()
        .unwrap();
        let id_a = pair_a.key_id();
        let id_b = key_id(0xbb);

        let mut manifest = TrustManifest::default();
        manifest
            .upsert(ManifestEntry {
                key_id: id_a,
                label: "alice-laptop".to_owned(),
                status: ManifestStatus::Active,
                reason: None,
                public_key: Some(ManifestPublicKey::Inline(pub_a.clone())),
            })
            .unwrap();
        manifest
            .upsert(ManifestEntry {
                key_id: id_b,
                label: "bob-old".to_owned(),
                status: ManifestStatus::Revoked,
                reason: Some("lost device".to_owned()),
                public_key: Some(ManifestPublicKey::Path("keys/bob.pub".to_owned())),
            })
            .unwrap();

        let rendered = manifest.render();
        let parsed = TrustManifest::parse(rendered.as_bytes(), Path::new("team.manifest")).unwrap();
        assert_eq!(parsed, manifest);
        assert_eq!(parsed.render(), rendered);

        let resolved_a =
            TrustManifest::resolve_public_key(&parsed.entries()[&id_a], Path::new(".")).unwrap();
        assert_eq!(resolved_a.unwrap().key_id(), id_a);

        // Reject parent traversal in public_key_path.
        let bad_path = format!(
            "format = 1\n\n[signer]\nkey_id = {}\nlabel = evil\npublic_key_path = ../secret.pub\n",
            hex::encode(id_b.as_bytes())
        );
        assert!(TrustManifest::parse(bad_path.as_bytes(), Path::new("m")).is_err());

        // Reject secret key material in manifest.
        let bad_secret = format!(
            "format = 1\n# pqvcs-secret-key-v1:deadbeef\n[signer]\nkey_id = {}\nlabel = x\n",
            hex::encode(id_b.as_bytes())
        );
        assert!(TrustManifest::parse(bad_secret.as_bytes(), Path::new("m")).is_err());
    }

    #[test]
    fn parse_rejects_bad_header_duplicate_key_and_invalid_hex() {
        assert!(ScopeStore::parse(b"format = 2\n", Path::new("t")).is_err());
        assert!(ScopeStore::parse(b"", Path::new("t")).is_err());
        let hex_a = hex::encode([0xaa; 48]);
        let dup = format!("format = 1\n{hex_a} trusted\n{hex_a} untrusted\n");
        assert!(ScopeStore::parse(dup.as_bytes(), Path::new("t")).is_err());
        let bad_label = format!("format = 1\n{hex_a} trusted zzzz\n");
        assert!(ScopeStore::parse(bad_label.as_bytes(), Path::new("t")).is_err());
    }

    #[test]
    fn parse_key_id_accepts_96_hex_and_rejects_other_lengths() {
        let hex_upper = hex::encode([0xab; 48]).to_uppercase();
        assert_eq!(parse_key_id(&hex_upper).unwrap(), key_id(0xab));
        assert!(parse_key_id("abcd").is_err());
        assert!(parse_key_id(&"g".repeat(96)).is_err());
    }

    #[test]
    fn validate_label_rejects_empty_and_overlong() {
        assert!(validate_label("").is_err());
        assert!(validate_label(&"a".repeat(MAX_LABEL_LEN + 1)).is_err());
        assert!(validate_label(&"a".repeat(MAX_LABEL_LEN)).is_ok());
    }

    #[test]
    fn load_merged_or_warn_reports_global_keystore_error_and_keeps_local_entries() {
        let dir = crate::ops::test_support::TestDir::new();
        let repo = Repo::init(
            &dir.0,
            pqvcs_kernel::hash::HashAlgorithm::Sha384,
            pqvcs_kernel::crypto::Profile::Default,
        )
        .unwrap();
        let local_key = key_id(0x44);
        let mut local = ScopeStore::default();
        local
            .set_trusted(local_key, Some("repo-signer".to_owned()))
            .unwrap();
        local.save(&local_store_path(&repo), false).unwrap();

        let mut stderr_buf = Vec::new();
        let merged = TrustStore::load_merged_or_warn_with(
            &repo,
            Err(pqvcs_keystore::KeyStoreError::NoLocation),
            &mut stderr_buf,
        );
        let warning = String::from_utf8(stderr_buf).unwrap();
        assert!(
            warning.contains("ord: warning:"),
            "expected warning prefix: {warning}"
        );
        assert!(
            warning.contains("PQVCS_KEY_DIR") || warning.contains("key store"),
            "expected keystore error details: {warning}"
        );
        assert_eq!(merged.label(&local_key), Some("repo-signer"));
        assert!(merged.is_trusted(&local_key));
    }
}
