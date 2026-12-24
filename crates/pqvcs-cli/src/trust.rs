//! Local signer label and trust store (early preview draft format).
//!
//! Stores human-readable signer labels and local trust flags in two scopes:
//! - **User-global**: `<device_key_dir>/key-trust`, located beside the device
//!   key files (`KeyStore::device_default()`, honoring `PQVCS_KEY_DIR`).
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
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::history::ChangeId;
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
    /// explicitly untrusted, `None` = unset in this scope).
    pub trusted: Option<bool>,
}

impl TrustEntry {
    /// Returns `true` when this entry carries neither a label nor a trust flag.
    pub fn is_empty(&self) -> bool {
        self.label.is_none() && self.trusted.is_none()
    }
}

/// The effective label, trust status, and scope for a `Key_ID` after merging
/// repo-local overrides over user-global entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTrust {
    /// Effective human-readable label, if any.
    pub label: Option<String>,
    /// Whether this key is locally trusted.
    pub trusted: bool,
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
            let label_hex = parts.next();
            if parts.next().is_some() {
                return Err(malformed_line(&shown_path, line_no));
            }

            let key_id = parse_key_id(key_hex).map_err(|_| {
                CliError::Key(format!(
                    "trust store {shown_path} line {line_no}: invalid Key_ID"
                ))
            })?;
            let trusted = match trust_str {
                "trusted" => Some(true),
                "untrusted" => Some(false),
                "unset" => None,
                _ => {
                    return Err(CliError::Key(format!(
                        "trust store {shown_path} line {line_no}: invalid trust value"
                    )));
                }
            };
            let label = match label_hex {
                None => None,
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

            if entries
                .insert(key_id, TrustEntry { label, trusted })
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
    pub fn set_trusted(&mut self, id: KeyId, label: Option<String>) -> Result<(), CliError> {
        if let Some(ref l) = label {
            validate_label(l)?;
        }
        let entry = self.entries.entry(id).or_default();
        entry.trusted = Some(true);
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
            let changed = entry.trusted != Some(false);
            entry.trusted = Some(false);
            return changed;
        }
        let Some(entry) = self.entries.get_mut(&id) else {
            return false;
        };
        let changed = entry.trusted.is_some();
        entry.trusted = None;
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
        Self::load_merged_or_warn_with_sink(repo, KeyStore::device_default(), |msg| {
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
                    trusted: g.trusted.unwrap_or(false),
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
            let trusted = l
                .trusted
                .unwrap_or_else(|| base.as_ref().is_some_and(|b| b.trusted));
            entries.insert(
                *id,
                ResolvedTrust {
                    label,
                    trusted,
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

    /// Returns whether `id` is locally trusted.
    pub fn is_trusted(&self, id: &KeyId) -> bool {
        self.entries.get(id).is_some_and(|e| e.trusted)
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

/// Writes `bytes` atomically to `path` via a sibling temp file, `sync_all`,
/// `fs::rename`, and `flush_dir` on the parent directory.
pub fn write_atomic(path: &Path, bytes: &[u8], private_mode: bool) -> Result<(), CliError> {
    let random = hex::encode(ChangeId::random()?.0);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(TRUST_STORE_FILE);
    let temp = path.with_file_name(format!("{file_name}.tmp-{}-{random}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if private_mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private_mode;

    let written = opts
        .open(&temp)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temp, path));
    if let Err(source) = written {
        let _ = fs::remove_file(&temp);
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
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
                scope: TrustScope::Local,
            })
        );
        assert_eq!(
            merged.get(&b),
            Some(&ResolvedTrust {
                label: Some("global-b".to_owned()),
                trusted: false,
                scope: TrustScope::Local,
            })
        );
        assert_eq!(
            merged.get(&c),
            Some(&ResolvedTrust {
                label: Some("local-c".to_owned()),
                trusted: true,
                scope: TrustScope::Local,
            })
        );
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
