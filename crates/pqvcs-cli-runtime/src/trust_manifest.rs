//! Deterministic plain-text team signer manifest (`format = 1`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use pqvcs_kernel::crypto::{KeyId, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_kernel::regular_file::{self, BoundedFile};

use crate::display::escape;
use crate::error::CliError;
use crate::trust::{parse_key_id, validate_label, write_atomic};

/// Draft manifest format version header.
const FORMAT_HEADER: &str = "format = 1";
/// Maximum revocation reason length in UTF-8 bytes.
const MAX_REASON_LEN: usize = 256;
/// Maximum team trust manifest file size read (4 MiB).
pub(crate) const MAX_MANIFEST_LEN: u64 = 4 * 1024 * 1024;
/// Maximum public key file size read when resolving manifest keys (16 KiB).
pub(crate) const MAX_MANIFEST_PUBLIC_KEY_LEN: u64 = 16 * 1024;

/// Returns `true` when `bytes` begins with a plain-text `format = 1` trust manifest header.
pub fn looks_like_manifest(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        return line == FORMAT_HEADER;
    }
    false
}

/// Validates a human-readable revocation reason for manifest entries.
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
    /// Loads and parses a team trust manifest from `path` without following symlinks.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let meta = fs::symlink_metadata(path).map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(CliError::Key(format!(
                "trust manifest {} must not be a symlink",
                escape(path.as_os_str().as_encoded_bytes())
            )));
        }
        let bytes = match regular_file::read_bounded(path, MAX_MANIFEST_LEN) {
            Ok(BoundedFile::Bytes(bytes)) => bytes,
            Ok(BoundedFile::NotFound) => {
                return Err(CliError::Io {
                    path: path.to_path_buf(),
                    source: io::Error::from(io::ErrorKind::NotFound),
                });
            }
            Ok(BoundedFile::NotRegular) => {
                return Err(CliError::Key(format!(
                    "trust manifest {} is not a regular file",
                    escape(path.as_os_str().as_encoded_bytes())
                )));
            }
            Ok(BoundedFile::TooLarge) => {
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
    /// resolving any `public_key_path` relative to `manifest_dir` while
    /// enforcing bounded reads and rejecting symlinks.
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
                let full_path =
                    resolve_no_symlink_relative(manifest_dir, rel).map_err(|err| match err {
                        RelativePathError::Symlink(p) => CliError::Key(format!(
                            "public key path {} must not be a symlink",
                            escape(p.as_os_str().as_encoded_bytes())
                        )),
                        RelativePathError::Io(path, source) => CliError::Io { path, source },
                    })?;
                match regular_file::read_bounded(&full_path, MAX_MANIFEST_PUBLIC_KEY_LEN) {
                    Ok(BoundedFile::Bytes(bytes)) => bytes,
                    Ok(BoundedFile::NotFound) => {
                        return Err(CliError::Io {
                            path: full_path,
                            source: io::Error::from(io::ErrorKind::NotFound),
                        });
                    }
                    Ok(BoundedFile::NotRegular) => {
                        return Err(CliError::Key(format!(
                            "public key file {} is not a regular file",
                            escape(full_path.as_os_str().as_encoded_bytes())
                        )));
                    }
                    Ok(BoundedFile::TooLarge) => {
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
        decode_and_check_key_id(&bytes, entry.key_id).map(Some)
    }
}

/// Decodes `pqvcs/publickey/v1` bytes and verifies that its `Key_ID` matches `expected_id`.
pub(crate) fn decode_and_check_key_id(
    bytes: &[u8],
    expected_id: KeyId,
) -> Result<PublicKey, CliError> {
    let key_file = PublicKeyFile::decode(bytes).map_err(|err| {
        CliError::Key(format!(
            "invalid pqvcs/publickey/v1 data for {}: {err}",
            hex::encode(expected_id.as_bytes())
        ))
    })?;
    if key_file.key.key_id() != expected_id {
        return Err(CliError::Key(format!(
            "public key Key_ID mismatch for manifest entry {}: decoded {}",
            hex::encode(expected_id.as_bytes()),
            hex::encode(key_file.key.key_id().as_bytes())
        )));
    }
    Ok(key_file.key)
}

/// Failure when validating a manifest-relative path against symlinks.
#[derive(Debug)]
pub(crate) enum RelativePathError {
    /// One of the relative path components or the final path is a symlink.
    Symlink(PathBuf),
    /// Filesystem I/O error while inspecting a component.
    Io(PathBuf, io::Error),
}

/// Resolves `rel` beneath `manifest_dir`, rejecting symlinks on every component.
pub(crate) fn resolve_no_symlink_relative(
    manifest_dir: &Path,
    rel: &str,
) -> Result<PathBuf, RelativePathError> {
    let mut current = manifest_dir.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(part) => {
                current.push(part);
                let meta = fs::symlink_metadata(&current)
                    .map_err(|source| RelativePathError::Io(current.clone(), source))?;
                if meta.file_type().is_symlink() {
                    return Err(RelativePathError::Symlink(current));
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RelativePathError::Io(
                    current,
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "public_key_path must stay within manifest directory",
                    ),
                ));
            }
        }
    }
    Ok(current)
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
