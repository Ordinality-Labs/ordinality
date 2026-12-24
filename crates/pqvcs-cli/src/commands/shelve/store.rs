//! Local-only shelf manifest storage under `.ord/shelves/<name>.json`.
//!
//! Follows the M9 local-file rules (`docs/m9/design.md` §5):
//! - Schema identifier `pqvcs/shelf/v1`; unknown versions are refused, never guessed.
//! - Canonical JSON (minified, sorted keys, UTF-8, trailing LF), bounded at 64 KiB.
//! - Atomic writes via sibling temporary file + `sync_all` + `rename` + directory flush.
//! - Damaged or unknown-version files under `.ord/shelves/` return a clear error
//!   including the file path rather than silently dropping shelves.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::hash::ObjectId;

use super::json_parse::{parse_json, JsonValue};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::read_bounded;
use crate::json::Json;
use crate::repo::{flush_dir, Repo};

/// Schema identifier recorded in every shelf manifest.
pub(super) const SHELF_SCHEMA: &str = "pqvcs/shelf/v1";

/// Subdirectory under `.ord/` holding local shelf manifests.
pub(super) const SHELVES_DIR: &str = "shelves";

/// Maximum shelf manifest size read (64 KiB, per M9 local-file rules).
pub(super) const MAX_SHELF_MANIFEST_LEN: u64 = 64 * 1024;

/// Maximum length of a shelf name in bytes.
const MAX_SHELF_NAME_LEN: usize = 128;

/// Prefix for atomic-write temporary files inside `.ord/shelves/`.
const TEMP_PREFIX: &str = ".tmp-";

/// Number of attempts to create a unique sibling temp file.
const TEMP_TRIES: u32 = 16;

/// Windows reserved device names (case-insensitive, with or without extension).
const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// One local shelf manifest stored at `.ord/shelves/<name>.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ShelfManifest {
    /// Validated shelf name (matches `<name>.json`).
    pub name: String,
    /// Optional human-readable description.
    pub message: Option<String>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at: u64,
    /// Tree of the base revision (`@-`, or empty tree) when the shelf was pushed.
    pub base_tree: ObjectId,
    /// Tree capturing the shelved changes relative to `base_tree`.
    pub shelf_tree: ObjectId,
    /// Optional repository-relative path filter used when creating the shelf.
    pub paths: Option<Vec<String>>,
}

impl ShelfManifest {
    /// Renders this manifest as a canonical JSON object (minified, strictly
    /// sorted keys, UTF-8, single trailing LF).
    pub fn encode(&self) -> String {
        let mut out = self.to_json().render();
        out.push('\n');
        out
    }

    /// Converts this manifest into a [`Json`] object with keys in strictly
    /// sorted lexicographical order.
    pub fn to_json(&self) -> Json {
        // Keys in exact lexicographical order:
        // base_tree < created_at < message < name < paths < schema < shelf_tree
        let mut fields: Vec<(&'static str, Json)> = Vec::with_capacity(7);
        fields.push(("base_tree", Json::text(self.base_tree.render())));
        fields.push(("created_at", Json::Number(self.created_at)));
        if let Some(message) = &self.message {
            fields.push(("message", Json::text(message)));
        }
        fields.push(("name", Json::text(&self.name)));
        if let Some(paths) = &self.paths {
            fields.push(("paths", Json::Array(paths.iter().map(Json::text).collect())));
        }
        fields.push(("schema", Json::text(SHELF_SCHEMA)));
        fields.push(("shelf_tree", Json::text(self.shelf_tree.render())));
        Json::Object(fields)
    }

    /// Strictly parses and validates a shelf manifest from raw file bytes.
    ///
    /// Every error message includes the escaped `path` so damaged or
    /// unknown-version files are immediately actionable.
    pub fn decode(
        bytes: &[u8],
        path: &Path,
        expected_name: Option<&str>,
    ) -> Result<Self, CliError> {
        let shown = escape(path.as_os_str().as_encoded_bytes());
        let text = std::str::from_utf8(bytes)
            .map_err(|_| CliError::Shelve(format!("shelf manifest {shown} is not valid UTF-8")))?;
        let root = parse_json(text).map_err(|reason| {
            CliError::Shelve(format!("damaged shelf manifest {shown}: {reason}"))
        })?;
        let obj = root.as_object().ok_or_else(|| {
            CliError::Shelve(format!(
                "damaged shelf manifest {shown}: expected JSON object"
            ))
        })?;

        for key in obj.keys() {
            if !matches!(
                key.as_str(),
                "schema" | "name" | "message" | "created_at" | "base_tree" | "shelf_tree" | "paths"
            ) {
                return Err(CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: unknown field '{}'",
                    escape(key.as_bytes())
                )));
            }
        }

        let schema = obj
            .get("schema")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: missing string field 'schema'"
                ))
            })?;
        if schema != SHELF_SCHEMA {
            return Err(CliError::Shelve(format!(
                "unsupported shelf manifest schema '{}' in {shown} (expected '{SHELF_SCHEMA}')",
                escape(schema.as_bytes())
            )));
        }

        let name = obj
            .get("name")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: missing string field 'name'"
                ))
            })?
            .to_owned();
        validate_shelf_name(&name).map_err(|_| {
            CliError::Shelve(format!(
                "damaged shelf manifest {shown}: invalid shelf name '{}'",
                escape(name.as_bytes())
            ))
        })?;
        if let Some(expected) = expected_name {
            if name != expected {
                return Err(CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: manifest name '{}' does not match file name '{}'",
                    escape(name.as_bytes()),
                    escape(expected.as_bytes()),
                )));
            }
        }

        let message = match obj.get("message") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: field 'message' must be a string"
                )));
            }
        };

        let created_at = obj
            .get("created_at")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| {
                CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: missing non-negative integer field 'created_at'"
                ))
            })?;

        let base_tree_str = obj
            .get("base_tree")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: missing string field 'base_tree'"
                ))
            })?;
        let base_tree = ObjectId::parse(base_tree_str).map_err(|_| {
            CliError::Shelve(format!(
                "damaged shelf manifest {shown}: invalid object id in 'base_tree'"
            ))
        })?;

        let shelf_tree_str = obj
            .get("shelf_tree")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: missing string field 'shelf_tree'"
                ))
            })?;
        let shelf_tree = ObjectId::parse(shelf_tree_str).map_err(|_| {
            CliError::Shelve(format!(
                "damaged shelf manifest {shown}: invalid object id in 'shelf_tree'"
            ))
        })?;

        let paths = match obj.get("paths") {
            None | Some(JsonValue::Null) => None,
            Some(val) => {
                let items = val.as_array().ok_or_else(|| {
                    CliError::Shelve(format!(
                        "damaged shelf manifest {shown}: field 'paths' must be an array of strings"
                    ))
                })?;
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let s = item.as_str().ok_or_else(|| {
                        CliError::Shelve(format!(
                            "damaged shelf manifest {shown}: field 'paths' entries must be strings"
                        ))
                    })?;
                    out.push(s.to_owned());
                }
                Some(out)
            }
        };

        Ok(Self {
            name,
            message,
            created_at,
            base_tree,
            shelf_tree,
            paths,
        })
    }
}

/// Validates a shelf name so manifests always stay strictly inside
/// `.ord/shelves/` across POSIX and Windows filesystems.
pub(super) fn validate_shelf_name(name: &str) -> Result<(), CliError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return Err(CliError::Shelve("shelf name cannot be empty".to_owned()));
    }
    if bytes.len() > MAX_SHELF_NAME_LEN {
        return Err(CliError::Shelve(format!(
            "invalid shelf name '{}': exceeds {MAX_SHELF_NAME_LEN} bytes",
            escape(bytes)
        )));
    }
    if name.starts_with('-') || name.starts_with('.') || name.ends_with('.') || name.ends_with(' ')
    {
        return Err(CliError::Shelve(format!(
            "invalid shelf name '{}': must not start with '-' or '.', or end with '.' or space",
            escape(bytes)
        )));
    }
    if name.contains("..") || name.contains('/') || name.contains('\\') {
        return Err(CliError::Shelve(format!(
            "invalid shelf name '{}': must not contain path separators or '..'",
            escape(bytes)
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CliError::Shelve(format!(
            "invalid shelf name '{}': allowed characters are ASCII letters, digits, '-', '_', and '.'",
            escape(bytes)
        )));
    }
    let stem = name.split('.').next().unwrap_or(name);
    let upper = stem.to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&upper.as_str()) {
        return Err(CliError::Shelve(format!(
            "invalid shelf name '{}': '{}' is a platform-reserved name",
            escape(bytes),
            stem
        )));
    }
    Ok(())
}

/// Returns the `.ord/shelves` directory path for `repo`.
pub(super) fn shelves_dir(repo: &Repo) -> PathBuf {
    repo.dir().join(SHELVES_DIR)
}

/// Returns the `.ord/shelves/<name>.json` path for a validated shelf `name`.
pub(super) fn shelf_path(repo: &Repo, name: &str) -> Result<PathBuf, CliError> {
    validate_shelf_name(name)?;
    Ok(shelves_dir(repo).join(format!("{name}.json")))
}

/// Loads one shelf manifest by `name`.
pub(super) fn load_shelf(repo: &Repo, name: &str) -> Result<ShelfManifest, CliError> {
    let path = shelf_path(repo, name)?;
    let bytes = match read_bounded(&path, MAX_SHELF_MANIFEST_LEN) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(CliError::Shelve(format!(
                "shelf '{}' does not exist",
                escape(name.as_bytes())
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return Err(CliError::Shelve(format!(
                "shelf manifest {} exceeds maximum size ({MAX_SHELF_MANIFEST_LEN} bytes)",
                escape(path.as_os_str().as_encoded_bytes())
            )));
        }
        Err(source) => {
            return Err(CliError::Io { path, source });
        }
    };
    ShelfManifest::decode(&bytes, &path, Some(name))
}

/// Returns `true` if a shelf manifest already exists on disk for `name`.
pub(super) fn shelf_exists(repo: &Repo, name: &str) -> Result<bool, CliError> {
    let path = shelf_path(repo, name)?;
    match fs::symlink_metadata(&path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(CliError::Io { path, source }),
    }
}

/// Atomically writes `manifest` to `.ord/shelves/<name>.json` using a sibling
/// temporary file, `sync_all`, `rename`, and parent directory flush.
pub(super) fn write_shelf(repo: &Repo, manifest: &ShelfManifest) -> Result<PathBuf, CliError> {
    let target = shelf_path(repo, &manifest.name)?;
    let dir = shelves_dir(repo);
    fs::create_dir_all(&dir).map_err(|source| CliError::Io {
        path: dir.clone(),
        source,
    })?;

    let payload = manifest.encode();
    let (tmp_path, mut file) = create_temp_file(&dir)?;
    let write_res = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io {
            path: tmp_path,
            source,
        });
    }
    if let Err(source) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io {
            path: target,
            source,
        });
    }
    flush_dir(&dir)?;
    Ok(target)
}

/// Deletes the shelf manifest for `name` and flushes `.ord/shelves/`.
pub(super) fn delete_shelf(repo: &Repo, name: &str) -> Result<PathBuf, CliError> {
    let path = shelf_path(repo, name)?;
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(CliError::Shelve(format!(
                "shelf '{}' does not exist",
                escape(name.as_bytes())
            )));
        }
        Err(source) => return Err(CliError::Io { path, source }),
    }
    flush_dir(&shelves_dir(repo))?;
    Ok(path)
}

/// Loads all shelf manifests under `.ord/shelves/` in deterministic name order.
///
/// Temporary crash artifacts (`.tmp-*`) are skipped; any other damaged,
/// oversized, non-regular, non-`.json`, or unknown-version entry returns a
/// clear error naming the file path.
pub(super) fn load_all_shelves(repo: &Repo) -> Result<Vec<ShelfManifest>, CliError> {
    let dir = shelves_dir(repo);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(CliError::Io { path: dir, source }),
    };

    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: dir.clone(),
            source,
        })?;
        paths.push(entry.path());
    }
    paths.sort();

    let mut shelves = Vec::new();
    for path in paths {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if file_name.starts_with(TEMP_PREFIX) {
            continue;
        }
        let shown = escape(path.as_os_str().as_encoded_bytes());
        let meta = fs::symlink_metadata(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        if !meta.file_type().is_file() {
            return Err(CliError::Shelve(format!(
                "unexpected non-file entry in shelves directory: {shown}"
            )));
        }
        let Some(stem) = file_name.strip_suffix(".json") else {
            return Err(CliError::Shelve(format!(
                "damaged shelf entry {shown}: expected a '<name>.json' manifest file"
            )));
        };
        let bytes = match read_bounded(&path, MAX_SHELF_MANIFEST_LEN) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return Err(CliError::Shelve(format!(
                    "shelf manifest {shown} exceeds maximum size ({MAX_SHELF_MANIFEST_LEN} bytes)"
                )));
            }
            Err(source) => return Err(CliError::Io { path, source }),
        };
        shelves.push(ShelfManifest::decode(&bytes, &path, Some(stem))?);
    }

    shelves.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(shelves)
}

/// Collects all `base_tree` and `shelf_tree` object IDs from every active shelf
/// manifest under `.ord/shelves/` so `ord gc` preserves their reachability.
pub(crate) fn collect_gc_roots(repo: &Repo) -> Result<Vec<ObjectId>, CliError> {
    let shelves = load_all_shelves(repo)?;
    let mut roots = Vec::with_capacity(shelves.len().saturating_mul(2));
    for shelf in shelves {
        roots.push(shelf.base_tree);
        roots.push(shelf.shelf_tree);
    }
    Ok(roots)
}

fn create_temp_file(dir: &Path) -> Result<(PathBuf, fs::File), CliError> {
    for _ in 0..TEMP_TRIES {
        let mut rand = [0u8; 8];
        getrandom::fill(&mut rand).map_err(|e| CliError::Io {
            path: dir.to_path_buf(),
            source: io::Error::other(format!("random bytes unavailable: {e}")),
        })?;
        let candidate = dir.join(format!("{TEMP_PREFIX}{}", hex::encode(rand)));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(CliError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
    Err(CliError::Io {
        path: dir.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate unique temporary shelf file",
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::hash::HashAlgorithm;

    fn sample_id(byte: u8) -> ObjectId {
        ObjectId::from_digest(HashAlgorithm::Sha384, &[byte; 48]).expect("valid sha384 digest")
    }

    #[test]
    fn shelf_name_validation_accepts_safe_names_and_rejects_unsafe() {
        for ok in ["wip", "feature-wip", "fix_123", "a.b-c_1"] {
            assert!(validate_shelf_name(ok).is_ok(), "should accept {ok}");
        }
        for bad in [
            "",
            "-flag",
            ".hidden",
            "trailing.",
            "trailing ",
            "a/b",
            "a\\b",
            "a..b",
            "..",
            "CON",
            "con.txt",
            "NUL",
            "com1",
            "LPT9.json",
            "bad space",
            "bad:char",
        ] {
            assert!(validate_shelf_name(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn manifest_encodes_canonically_with_sorted_keys_and_lf() {
        let manifest = ShelfManifest {
            name: "feature-wip".to_owned(),
            message: Some("auth refactor".to_owned()),
            created_at: 1_700_000_000_000,
            base_tree: sample_id(0x11),
            shelf_tree: sample_id(0x22),
            paths: Some(vec!["src/auth.rs".to_owned()]),
        };
        let encoded = manifest.encode();
        assert!(encoded.ends_with('\n'));
        assert!(!encoded.contains("\r\n"));
        assert_eq!(encoded.matches('\n').count(), 1);
        let base_pos = encoded.find("\"base_tree\"").expect("base_tree");
        let created_pos = encoded.find("\"created_at\"").expect("created_at");
        let msg_pos = encoded.find("\"message\"").expect("message");
        let name_pos = encoded.find("\"name\"").expect("name");
        let paths_pos = encoded.find("\"paths\"").expect("paths");
        let schema_pos = encoded.find("\"schema\"").expect("schema");
        let shelf_pos = encoded.find("\"shelf_tree\"").expect("shelf_tree");
        assert!(base_pos < created_pos);
        assert!(created_pos < msg_pos);
        assert!(msg_pos < name_pos);
        assert!(name_pos < paths_pos);
        assert!(paths_pos < schema_pos);
        assert!(schema_pos < shelf_pos);

        let decoded = ShelfManifest::decode(
            encoded.as_bytes(),
            Path::new(".ord/shelves/feature-wip.json"),
            Some("feature-wip"),
        )
        .expect("round-trip decode");
        assert_eq!(decoded, manifest);
    }

    #[test]
    fn manifest_decode_rejects_unknown_version_and_damaged_json_with_path() {
        let path = Path::new(".ord/shelves/bad.json");
        let base = sample_id(0x11).render();
        let shelf = sample_id(0x22).render();
        let future = format!(
            "{{\"base_tree\":\"{base}\",\"created_at\":1,\"name\":\"bad\",\"schema\":\"pqvcs/shelf/v99\",\"shelf_tree\":\"{shelf}\"}}\n"
        );
        let err = ShelfManifest::decode(future.as_bytes(), path, Some("bad"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("pqvcs/shelf/v99"), "{err}");
        assert!(err.contains(".ord/shelves/bad.json"), "{err}");

        let broken = ShelfManifest::decode(b"{not json", path, Some("bad"))
            .unwrap_err()
            .to_string();
        assert!(broken.contains(".ord/shelves/bad.json"), "{broken}");

        let dup = format!(
            "{{\"base_tree\":\"{base}\",\"base_tree\":\"{base}\",\"created_at\":1,\"name\":\"bad\",\"schema\":\"pqvcs/shelf/v1\",\"shelf_tree\":\"{shelf}\"}}\n"
        );
        let dup_err = ShelfManifest::decode(dup.as_bytes(), path, Some("bad"))
            .unwrap_err()
            .to_string();
        assert!(dup_err.contains("duplicate"), "{dup_err}");
        assert!(dup_err.contains(".ord/shelves/bad.json"), "{dup_err}");
    }
}
