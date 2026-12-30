//! Local-only versioned session state persistence (`.ord/bisect-state.json`).
//!
//! State is written atomically via sibling temporary file, `sync_all`, rename,
//! and directory flush so crashes never leave a half-written state file.
//! Nothing in this module touches `.ord/oplog`, `.ord/objects`, or `.git/`.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use crate::error::CliError;
use crate::helpers::remove_dir_tree_no_follow;
use crate::json::JsonWriter;
use crate::repo::{flush_dir, Repo};

/// State file name inside `.ord/`.
pub(crate) const STATE_FILE: &str = "bisect-state.json";

/// Schema version tag embedded in `.ord/bisect-state.json`.
pub(crate) const STATE_SCHEMA: &str = "pqvcs/bisect-state/v1";

/// Maximum size accepted when reading `.ord/bisect-state.json` (4 MiB).
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;

/// JSON parser configuration for `.ord/bisect-state.json`.
const BISECT_JSON_OPTIONS: ParseOptions = ParseOptions {
    max_depth: 16,
    duplicate_keys: DuplicateKeyPolicy::Overwrite,
    surrogates: SurrogatePolicy::Reject,
    leading_zeros: LeadingZeroPolicy::Allow,
    numbers: NumberMode::I64Only,
};

/// Verdict recorded for one bisection step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StepVerdict {
    /// Revision did not exhibit the regression.
    Good,
    /// Revision exhibited the regression.
    Bad,
    /// Revision could not be tested and was skipped.
    Skip,
}

impl StepVerdict {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Bad => "bad",
            Self::Skip => "skip",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "good" => Some(Self::Good),
            "bad" => Some(Self::Bad),
            "skip" => Some(Self::Skip),
            _ => None,
        }
    }
}

/// One recorded user or automated step in a bisect session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BisectStep {
    /// The revision that was marked.
    pub(crate) revision: ObjectId,
    /// The verdict assigned to that revision.
    pub(crate) verdict: StepVerdict,
    /// Optional command exit code when recorded by `ord bisect run`.
    pub(crate) exit_code: Option<i64>,
}

/// Local-only bisect session state persisted in `.ord/bisect-state.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BisectState {
    /// Working-copy revision when `ord bisect start` ran.
    pub(crate) original_revision: ObjectId,
    /// Working-copy tree digest when `ord bisect start` ran.
    pub(crate) original_tree: ObjectId,
    /// Tree digest currently materialized in the working copy.
    pub(crate) checked_out_tree: ObjectId,
    /// Known-bad revision bounding the upper end of the search.
    pub(crate) bad: ObjectId,
    /// Known-good revisions whose ancestors are excluded from the search.
    pub(crate) good: Vec<ObjectId>,
    /// Revisions skipped during bisection.
    pub(crate) skipped: Vec<ObjectId>,
    /// Current candidate revision under test, or `None` once isolated/ambiguous.
    pub(crate) current: Option<ObjectId>,
    /// Isolated first bad revision, if found.
    pub(crate) culprit: Option<ObjectId>,
    /// Chronological step log.
    pub(crate) steps: Vec<BisectStep>,
}

impl BisectState {
    /// Returns the path to `<workspace>/.ord/bisect-state.json`.
    pub(crate) fn path(repo: &Repo) -> PathBuf {
        repo.workspace_dir().join(STATE_FILE)
    }

    /// Returns `LockMode::Read` when `.ord/bisect-state.json` exists in
    /// `ord_dir`, or `LockMode::Write` otherwise.
    pub(crate) fn status_lock_mode(ord_dir: &Path) -> crate::repo::LockMode {
        if ord_dir.join(STATE_FILE).exists() {
            crate::repo::LockMode::Read
        } else {
            crate::repo::LockMode::Write
        }
    }

    /// Returns `true` when an active bisect state file exists in `repo`.
    pub(crate) fn exists(repo: &Repo) -> bool {
        Self::path(repo).exists()
    }

    /// Loads `.ord/bisect-state.json`, returning `Ok(None)` if no session is active.
    pub(crate) fn load(repo: &Repo) -> Result<Option<Self>, CliError> {
        let path = Self::path(repo);
        let bytes = match read_bounded(&path, MAX_STATE_BYTES) {
            Ok(BoundedFile::Bytes(bytes)) => bytes,
            Ok(BoundedFile::NotFound) => return Ok(None),
            Ok(BoundedFile::NotRegular) => {
                return Err(CliError::corrupt_local_metadata(
                    &path,
                    ".ord/bisect-state.json must be a regular file",
                ));
            }
            Ok(BoundedFile::TooLarge) => {
                return Err(CliError::corrupt_local_metadata(
                    &path,
                    "bisect state file exceeds maximum supported size (4 MiB)",
                ));
            }
            Err(source) => return Err(CliError::Io { path, source }),
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            CliError::corrupt_local_metadata(&path, "bisect state file is not valid UTF-8")
        })?;
        Self::from_json_str_with_path(&path, text).map(Some)
    }

    /// Atomically writes `<workspace>/.ord/bisect-state.json`.
    pub(crate) fn save(&self, repo: &Repo) -> Result<(), CliError> {
        let dir = repo.workspace_dir();
        let target = Self::path(repo);
        let encoded = self.to_json_string();
        let suffix = random_hex()?;
        let temp = dir.join(format!("{STATE_FILE}.tmp-{}-{suffix}", std::process::id()));
        let written = File::create_new(&temp)
            .and_then(|mut f| {
                f.write_all(encoded.as_bytes())?;
                f.sync_all()
            })
            .and_then(|()| pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target));
        if let Err(source) = written {
            let _ = fs::remove_file(&temp);
            return Err(CliError::Io {
                path: target,
                source,
            });
        }
        flush_dir(dir)
    }

    /// Removes `<workspace>/.ord/bisect-state.json` if present and flushes the workspace `.ord/`.
    pub(crate) fn remove(repo: &Repo) -> Result<(), CliError> {
        let path = Self::path(repo);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(CliError::Io { path, source }),
        }
        flush_dir(repo.workspace_dir())
    }

    /// Removes `<workspace>/.ord/bisect-state.json` even if it is a non-regular entry such as
    /// a directory or symlink, and flushes the workspace `.ord/`.
    pub(crate) fn remove_force(repo: &Repo) -> Result<(), CliError> {
        let path = Self::path(repo);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => {
                remove_dir_tree_no_follow(&path)?;
            }
            Ok(_) => {
                fs::remove_file(&path).map_err(|source| CliError::Io { path, source })?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(CliError::Io { path, source }),
        }
        flush_dir(repo.workspace_dir())
    }

    /// Returns the good set as a set of revisions.
    pub(crate) fn good_set(&self) -> HashSet<ObjectId> {
        self.good.iter().cloned().collect()
    }

    /// Returns the skipped set as a set of revisions.
    pub(crate) fn skipped_set(&self) -> HashSet<ObjectId> {
        self.skipped.iter().cloned().collect()
    }

    /// Adds a revision to `good` if not already present, removing it from `skipped`.
    pub(crate) fn add_good(&mut self, rev: ObjectId) {
        self.skipped.retain(|id| id != &rev);
        if !self.good.contains(&rev) {
            self.good.push(rev);
        }
    }

    /// Adds a revision to `skipped` if not already present.
    pub(crate) fn add_skipped(&mut self, rev: ObjectId) {
        if !self.skipped.contains(&rev) {
            self.skipped.push(rev);
        }
    }

    /// Serializes this state as minified versioned JSON terminated by a newline.
    pub(crate) fn to_json_string(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.object(|obj| {
            obj.field_str("schema", STATE_SCHEMA);
            obj.field_str("original_revision", &self.original_revision.render());
            obj.field_str("original_tree", &self.original_tree.render());
            obj.field_str("checked_out_tree", &self.checked_out_tree.render());
            obj.field_str("bad", &self.bad.render());
            obj.field_array("good", |arr| {
                for id in &self.good {
                    arr.str(&id.render());
                }
            });
            obj.field_array("skipped", |arr| {
                for id in &self.skipped {
                    arr.str(&id.render());
                }
            });
            let current = self.current.as_ref().map(ObjectId::render);
            obj.field_opt_str("current", current.as_deref());
            let culprit = self.culprit.as_ref().map(ObjectId::render);
            obj.field_opt_str("culprit", culprit.as_deref());
            obj.field_array("steps", |arr| {
                for step in &self.steps {
                    arr.object(|s| {
                        s.field_str("revision", &step.revision.render());
                        s.field_str("verdict", step.verdict.as_str());
                        match step.exit_code {
                            Some(code) => s.field_i64("exit_code", code),
                            None => s.field_null("exit_code"),
                        }
                    });
                }
            });
        });
        let mut out = w.into_string();
        out.push('\n');
        out
    }

    /// Parses and validates `.ord/bisect-state.json`.
    #[cfg(test)]
    pub(crate) fn from_json_str(input: &str) -> Result<Self, CliError> {
        Self::from_json_str_with_path(Path::new(".ord/bisect-state.json"), input)
    }

    fn from_json_str_with_path(path: &Path, input: &str) -> Result<Self, CliError> {
        let value = parse_with_options(input, BISECT_JSON_OPTIONS).map_err(|msg| {
            CliError::corrupt_local_metadata(path, format!("corrupt bisect state file: {msg}"))
        })?;
        let obj = value.as_object().ok_or_else(|| {
            CliError::corrupt_local_metadata(
                path,
                "corrupt bisect state file: expected top-level JSON object",
            )
        })?;

        let schema = require_str(path, obj, "schema")?;
        if schema != STATE_SCHEMA {
            return Err(CliError::corrupt_local_metadata(
                path,
                format!("unsupported bisect state schema '{schema}' (expected '{STATE_SCHEMA}')"),
            ));
        }

        let original_revision = require_object_id(path, obj, "original_revision")?;
        let original_tree = require_object_id(path, obj, "original_tree")?;
        let checked_out_tree = require_object_id(path, obj, "checked_out_tree")?;
        let bad = require_object_id(path, obj, "bad")?;
        let good = require_object_id_list(path, obj, "good")?;
        let skipped = require_object_id_list(path, obj, "skipped")?;
        let current = optional_object_id(path, obj, "current")?;
        let culprit = optional_object_id(path, obj, "culprit")?;
        let steps = require_steps(path, obj, "steps")?;

        Ok(Self {
            original_revision,
            original_tree,
            checked_out_tree,
            bad,
            good,
            skipped,
            current,
            culprit,
            steps,
        })
    }
}

fn random_hex() -> Result<String, CliError> {
    let mut bytes = [0u8; 8];
    pqvcs_cli_engine::commands::bisect::fill_random_bytes(&mut bytes).map_err(|source| {
        CliError::Io {
            path: Path::new(STATE_FILE).to_path_buf(),
            source,
        }
    })?;
    Ok(hex::encode(bytes))
}

fn require_str<'a>(
    path: &Path,
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, CliError> {
    obj.get(key).and_then(JsonValue::as_str).ok_or_else(|| {
        CliError::corrupt_local_metadata(
            path,
            format!("corrupt bisect state: missing string '{key}'"),
        )
    })
}

fn require_object_id(
    path: &Path,
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<ObjectId, CliError> {
    let raw = require_str(path, obj, key)?;
    ObjectId::parse(raw).map_err(|_| {
        CliError::corrupt_local_metadata(
            path,
            format!("corrupt bisect state: invalid Object_ID in '{key}'"),
        )
    })
}

fn optional_object_id(
    path: &Path,
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Option<ObjectId>, CliError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(raw)) => ObjectId::parse(raw).map(Some).map_err(|_| {
            CliError::corrupt_local_metadata(
                path,
                format!("corrupt bisect state: invalid Object_ID in '{key}'"),
            )
        }),
        Some(_) => Err(CliError::corrupt_local_metadata(
            path,
            format!("corrupt bisect state: expected string or null for '{key}'"),
        )),
    }
}

fn require_object_id_list(
    path: &Path,
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Vec<ObjectId>, CliError> {
    let items = obj.get(key).and_then(JsonValue::as_array).ok_or_else(|| {
        CliError::corrupt_local_metadata(
            path,
            format!("corrupt bisect state: missing array '{key}'"),
        )
    })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item.as_str().ok_or_else(|| {
            CliError::corrupt_local_metadata(
                path,
                format!("corrupt bisect state: non-string entry in array '{key}'"),
            )
        })?;
        let id = ObjectId::parse(raw).map_err(|_| {
            CliError::corrupt_local_metadata(
                path,
                format!("corrupt bisect state: invalid Object_ID in array '{key}'"),
            )
        })?;
        out.push(id);
    }
    Ok(out)
}

fn require_steps(
    path: &Path,
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Vec<BisectStep>, CliError> {
    let items = obj.get(key).and_then(JsonValue::as_array).ok_or_else(|| {
        CliError::corrupt_local_metadata(
            path,
            format!("corrupt bisect state: missing array '{key}'"),
        )
    })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let map = item.as_object().ok_or_else(|| {
            CliError::corrupt_local_metadata(
                path,
                "corrupt bisect state: step entry must be a JSON object",
            )
        })?;
        let revision = require_object_id(path, map, "revision")?;
        let verdict_str = require_str(path, map, "verdict")?;
        let verdict = StepVerdict::parse(verdict_str).ok_or_else(|| {
            CliError::corrupt_local_metadata(
                path,
                format!("corrupt bisect state: unknown step verdict '{verdict_str}'"),
            )
        })?;
        let exit_code = match map.get("exit_code") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::I64(n)) => Some(*n),
            Some(_) => {
                return Err(CliError::corrupt_local_metadata(
                    path,
                    "corrupt bisect state: step exit_code must be integer or null",
                ));
            }
        };
        out.push(BisectStep {
            revision,
            verdict,
            exit_code,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::object::Blob;
    use pqvcs_kernel::store::{MemoryStore, ObjectStore};

    use super::{fs, BisectState, BisectStep, CliError, ObjectId, Repo, StepVerdict};

    fn oid(seed: u8) -> ObjectId {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let bytes = Blob {
            content: vec![seed],
        }
        .encode()
        .unwrap();
        store.put(&bytes).unwrap()
    }

    #[test]
    fn state_json_round_trip() {
        let state = BisectState {
            original_revision: oid(1),
            original_tree: oid(2),
            checked_out_tree: oid(3),
            bad: oid(4),
            good: vec![oid(5), oid(6)],
            skipped: vec![oid(7)],
            current: Some(oid(8)),
            culprit: None,
            steps: vec![
                BisectStep {
                    revision: oid(5),
                    verdict: StepVerdict::Good,
                    exit_code: Some(0),
                },
                BisectStep {
                    revision: oid(7),
                    verdict: StepVerdict::Skip,
                    exit_code: Some(125),
                },
                BisectStep {
                    revision: oid(4),
                    verdict: StepVerdict::Bad,
                    exit_code: None,
                },
            ],
        };
        let rendered = state.to_json_string();
        let parsed = BisectState::from_json_str(&rendered).unwrap();
        assert_eq!(parsed, state);
    }

    #[test]
    fn rejects_unknown_schema_version() {
        let bad = r#"{"schema":"pqvcs/bisect-state/v99"}"#;
        let err = BisectState::from_json_str(bad).unwrap_err();
        assert!(matches!(err, CliError::CorruptLocalMetadata { .. }));
        assert!(err.to_string().contains("unsupported bisect state schema"));
    }

    #[test]
    fn rejects_corrupt_json() {
        let err = BisectState::from_json_str("{not valid json").unwrap_err();
        assert!(matches!(err, CliError::CorruptLocalMetadata { .. }));
        assert!(err.to_string().contains("corrupt bisect state file"));
    }

    #[test]
    fn load_classifies_oversized_non_utf8_and_directory_as_corrupt_local_metadata() {
        let dir = pqvcs_cli_core::test_tmp::temp_root()
            .join(format!("ord-bisect-state-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let repo = Repo::init(
            &dir,
            HashAlgorithm::Sha384,
            pqvcs_kernel::crypto::keys::Profile::Default,
        )
        .unwrap();
        let path = BisectState::path(&repo);

        // Non-UTF-8 bytes.
        fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        assert!(matches!(
            BisectState::load(&repo).unwrap_err(),
            CliError::CorruptLocalMetadata { .. }
        ));

        // Oversized (>4 MiB).
        fs::write(&path, vec![b' '; (super::MAX_STATE_BYTES as usize) + 1]).unwrap();
        assert!(matches!(
            BisectState::load(&repo).unwrap_err(),
            CliError::CorruptLocalMetadata { .. }
        ));
        BisectState::remove_force(&repo).unwrap();
        assert!(!path.exists());

        // Non-regular directory.
        fs::create_dir(&path).unwrap();
        assert!(matches!(
            BisectState::load(&repo).unwrap_err(),
            CliError::CorruptLocalMetadata { .. }
        ));
        BisectState::remove_force(&repo).unwrap();
        assert!(!path.exists());

        drop(repo);
        let _ = fs::remove_dir_all(&dir);
    }
}
