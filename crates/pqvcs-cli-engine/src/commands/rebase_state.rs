//! Shared `.ord/rebase-state` persistence, schema validation, and active-rebase
//! guard used by `pqvcs-cli-mutate` and `pqvcs-cli-inspect`.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use crate::error::CliError;
use crate::repo::Repo;

const REBASE_STATE_FILE: &str = "rebase-state";
const REBASE_STATE_SCHEMA: &str = "pqvcs/rebase-state/v1";
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;

/// One parsed instruction in an interactive rebase todo list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TodoStep {
    /// Replay the revision as-is.
    Pick(ObjectId),
    /// Replay the revision and open the editor to reword its description.
    Reword(ObjectId),
    /// Fold the revision into the previous commit and edit the combined message.
    Squash(ObjectId),
    /// Fold the revision into the previous commit, discarding this revision's message.
    Fixup(ObjectId),
    /// Omit the revision from the rebased stack.
    Drop(ObjectId),
    /// Replay the revision and pause so the user can amend before `--continue`.
    Edit(ObjectId),
    /// Run a shell command in the working copy after the preceding step.
    Exec(String),
}

impl TodoStep {
    fn encode_state_line(&self) -> String {
        match self {
            Self::Pick(id) => format!("step=pick {}", id.render()),
            Self::Reword(id) => format!("step=reword {}", id.render()),
            Self::Squash(id) => format!("step=squash {}", id.render()),
            Self::Fixup(id) => format!("step=fixup {}", id.render()),
            Self::Drop(id) => format!("step=drop {}", id.render()),
            Self::Edit(id) => format!("step=edit {}", id.render()),
            Self::Exec(cmd) => format!("step=exec {cmd}"),
        }
    }

    fn decode_state_line(path: &Path, rest: &str) -> Result<Self, CliError> {
        let Some((verb, arg)) = rest.split_once(' ') else {
            return Err(CliError::corrupt_local_metadata(
                path,
                "corrupt rebase-state: malformed step line",
            ));
        };
        if verb == "exec" {
            return Ok(Self::Exec(arg.to_owned()));
        }
        let oid = ObjectId::parse(arg).map_err(|_| {
            CliError::corrupt_local_metadata(
                path,
                format!("corrupt rebase-state: invalid OID {arg}"),
            )
        })?;
        match verb {
            "pick" => Ok(Self::Pick(oid)),
            "reword" => Ok(Self::Reword(oid)),
            "squash" => Ok(Self::Squash(oid)),
            "fixup" => Ok(Self::Fixup(oid)),
            "drop" => Ok(Self::Drop(oid)),
            "edit" => Ok(Self::Edit(oid)),
            _ => Err(CliError::corrupt_local_metadata(
                path,
                format!("corrupt rebase-state: unknown verb '{verb}'"),
            )),
        }
    }
}

/// Persisted `.ord/rebase-state` (`pqvcs/rebase-state/v1`) for a paused
/// interactive or `--exec` rebase.
#[derive(Debug, Clone)]
pub struct RebaseState {
    /// View recorded before the interactive rebase started (restored on `--abort`).
    pub original_view_id: ObjectId,
    /// Current tip revision of the in-progress rebased stack.
    pub current_head: ObjectId,
    /// Whether at least one commit step has been applied so far.
    pub had_commit_step: bool,
    /// Original trailing empty working-copy revision to re-attach on completion.
    pub trailing_empty_wc: Option<ObjectId>,
    /// Mapping from original revision IDs to rewritten revision IDs.
    pub rewritten: HashMap<ObjectId, ObjectId>,
    /// Revisions created so far during the rebase.
    pub created: Vec<ObjectId>,
    /// Remaining todo steps to execute on `--continue`.
    pub remaining: VecDeque<TodoStep>,
    /// Whether automatic replay of cached conflict resolutions is disabled for
    /// this rebase (set by `--no-reuse-resolutions`, defaults to `false`).
    pub no_reuse_resolutions: bool,
}

fn state_path(repo: &Repo) -> PathBuf {
    repo.workspace_dir().join(REBASE_STATE_FILE)
}

/// Refuses starting a new rebase while `.ord/rebase-state` is active.
///
/// Validates the state file if present so corrupt or non-regular metadata
/// surfaces as [`CliError::CorruptLocalMetadata`].
pub fn refuse_rebase_in_progress(repo: &Repo) -> Result<(), CliError> {
    if load_state_optional(repo)?.is_some() {
        return Err(CliError::Integrate(
            "an interactive rebase is already in progress; run 'ord rebase --continue' or 'ord rebase --abort'"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Loads and validates `.ord/rebase-state` if present, returning `Ok(None)`
/// when no rebase is in progress. Strictly read-only.
pub fn load_state_optional(repo: &Repo) -> Result<Option<RebaseState>, CliError> {
    let path = state_path(repo);
    let bytes = match read_bounded(&path, MAX_STATE_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => return Ok(None),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::corrupt_local_metadata(
                &path,
                ".ord/rebase-state must be a regular file",
            ));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::corrupt_local_metadata(
                &path,
                "rebase state file exceeds maximum supported size (4 MiB)",
            ));
        }
        Err(source) => return Err(CliError::Io { path, source }),
    };
    let raw = std::str::from_utf8(&bytes).map_err(|_| {
        CliError::corrupt_local_metadata(&path, "rebase state file is not valid UTF-8")
    })?;
    parse_state_str(&path, raw).map(Some)
}

/// Loads and validates `.ord/rebase-state`, returning an error if no rebase is
/// currently in progress.
pub fn load_state(repo: &Repo) -> Result<RebaseState, CliError> {
    load_state_optional(repo)?
        .ok_or_else(|| CliError::Integrate("no interactive rebase in progress".to_owned()))
}

fn parse_state_str(path: &Path, raw: &str) -> Result<RebaseState, CliError> {
    let mut schema_ok = false;
    let mut original_view_id = None;
    let mut current_head = None;
    let mut had_commit_step = false;
    let mut trailing_empty_wc = None;
    let mut rewritten = HashMap::new();
    let mut created = Vec::new();
    let mut remaining = VecDeque::new();
    let mut no_reuse_resolutions = false;

    for line in raw.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some(val) = line.strip_prefix("schema=") {
            if val != REBASE_STATE_SCHEMA {
                return Err(CliError::corrupt_local_metadata(
                    path,
                    format!("unsupported rebase-state schema '{val}'"),
                ));
            }
            schema_ok = true;
        } else if let Some(val) = line.strip_prefix("original_view=") {
            original_view_id = Some(ObjectId::parse(val).map_err(|_| {
                CliError::corrupt_local_metadata(
                    path,
                    "corrupt rebase-state: invalid original_view",
                )
            })?);
        } else if let Some(val) = line.strip_prefix("current_head=") {
            current_head = Some(ObjectId::parse(val).map_err(|_| {
                CliError::corrupt_local_metadata(path, "corrupt rebase-state: invalid current_head")
            })?);
        } else if let Some(val) = line.strip_prefix("had_commit_step=") {
            had_commit_step = val == "true";
        } else if let Some(val) = line.strip_prefix("trailing_empty_wc=") {
            trailing_empty_wc = Some(ObjectId::parse(val).map_err(|_| {
                CliError::corrupt_local_metadata(
                    path,
                    "corrupt rebase-state: invalid trailing_empty_wc",
                )
            })?);
        } else if let Some(val) = line.strip_prefix("rewritten=") {
            let Some((old_s, new_s)) = val.split_once(' ') else {
                return Err(CliError::corrupt_local_metadata(
                    path,
                    "corrupt rebase-state: malformed rewritten entry",
                ));
            };
            let old_id = ObjectId::parse(old_s).map_err(|_| {
                CliError::corrupt_local_metadata(
                    path,
                    "corrupt rebase-state: invalid rewritten old OID",
                )
            })?;
            let new_id = ObjectId::parse(new_s).map_err(|_| {
                CliError::corrupt_local_metadata(
                    path,
                    "corrupt rebase-state: invalid rewritten new OID",
                )
            })?;
            rewritten.insert(old_id, new_id);
        } else if let Some(val) = line.strip_prefix("created=") {
            created.push(ObjectId::parse(val).map_err(|_| {
                CliError::corrupt_local_metadata(path, "corrupt rebase-state: invalid created OID")
            })?);
        } else if let Some(val) = line.strip_prefix("step=") {
            remaining.push_back(TodoStep::decode_state_line(path, val)?);
        } else if let Some(val) = line.strip_prefix("no_reuse_resolutions=") {
            no_reuse_resolutions = val == "true";
        }
    }

    if !schema_ok {
        return Err(CliError::corrupt_local_metadata(
            path,
            "corrupt rebase-state: missing schema header",
        ));
    }
    Ok(RebaseState {
        original_view_id: original_view_id.ok_or_else(|| {
            CliError::corrupt_local_metadata(path, "corrupt rebase-state: missing original_view")
        })?,
        current_head: current_head.ok_or_else(|| {
            CliError::corrupt_local_metadata(path, "corrupt rebase-state: missing current_head")
        })?,
        had_commit_step,
        trailing_empty_wc,
        rewritten,
        created,
        remaining,
        no_reuse_resolutions,
    })
}

/// Atomically writes `.ord/rebase-state` (`pqvcs/rebase-state/v1`).
pub fn save_state(repo: &Repo, state: &RebaseState) -> Result<(), CliError> {
    let mut out = String::new();
    let _ = writeln!(out, "schema={REBASE_STATE_SCHEMA}");
    let _ = writeln!(out, "original_view={}", state.original_view_id.render());
    let _ = writeln!(out, "current_head={}", state.current_head.render());
    let _ = writeln!(out, "had_commit_step={}", state.had_commit_step);
    if let Some(wc) = &state.trailing_empty_wc {
        let _ = writeln!(out, "trailing_empty_wc={}", wc.render());
    }
    if state.no_reuse_resolutions {
        let _ = writeln!(out, "no_reuse_resolutions=true");
    }
    let mut rewritten_pairs: Vec<(&ObjectId, &ObjectId)> = state.rewritten.iter().collect();
    rewritten_pairs.sort_by_key(|a| a.0.render());
    for (old_id, new_id) in rewritten_pairs {
        let _ = writeln!(out, "rewritten={} {}", old_id.render(), new_id.render());
    }
    for id in &state.created {
        let _ = writeln!(out, "created={}", id.render());
    }
    for step in &state.remaining {
        let _ = writeln!(out, "{}", step.encode_state_line());
    }
    let path = state_path(repo);
    atomic_publish_file(&path, out.as_bytes(), AtomicPublishOptions::default()).map_err(|source| {
        CliError::Io {
            path,
            source: source.into(),
        }
    })
}

/// Removes `.ord/rebase-state` if present and flushes the workspace directory.
pub fn remove_state(repo: &Repo) -> Result<(), CliError> {
    let path = state_path(repo);
    match fs::remove_file(&path) {
        Ok(()) => crate::repo::flush_dir(repo.workspace_dir()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CliError::Io { path, source }),
    }
}

/// Removes `.ord/rebase-state` even if it is a non-regular entry such as a
/// directory or symlink, and flushes the workspace directory.
pub fn remove_state_force(repo: &Repo) -> Result<(), CliError> {
    let path = state_path(repo);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_dir() => {
            crate::helpers::remove_dir_tree_no_follow(&path)?;
        }
        Ok(_) => {
            fs::remove_file(&path).map_err(|source| CliError::Io { path, source })?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => return Err(CliError::Io { path, source }),
    }
    crate::repo::flush_dir(repo.workspace_dir())
}

#[cfg(test)]
mod tests;
