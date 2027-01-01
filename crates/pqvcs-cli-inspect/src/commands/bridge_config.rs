//! Shared read-only `.ord/git/config` inspector and deterministic reconstruction
//! helper used by `ord doctor`, `ord doctor --fix`, `ord verify`, and
//! `ord verify --repair`.
//!
//! Strictly read-only inspection: never acquires a write lock and never writes
//! to `.ord/` (including `.ord/git/config-cache`).

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;

use pqvcs_cli_git::{BridgeContext, BridgeContextGitExt};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, ObjectFormat};
use pqvcs_kernel::store::ObjectStore;

use crate::commands::open_index_read_only;
use crate::error::CliError;
use crate::git::colocate::{self, BridgeConfig};
use crate::git::config::{self, FoundGitConfig};
use crate::ops::OpIndex;
use crate::repo::{flush_dir, Repo};

const MAX_BACKUP_ATTEMPTS: u32 = 1000;

/// How the replacement [`BridgeConfig::object_format`] was deterministically
/// verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BridgeConfigSource {
    /// Both signed `git_sync` records and `.git` configuration agreed.
    OplogAndGit,
    /// Verified from signed `git_sync` records (`.git` or Git binary unavailable).
    OplogOnly,
    /// Verified from `.git` configuration (no `git_sync` records exist yet).
    GitOnly,
}

impl BridgeConfigSource {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::OplogAndGit => "signed git_sync records and .git configuration",
            Self::OplogOnly => "signed git_sync records",
            Self::GitOnly => ".git configuration",
        }
    }
}

/// Details for a damaged regular `.ord/git/config` file whose expected
/// [`BridgeConfig`] was deterministically derived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepairableBridgeConfig {
    pub(crate) path: PathBuf,
    pub(crate) reason: String,
    pub(crate) display: String,
    pub(crate) expected: BridgeConfig,
    pub(crate) source: BridgeConfigSource,
}

/// Details for an invalid `.ord/git/config` entry that cannot be safely
/// reconstructed automatically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnrepairableBridgeConfig {
    pub(crate) path: PathBuf,
    pub(crate) read_error: String,
    pub(crate) refusal_reason: String,
    pub(crate) next: String,
}

/// Result of inspecting `.ord/git/config` strictly read-only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum BridgeConfigInspection {
    /// `.ord/git/config` does not exist (repository is not colocated).
    #[default]
    Absent,
    /// `.ord/git/config` is present and valid.
    Valid(BridgeConfig),
    /// `.ord/git/config` is a damaged regular file that can be deterministically
    /// reconstructed.
    Repairable(RepairableBridgeConfig),
    /// `.ord/git/config` is invalid and automatic reconstruction must be refused.
    Unrepairable(UnrepairableBridgeConfig),
}

/// Returns the canonical config string for an [`ObjectFormat`].
pub(crate) const fn format_name(format: ObjectFormat) -> &'static str {
    match format {
        ObjectFormat::Sha1 => "sha1",
        ObjectFormat::Sha256 => "sha256",
    }
}

/// Inspects `.ord/git/config` strictly read-only via [`colocate::read_config`]
/// and, when it is a damaged regular file, attempts to deterministically derive
/// the expected [`BridgeConfig`] from signed `git_sync` records and read-only
/// `.git` configuration.
pub(crate) fn inspect_bridge_config(repo: &Repo, idx: Option<&OpIndex>) -> BridgeConfigInspection {
    inspect_bridge_config_with_context(repo, idx, None)
}

/// Like [`inspect_bridge_config`], reusing and populating `bridge_ctx` when
/// `.ord/git/config` is absent or valid so downstream checks avoid re-reading it.
pub(crate) fn inspect_bridge_config_with_context(
    repo: &Repo,
    idx: Option<&OpIndex>,
    bridge_ctx: Option<&mut BridgeContext>,
) -> BridgeConfigInspection {
    let read_result = match bridge_ctx {
        Some(ctx) => ctx.bridge_config(repo),
        None => colocate::read_config(repo),
    };
    match read_result {
        Ok(None) => BridgeConfigInspection::Absent,
        Ok(Some(cfg)) => BridgeConfigInspection::Valid(cfg),
        Err(err) => classify_invalid_bridge_config(repo, idx, err),
    }
}

fn classify_invalid_bridge_config(
    repo: &Repo,
    idx: Option<&OpIndex>,
    err: CliError,
) -> BridgeConfigInspection {
    let path = colocate::config_path(repo);
    let display = err.to_string();
    let read_error = match &err {
        CliError::GitData(msg) => (*msg).to_owned(),
        _ => display.clone(),
    };

    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return BridgeConfigInspection::Absent;
        }
        Err(source) => {
            return BridgeConfigInspection::Unrepairable(UnrepairableBridgeConfig {
                path,
                read_error,
                refusal_reason: format!("cannot inspect .ord/git/config: {source}"),
                next: "inspect '.ord/git/config' permissions and filesystem status manually"
                    .to_owned(),
            });
        }
    };

    if meta.file_type().is_symlink() {
        return BridgeConfigInspection::Unrepairable(UnrepairableBridgeConfig {
            path,
            read_error,
            refusal_reason: ".ord/git/config is a symlink; refusing to overwrite a non-regular file"
                .to_owned(),
            next: "inspect '.ord/git/config' manually and replace the symlink with a regular file if intended"
                .to_owned(),
        });
    }
    if meta.is_dir() {
        return BridgeConfigInspection::Unrepairable(UnrepairableBridgeConfig {
            path,
            read_error,
            refusal_reason:
                ".ord/git/config is a directory; refusing to overwrite a non-regular file"
                    .to_owned(),
            next: "inspect '.ord/git/config' manually".to_owned(),
        });
    }
    if !colocate::is_colocated(repo) {
        return BridgeConfigInspection::Unrepairable(UnrepairableBridgeConfig {
            path,
            read_error,
            refusal_reason:
                ".ord/git/config is not a regular file; refusing to overwrite a non-regular file"
                    .to_owned(),
            next: "inspect '.ord/git/config' manually".to_owned(),
        });
    }

    if !matches!(err, CliError::GitData(_)) {
        return BridgeConfigInspection::Unrepairable(UnrepairableBridgeConfig {
            path,
            read_error: read_error.clone(),
            refusal_reason: format!("could not read .ord/git/config: {read_error}"),
            next: "inspect '.ord/git/config' permissions and filesystem status manually".to_owned(),
        });
    }

    let oplog_format = match derive_oplog_object_format(repo, idx) {
        Ok(fmt) => fmt,
        Err(refusal_reason) => {
            return BridgeConfigInspection::Unrepairable(UnrepairableBridgeConfig {
                path,
                read_error,
                refusal_reason,
                next: "run 'ord verify --repair --dry-run' or inspect the operation log and .ord/git/config manually"
                    .to_owned(),
            });
        }
    };

    let git_format = derive_git_object_format(repo);

    match (oplog_format, git_format) {
        (Some(o), Ok(g)) if o == g => BridgeConfigInspection::Repairable(RepairableBridgeConfig {
            path,
            reason: read_error,
            display,
            expected: BridgeConfig { object_format: o },
            source: BridgeConfigSource::OplogAndGit,
        }),
        (Some(o), Ok(g)) => BridgeConfigInspection::Unrepairable(UnrepairableBridgeConfig {
            path,
            read_error,
            refusal_reason: format!(
                "object_format mismatch: signed git_sync records report '{}' but .git configuration reports '{}'",
                format_name(o),
                format_name(g),
            ),
            next: "reconcile the .git repository object format with the signed operation log before reconstructing '.ord/git/config'"
                .to_owned(),
        }),
        (Some(o), Err(_)) => BridgeConfigInspection::Repairable(RepairableBridgeConfig {
            path,
            reason: read_error,
            display,
            expected: BridgeConfig { object_format: o },
            source: BridgeConfigSource::OplogOnly,
        }),
        (None, Ok(g)) => BridgeConfigInspection::Repairable(RepairableBridgeConfig {
            path,
            reason: read_error,
            display,
            expected: BridgeConfig { object_format: g },
            source: BridgeConfigSource::GitOnly,
        }),
        (None, Err(git_reason)) => {
            BridgeConfigInspection::Unrepairable(UnrepairableBridgeConfig {
                path,
                read_error,
                refusal_reason: format!(
                    "cannot determine object_format: no signed git_sync records exist and .git configuration is unavailable ({git_reason})"
                ),
                next: "ensure Git and the colocated .git directory are accessible, or restore '.ord/git/config' from a backup"
                    .to_owned(),
            })
        }
    }
}

fn derive_oplog_object_format(
    repo: &Repo,
    idx: Option<&OpIndex>,
) -> Result<Option<ObjectFormat>, String> {
    let owned_idx;
    let idx = match idx {
        Some(idx) => idx,
        None => {
            owned_idx = open_index_read_only(repo)
                .map_err(|err| format!("cannot inspect signed git_sync records: {err}"))?;
            &owned_idx
        }
    };

    let mut expected: Option<ObjectFormat> = None;
    for (_, sync_id) in idx.git_sync_entries() {
        let bytes = repo.store().get(sync_id).map_err(|err| {
            format!(
                "cannot read signed git_sync record {}: {err}",
                sync_id.render()
            )
        })?;
        let sync = GitSyncRecord::decode(&bytes).map_err(|err| {
            format!(
                "cannot decode signed git_sync record {}: {err}",
                sync_id.render()
            )
        })?;
        if let Some(prev) = expected
            && prev != sync.format
        {
            return Err(format!(
                "signed git_sync records disagree on object_format ('{}' vs '{}')",
                format_name(prev),
                format_name(sync.format),
            ));
        }
        expected = Some(sync.format);
    }
    Ok(expected)
}

fn derive_git_object_format(repo: &Repo) -> Result<ObjectFormat, String> {
    match config::find_and_read_read_only(repo) {
        Ok(FoundGitConfig::Ready(_, git_cfg)) => Ok(git_cfg.object_format),
        Ok(FoundGitConfig::Unavailable(unavail)) => Err(unavail.0.to_owned()),
        Err(err) => Err(err.to_string()),
    }
}

/// Backs up the damaged regular `.ord/git/config` file into `.ord/backups/`
/// before `ord doctor --fix` rewrites it atomically.
pub(crate) fn backup_bridge_config(repo: &Repo) -> Result<PathBuf, CliError> {
    let src = colocate::config_path(repo);
    let bytes = fs::read(&src).map_err(|source| CliError::io(src.as_path(), source))?;

    let backups_root = repo.dir().join("backups");
    fs::create_dir_all(&backups_root)
        .map_err(|source| CliError::io(backups_root.as_path(), source))?;

    let mut unix_ms = SystemClock.now();
    let mut attempts: u32 = 0;
    let backup_path = loop {
        let candidate = backups_root.join(format!("bridge-config-{unix_ms}.bak"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut file) => {
                file.write_all(&bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|source| CliError::io(candidate.as_path(), source))?;
                break candidate;
            }
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists && attempts < MAX_BACKUP_ATTEMPTS =>
            {
                unix_ms = unix_ms.saturating_add(1);
                attempts = attempts.saturating_add(1);
            }
            Err(source) => return Err(CliError::io(candidate.as_path(), source)),
        }
    };
    flush_dir(&backups_root)?;
    Ok(backup_path)
}
