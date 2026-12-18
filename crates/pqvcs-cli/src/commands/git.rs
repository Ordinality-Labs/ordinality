//! `ord git colocate` and `ord git sync` (M3 Requirement 4), and the
//! machine-readable `ord git mapping`.

use std::env;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::json::{self, Json};
use crate::keys::current_signer;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::CliError;

/// Commands for the colocated Git bridge.
#[derive(Debug, Subcommand)]
pub enum GitCommand {
    /// Set up colocation with Git.
    Colocate(ColocateArgs),
    /// Import from and export to colocated Git.
    Sync(SyncArgs),
    /// List every Git commit the Repository records, with its Revision.
    Mapping(MappingArgs),
}

/// Arguments of `ord git colocate`.
#[derive(Debug, Args)]
pub struct ColocateArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord git sync`.
#[derive(Debug, Args)]
pub struct SyncArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord git mapping`.
#[derive(Debug, Args)]
pub struct MappingArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Runs a Git bridge command.
pub fn git(command: &GitCommand) -> Result<(), CliError> {
    match command {
        GitCommand::Colocate(args) => colocate(args),
        GitCommand::Sync(args) => sync(args),
        GitCommand::Mapping(args) => mapping(args),
    }
}

/// Opens the repository with its writing lock and loads this command's signer.
fn open_write() -> Result<(Repo, OpIndex, crate::keys::Signer, KeyStore), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    let (idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    Ok((repo, idx, signer, key_store))
}

/// Prints `<Git_ID> <Revision>` per line, sorted, for every Git commit in the
/// replayed Mapping, including commits of older and undone exports and imports.
/// Reads under the shared lock, like `ord log`, and never reads `.git`.
fn mapping(args: &MappingArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Read)?;
    let idx = super::log::open_index(&repo)?;
    let mapping = crate::git::mapping::load(&repo, &idx)?;
    let mut entries: Vec<(String, String)> = mapping
        .commits()
        .map(|(git, revision)| (hex::encode(git.bytes()), revision.render()))
        .collect();
    entries.sort_unstable();
    if args.json {
        let entries = entries
            .into_iter()
            .map(|(git, revision)| {
                Json::Object(vec![
                    ("git", Json::text(git)),
                    ("revision", Json::text(revision)),
                ])
            })
            .collect();
        super::log::print(&json::success(
            "git mapping",
            Json::Object(vec![("entries", Json::Array(entries))]),
        ))
    } else {
        let mut lines = String::new();
        for (git, revision) in entries {
            lines.push_str(&format!("{git} {revision}\n"));
        }
        super::log::print(&lines)
    }
}

fn current_revision(repo: &Repo, idx: &OpIndex) -> Result<Option<String>, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(None);
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    Ok(Some(view.working_copy.render()))
}

fn colocate(args: &ColocateArgs) -> Result<(), CliError> {
    let (repo, mut idx, signer, key_store) = open_write()?;
    if crate::git::colocate::read_config(&repo)?.is_some() {
        if args.json {
            let revision = current_revision(&repo, &idx)?;
            let data = Json::Object(vec![
                ("already_colocated", Json::Bool(true)),
                ("colocated", Json::Bool(true)),
                ("operation_id", Json::Null),
                ("snapshot_operation_id", Json::Null),
                ("revision", revision.map_or(Json::Null, Json::text)),
                ("warnings", Json::Array(Vec::new())),
            ]);
            return super::save::write_stdout(&json::success("git colocate", data));
        }
        return super::save::write_stdout("already colocated with Git; nothing to do\n");
    }
    let ops_before = idx.ops().len();
    crate::git::colocate::colocate(&repo)?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    super::save::print_snapshot_warnings(&report);
    super::finish(&repo, &mut idx, &signer)?;
    if args.json {
        let recorded_op = if idx.ops().len() > ops_before {
            idx.ops().last().map(|op| op.op_id.render())
        } else {
            None
        };
        let revision = current_revision(&repo, &idx)?;
        let warnings = report
            .warnings
            .iter()
            .map(|warning| Json::text(warning.to_string()))
            .collect();
        let data = Json::Object(vec![
            ("already_colocated", Json::Bool(false)),
            ("colocated", Json::Bool(true)),
            ("operation_id", recorded_op.map_or(Json::Null, Json::text)),
            (
                "snapshot_operation_id",
                report
                    .op
                    .as_ref()
                    .map_or(Json::Null, |id| Json::text(id.render())),
            ),
            ("revision", revision.map_or(Json::Null, Json::text)),
            ("warnings", Json::Array(warnings)),
        ]);
        super::save::write_stdout(&json::success("git colocate", data))
    } else {
        super::save::write_stdout(
            "colocated with Git; use Git normally, or run 'ord git sync' for an explicit sync\n",
        )
    }
}

fn sync(args: &SyncArgs) -> Result<(), CliError> {
    let (repo, mut idx, signer, key_store) = open_write()?;
    let ops_before = idx.ops().len();
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    super::save::print_snapshot_warnings(&report);
    super::finish_sync(&repo, &mut idx, &signer)?;
    let colocated = crate::git::colocate::is_colocated(&repo);
    if args.json {
        let recorded_op = if idx.ops().len() > ops_before {
            idx.ops().last().map(|op| op.op_id.render())
        } else {
            None
        };
        let revision = current_revision(&repo, &idx)?;
        let warnings = report
            .warnings
            .iter()
            .map(|warning| Json::text(warning.to_string()))
            .collect();
        let data = Json::Object(vec![
            ("colocated", Json::Bool(colocated)),
            ("operation_id", recorded_op.map_or(Json::Null, Json::text)),
            (
                "snapshot_operation_id",
                report
                    .op
                    .as_ref()
                    .map_or(Json::Null, |id| Json::text(id.render())),
            ),
            ("revision", revision.map_or(Json::Null, Json::text)),
            ("warnings", Json::Array(warnings)),
        ]);
        super::save::write_stdout(&json::success("git sync", data))
    } else if colocated {
        super::save::write_stdout(
            "ran the Git bridge sync; continue with the next ord or Git command\n",
        )
    } else {
        super::save::write_stdout(
            "snapshotted the working copy; no colocated Git repository is configured, so the bridge did not run; run 'ord git colocate' to set it up\n",
        )
    }
}
