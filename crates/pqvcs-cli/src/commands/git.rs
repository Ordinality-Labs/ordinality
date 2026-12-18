//! `ord git colocate` and `ord git sync` (M3 Requirement 4), and the
//! machine-readable `ord git mapping`.

use std::env;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::record::op_type;
use pqvcs_keystore::KeyStore;

use crate::git::sync::ExportOutcome;
use crate::git::BridgeContext;
use crate::json::{self, Json};
use crate::keys::current_signer;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::CliError;

/// Commands for the colocated Git bridge.
#[derive(Debug, Subcommand)]
pub enum GitCommand {
    /// Set up colocation with Git.
    Colocate,
    /// Import from and export to colocated Git.
    Sync,
    /// List every Git commit the Repository records, with its Revision.
    Mapping(MappingArgs),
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
        GitCommand::Colocate => colocate(),
        GitCommand::Sync => sync(),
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

fn colocate() -> Result<(), CliError> {
    let (repo, mut idx, signer, key_store) = open_write()?;
    if crate::git::colocate::read_config(&repo)?.is_some() {
        return super::save::write_stdout("already colocated with Git; nothing to do\n");
    }
    crate::git::colocate::colocate(&repo)?;
    let mut bridge = BridgeContext::best_effort();
    let report =
        super::prepare_with_bridge(&repo, &mut idx, &signer, &key_store, &[], &mut bridge)?;
    super::save::print_snapshot_warnings(&report);
    super::finish_with_bridge(&repo, &mut idx, &signer, &mut bridge)?;
    super::save::write_stdout(
        "colocated with Git; use Git normally, or run 'ord git sync' for an explicit sync\n",
    )
}

fn sync() -> Result<(), CliError> {
    let (repo, mut idx, signer, key_store) = open_write()?;
    let mut bridge = BridgeContext::strict();
    let ops_before = idx.ops().len();
    let report =
        super::prepare_with_bridge(&repo, &mut idx, &signer, &key_store, &[], &mut bridge)?;
    super::save::print_snapshot_warnings(&report);
    if !crate::git::colocate::is_colocated(&repo) {
        return super::save::write_stdout(
            "snapshotted the working copy; no colocated Git repository is configured, so the bridge did not run; run 'ord git colocate' to set it up\n",
        );
    }
    let synced_during_prepare = idx
        .ops()
        .iter()
        .skip(ops_before)
        .any(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT));
    match super::finish_sync(&repo, &mut idx, &signer, &mut bridge)? {
        ExportOutcome::Synced => super::save::write_stdout(
            "synced with Git; continue with the next ord or Git command\n",
        ),
        ExportOutcome::UpToDate if synced_during_prepare => super::save::write_stdout(
            "synced with Git; continue with the next ord or Git command\n",
        ),
        ExportOutcome::UpToDate => {
            super::save::write_stdout("Git bridge is already up to date; nothing to sync\n")
        }
        ExportOutcome::Deferred { operation } => super::save::write_stdout(&format!(
            "deferred Git ref updates while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'\n"
        )),
        ExportOutcome::Unavailable => Err(CliError::GitUnavailable("git unavailable")),
    }
}
