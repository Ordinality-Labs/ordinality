//! `ord git colocate` and `ord git sync` (M3 Requirement 4), and the
//! machine-readable `ord git mapping`.

use std::fmt::Write as _;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::git::HeadState;
use pqvcs_keystore::KeyStore;

use super::RunContext;
use crate::display::escape;
use crate::git::import::ImportSummary;
use crate::git::sync::{ExportSummary, RefChangeKind};
use crate::json::{self, Json};
use crate::keys::LazySigner;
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
pub fn git(command: &GitCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        GitCommand::Colocate => colocate(ctx),
        GitCommand::Sync => sync(ctx),
        GitCommand::Mapping(args) => mapping(args, ctx),
    }
}

/// Opens the repository with its writing lock and locates the key store.
fn open_write(ctx: &RunContext) -> Result<(Repo, OpIndex, KeyStore), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let (idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    Ok((repo, idx, key_store))
}

/// Prints `<Git_ID> <Revision>` per line, sorted, for every Git commit in the
/// replayed Mapping, including commits of older and undone exports and imports.
/// Reads under the shared lock, like `ord log`, and never reads `.git`.
fn mapping(args: &MappingArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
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

fn colocate(ctx: &RunContext) -> Result<(), CliError> {
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if crate::git::colocate::read_config(&repo)?.is_some() {
        return super::save::write_stdout("already colocated with Git; nothing to do\n");
    }
    crate::git::colocate::colocate(&repo)?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    super::save::print_snapshot_warnings(&report);
    super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
    super::save::write_stdout(
        "colocated with Git; use Git normally, or run 'ord git sync' for an explicit sync\n",
    )
}

fn sync(ctx: &RunContext) -> Result<(), CliError> {
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let (report, import_summary, mut bridge) =
        super::prepare_sync(&repo, &mut idx, &signer, &key_store)?;
    super::save::print_snapshot_warnings(&report);
    let export_summary =
        super::finish_sync_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
    let output = format_sync_summary(&import_summary, &export_summary);
    super::save::write_stdout(&output)
}

fn commit_noun(count: usize) -> &'static str {
    if count == 1 {
        "commit"
    } else {
        "commits"
    }
}

fn format_sync_summary(import: &ImportSummary, export: &ExportSummary) -> String {
    let mut combined_import = import.clone();
    combined_import.extend(export.reimported.clone());

    if combined_import.is_empty()
        && export.commits == 0
        && export.updates.is_empty()
        && export.head.is_none()
        && export.warnings.is_empty()
    {
        return "Git sync: nothing changed.\n".to_owned();
    }

    let mut out = String::new();
    if combined_import.commits > 0 {
        let _ = writeln!(
            out,
            "Imported {} {} from Git.",
            combined_import.commits,
            commit_noun(combined_import.commits)
        );
    }
    if !combined_import.parked_refs.is_empty() {
        let _ = writeln!(out, "Parked refs:");
        for git_ref in &combined_import.parked_refs {
            let _ = writeln!(out, "  {}", escape(git_ref));
        }
    }
    if export.commits > 0 {
        let _ = writeln!(
            out,
            "Exported {} {} to Git.",
            export.commits,
            commit_noun(export.commits)
        );
    }
    if !export.updates.is_empty() {
        let _ = writeln!(out, "Updated refs:");
        for update in &export.updates {
            let action = match update.kind {
                RefChangeKind::Created => "created",
                RefChangeKind::Updated => "updated",
                RefChangeKind::Deleted => "deleted",
            };
            let _ = writeln!(out, "  {action} {}", escape(&update.name));
        }
    }
    if let Some(head) = &export.head {
        match head {
            HeadState::Attached(name) => {
                let _ = writeln!(out, "Updated HEAD: {}", escape(name));
            }
            HeadState::Detached(id) => {
                let _ = writeln!(out, "Updated HEAD: detached at {}", hex::encode(id.bytes()));
            }
            HeadState::Unborn(name) => {
                let _ = writeln!(out, "Updated HEAD: unborn {}", escape(name));
            }
        }
    }
    if !export.warnings.is_empty() {
        let _ = writeln!(out, "Warnings ({}):", export.warnings.len());
        for warning in &export.warnings {
            let _ = writeln!(out, "  {warning}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::sync::ExportRefChange;

    #[test]
    fn format_sync_summary_reports_nothing_changed_when_empty() {
        let out = format_sync_summary(&ImportSummary::default(), &ExportSummary::default());
        assert_eq!(out, "Git sync: nothing changed.\n");
    }

    #[test]
    fn format_sync_summary_reports_imports_exports_refs_head_and_warnings() {
        let import = ImportSummary {
            commits: 2,
            parked_refs: vec![b"refs/sor/parked/main/1".to_vec()],
        };
        let export = ExportSummary {
            commits: 1,
            updates: vec![
                ExportRefChange {
                    name: b"refs/heads/main".to_vec(),
                    kind: RefChangeKind::Updated,
                },
                ExportRefChange {
                    name: b"refs/heads/old".to_vec(),
                    kind: RefChangeKind::Deleted,
                },
            ],
            head: Some(HeadState::Attached(b"refs/heads/main".to_vec())),
            warnings: vec!["could not export parent".to_owned()],
            reimported: ImportSummary {
                commits: 1,
                parked_refs: Vec::new(),
            },
        };
        let out = format_sync_summary(&import, &export);
        assert_eq!(
            out,
            concat!(
                "Imported 3 commits from Git.\n",
                "Parked refs:\n",
                "  refs/sor/parked/main/1\n",
                "Exported 1 commit to Git.\n",
                "Updated refs:\n",
                "  updated refs/heads/main\n",
                "  deleted refs/heads/old\n",
                "Updated HEAD: refs/heads/main\n",
                "Warnings (1):\n",
                "  could not export parent\n",
            )
        );
    }
}
