//! `ord bookmark <list|create|set|delete>`: manage named branches in `View.branches`.

use std::env;
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::display::escape;
use crate::error::CliError;
use crate::git::refs::valid_branch_name;
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;

use super::log::{hex_prefix, open_index, prefix};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::after_snapshot;

const CHANGE_PREFIX: usize = 8;
const HEX_PREFIX: usize = 12;

/// Subcommands of `ord bookmark`.
#[derive(Debug, Subcommand)]
pub enum BookmarkCommand {
    /// List bookmarks in the current view (read-only).
    List,
    /// Create a new bookmark pointing at a revision (default `@`).
    Create(BookmarkTargetArgs),
    /// Create or move a bookmark to point at a revision (default `@`).
    Set(BookmarkTargetArgs),
    /// Delete an existing bookmark.
    Delete(BookmarkDeleteArgs),
}

/// Arguments of `ord bookmark create` and `ord bookmark set`.
#[derive(Debug, Args)]
pub struct BookmarkTargetArgs {
    /// The bookmark name.
    pub name: String,
    /// The target revision (default `@`).
    #[arg(short = 'r', long = "revision")]
    pub revision: Option<String>,
}

/// Arguments of `ord bookmark delete`.
#[derive(Debug, Args)]
pub struct BookmarkDeleteArgs {
    /// The bookmark name to delete.
    pub name: String,
}

/// Runs an `ord bookmark` subcommand.
pub fn bookmark(command: &BookmarkCommand) -> Result<(), CliError> {
    match command {
        BookmarkCommand::List => list(),
        BookmarkCommand::Create(args) => create(args),
        BookmarkCommand::Set(args) => set(args),
        BookmarkCommand::Delete(args) => delete(args),
    }
}

/// Lists all bookmarks in the current View under `LockMode::Read`.
fn list() -> Result<(), CliError> {
    let cwd = current_dir()?;
    let repo = Repo::open(&cwd, LockMode::Read)?;
    let idx = open_index(&repo)?;
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "bookmark list needs the init operation first",
    ))?;
    let view = load_view(&repo, view_id)?;
    let mut out = String::new();
    for (name, rev) in view.branches() {
        let change = load_change(&repo, rev)?;
        let _ = write!(
            out,
            "{}: {} {}",
            escape(name),
            prefix(&change.id.render(), CHANGE_PREFIX),
            hex_prefix(rev.digest(), HEX_PREFIX),
        );
        if !change.description.is_empty() {
            out.push_str("  ");
            out.push_str(&escape(&change.description));
        }
        out.push('\n');
    }
    write_stdout(&out)
}

fn create(args: &BookmarkTargetArgs) -> Result<(), CliError> {
    mutate_target(args, false)
}

fn set(args: &BookmarkTargetArgs) -> Result<(), CliError> {
    mutate_target(args, true)
}

fn mutate_target(args: &BookmarkTargetArgs, allow_existing: bool) -> Result<(), CliError> {
    let cwd = current_dir()?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    validate_name(&args.name)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let (next_view, target_rev, target_change, existed) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "bookmark needs the init operation first",
            ))?;
        let view = load_view(&repo, &view_id)?;
        let name_bytes = args.name.as_bytes();
        let existed = view.branch(name_bytes).is_some();
        if existed && !allow_existing {
            return Err(CliError::BookmarkExists(args.name.clone()));
        }
        let target_rev = revset::resolve(&repo, &idx, args.revision.as_deref().unwrap_or("@"))?;
        let target_change = load_change(&repo, &target_rev)?;
        let mut branches = view.branches().to_vec();
        branches.retain(|(existing, _)| existing.as_slice() != name_bytes);
        branches.push((name_bytes.to_vec(), target_rev.clone()));
        let next_view = View::new(view.working_copy, branches)?;
        Ok((next_view, target_rev, target_change, existed))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::BOOKMARK,
        &next_view,
        &[],
        None,
    )?;
    let verb = if existed { "moved" } else { "created" };
    let text = format!(
        "{verb} bookmark {} -> {} {}\n",
        escape(args.name.as_bytes()),
        prefix(&target_change.id.render(), CHANGE_PREFIX),
        hex_prefix(target_rev.digest(), HEX_PREFIX),
    );
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn delete(args: &BookmarkDeleteArgs) -> Result<(), CliError> {
    let cwd = current_dir()?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let next_view = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "bookmark delete needs the init operation first",
            ))?;
        let view = load_view(&repo, &view_id)?;
        let name_bytes = args.name.as_bytes();
        if view.branch(name_bytes).is_none() {
            return Err(CliError::UnknownBookmark(args.name.clone()));
        }
        let mut branches = view.branches().to_vec();
        branches.retain(|(existing, _)| existing.as_slice() != name_bytes);
        Ok(View::new(view.working_copy, branches)?)
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::BOOKMARK,
        &next_view,
        &[],
        None,
    )?;
    let text = format!("deleted bookmark {}\n", escape(args.name.as_bytes()));
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn validate_name(name: &str) -> Result<(), CliError> {
    if !valid_branch_name(name.as_bytes()) {
        return Err(CliError::InvalidBookmarkName(name.to_owned()));
    }
    Ok(())
}

fn current_dir() -> Result<PathBuf, CliError> {
    env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_git_safe_branch_names() {
        for ok in [
            "main",
            "topic",
            "feature/auth",
            "release-1.0",
            "v1.2.3",
            "a/b/c",
        ] {
            assert!(validate_name(ok).is_ok(), "should accept {ok:?}");
        }
        for bad in [
            "",
            "@",
            "HEAD",
            "-leading-dash",
            "/leading-slash",
            "trailing-slash/",
            "double//slash",
            "dot..dot",
            "ref@{0}",
            "trailing.",
            ".leading-dot",
            "dir/.hidden",
            "topic.lock",
            "dir/topic.lock",
            "has space",
            "tilde~1",
            "caret^",
            "colon:name",
            "question?",
            "star*",
            "bracket[",
            "back\\slash",
            "ctrl\x07bell",
            "del\x7f",
        ] {
            assert!(
                matches!(validate_name(bad), Err(CliError::InvalidBookmarkName(_))),
                "should reject {bad:?}"
            );
        }
    }
}
