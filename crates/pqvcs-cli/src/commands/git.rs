//! `ord git colocate`, `ord git sync`, `ord git mapping`, and `ord git parked`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::display::{escape, shell_quote};
use crate::git::drift::{is_parked_branch, ref_for_branch};
use crate::json::{self, Json};
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::state::Entry;
use crate::wc::tree::{flatten, EmptyDirs};
use crate::CliError;

const REVISION_PREFIX_CHARS: usize = 12;
const CHANGE_PREFIX_CHARS: usize = 8;

/// Commands for the colocated Git bridge.
#[derive(Debug, Subcommand)]
pub enum GitCommand {
    /// Set up colocation with Git.
    Colocate,
    /// Import from and export to colocated Git.
    Sync,
    /// List every Git commit the Repository records, with its Revision.
    Mapping(MappingArgs),
    /// List, inspect, or drop parked branches created by Git drift.
    #[command(subcommand)]
    Parked(ParkedCommand),
}

/// Commands for parked branches created by colocated Git drift.
#[derive(Debug, Subcommand)]
pub enum ParkedCommand {
    /// List active parked branches.
    List(ParkedListArgs),
    /// Show details and changed paths for one parked branch.
    Show(ParkedBranchArgs),
    /// Drop a parked branch from the current view and delete its Git ref.
    Drop(ParkedBranchArgs),
}

/// Arguments of `ord git mapping`.
#[derive(Debug, Args)]
pub struct MappingArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord git parked list`.
#[derive(Debug, Args)]
pub struct ParkedListArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments identifying one parked branch.
#[derive(Debug, Args)]
pub struct ParkedBranchArgs {
    /// The parked branch name (for example `parked:main:1`).
    pub branch: String,
}

/// Runs a Git bridge command.
pub fn git(command: &GitCommand) -> Result<(), CliError> {
    match command {
        GitCommand::Colocate => colocate(),
        GitCommand::Sync => sync(),
        GitCommand::Mapping(args) => mapping(args),
        GitCommand::Parked(command) => parked(command),
    }
}

fn parked(command: &ParkedCommand) -> Result<(), CliError> {
    match command {
        ParkedCommand::List(args) => parked_list(args),
        ParkedCommand::Show(args) => parked_show(args),
        ParkedCommand::Drop(args) => parked_drop(args),
    }
}

/// Opens the repository with its shared lock and replays the Operation_Log
/// without modifying it or touching `.git`.
fn open_read() -> Result<(Repo, OpIndex), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Read)?;
    let idx = super::log::open_index(&repo)?;
    Ok((repo, idx))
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

fn load_object<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn current_view(repo: &Repo, idx: &OpIndex) -> Result<View, CliError> {
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "repository needs the init operation first",
    ))?;
    load_object(repo, view_id)
}

fn first_subject_line(description: &[u8]) -> String {
    let first = description
        .split(|&byte| byte == b'\n')
        .next()
        .unwrap_or(&[]);
    if first.is_empty() {
        "(no description)".to_owned()
    } else {
        escape(first)
    }
}

/// Lists active parked branches from the current View under `LockMode::Read`,
/// never touching `.git`.
fn parked_list(args: &ParkedListArgs) -> Result<(), CliError> {
    let (repo, idx) = open_read()?;
    let view = current_view(&repo, &idx)?;
    let mapping = crate::git::mapping::load(&repo, &idx)?;
    let mut entries = Vec::new();
    for (name, revision) in view
        .branches()
        .iter()
        .filter(|(name, _)| is_parked_branch(name))
    {
        let change: Change = load_object(&repo, revision)?;
        let git_ref = ref_for_branch(name);
        let git_commit = mapping
            .git_for_revision(revision)
            .map(|id| hex::encode(id.bytes()));
        let subject = first_subject_line(&change.description);
        entries.push((
            escape(name),
            change.id.render(),
            revision.render(),
            super::log::hex_prefix(revision.digest(), REVISION_PREFIX_CHARS),
            escape(&git_ref),
            git_commit,
            subject,
        ));
    }
    if args.json {
        let items = entries
            .into_iter()
            .map(
                |(branch, change_id, revision, _rev_prefix, git_ref, git_commit, subject)| {
                    Json::Object(vec![
                        ("branch", Json::text(branch)),
                        ("change_id", Json::text(change_id)),
                        ("revision", Json::text(revision)),
                        ("git_ref", Json::text(git_ref)),
                        ("git_commit", git_commit.map_or(Json::Null, Json::text)),
                        ("subject", Json::text(subject)),
                    ])
                },
            )
            .collect();
        super::log::print(&json::success(
            "git parked list",
            Json::Object(vec![("parked", Json::Array(items))]),
        ))
    } else if entries.is_empty() {
        super::log::print("no parked branches\n")
    } else {
        let mut out = String::new();
        for (branch, change_id, _revision, rev_prefix, git_ref, git_commit, subject) in entries {
            let cid = super::log::prefix(&change_id, CHANGE_PREFIX_CHARS);
            let commit_display = git_commit
                .as_deref()
                .map_or("none", |hex| super::log::prefix(hex, REVISION_PREFIX_CHARS));
            let _ = writeln!(out, "{branch}");
            let _ = writeln!(out, "  change: {cid}");
            let _ = writeln!(out, "  revision: {rev_prefix}");
            let _ = writeln!(out, "  git ref: {git_ref}");
            let _ = writeln!(out, "  git commit: {commit_display}");
            let _ = writeln!(out, "  subject: {subject}");
        }
        super::log::print(&out)
    }
}

/// Shows metadata and changed paths for one active parked branch under
/// `LockMode::Read`, never touching `.git`.
fn parked_show(args: &ParkedBranchArgs) -> Result<(), CliError> {
    if !is_parked_branch(args.branch.as_bytes()) {
        return Err(CliError::NotParkedBranch(args.branch.clone()));
    }
    let (repo, idx) = open_read()?;
    let view = current_view(&repo, &idx)?;
    let revision = view
        .branch(args.branch.as_bytes())
        .ok_or_else(|| CliError::UnknownParkedBranch(args.branch.clone()))?;
    let change: Change = load_object(&repo, revision)?;
    let mapping = crate::git::mapping::load(&repo, &idx)?;
    let git_ref = ref_for_branch(args.branch.as_bytes());
    let git_commit = mapping
        .git_for_revision(revision)
        .map(|id| hex::encode(id.bytes()));
    let changed = diff_against_parent(&repo, &change)?;

    let escaped_branch = escape(args.branch.as_bytes());
    let quoted_branch = shell_quote(&escaped_branch);
    let mut out = String::new();
    let _ = writeln!(out, "parked branch: {escaped_branch}");
    let _ = writeln!(out, "change: {}", change.id.render());
    let _ = writeln!(out, "revision: {}", revision.render());
    let _ = writeln!(out, "git ref: {}", escape(&git_ref));
    let _ = writeln!(
        out,
        "git commit: {}",
        git_commit.as_deref().unwrap_or("none")
    );
    let _ = writeln!(out, "subject: {}", first_subject_line(&change.description));
    if changed.is_empty() {
        let _ = writeln!(out, "changes: none");
    } else {
        let _ = writeln!(out, "changes:");
        for entry in changed {
            let _ = writeln!(out, "  {entry}");
        }
    }
    let _ = writeln!(out, "recover: ord restore --from {quoted_branch}");
    let _ = writeln!(out, "drop: ord git parked drop {quoted_branch}");
    super::log::print(&out)
}

fn diff_against_parent(repo: &Repo, change: &Change) -> Result<Vec<String>, CliError> {
    let current_tree: Tree = load_object(repo, &change.tree)?;
    let parent_tree = match change.parents.first() {
        Some(parent) => {
            let parent_change: Change = load_object(repo, parent)?;
            load_object(repo, &parent_change.tree)?
        }
        None => Tree::empty(),
    };
    let mut parent_entries: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    flatten(
        repo.store(),
        &parent_tree,
        &mut parent_entries,
        None,
        EmptyDirs::Omit,
    )?;
    let mut current_entries: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    flatten(
        repo.store(),
        &current_tree,
        &mut current_entries,
        None,
        EmptyDirs::Omit,
    )?;
    let paths: BTreeSet<Vec<u8>> = parent_entries
        .keys()
        .chain(current_entries.keys())
        .cloned()
        .collect();
    let mut lines = Vec::new();
    for path in paths {
        let shown = escape(&path);
        match (parent_entries.get(&path), current_entries.get(&path)) {
            (None, Some(_)) => lines.push(format!("added {shown}")),
            (Some(_), None) => lines.push(format!("deleted {shown}")),
            (Some(old), Some(new)) if old.kind != new.kind => {
                lines.push(format!("kind changed {shown}"));
            }
            (Some(old), Some(new)) if old != new => lines.push(format!("modified {shown}")),
            _ => {}
        }
    }
    Ok(lines)
}

/// Drops one active parked branch from the current View via a signed
/// `PARKED_DROP` operation and exports the deletion to colocated `.git`.
fn parked_drop(args: &ParkedBranchArgs) -> Result<(), CliError> {
    if !is_parked_branch(args.branch.as_bytes()) {
        return Err(CliError::NotParkedBranch(args.branch.clone()));
    }
    let (repo, mut idx, signer, key_store) = open_write()?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    super::save::print_snapshot_warnings(&report);

    let view = current_view(&repo, &idx)?;
    if view.branch(args.branch.as_bytes()).is_none() {
        return Err(CliError::UnknownParkedBranch(args.branch.clone()));
    }
    let remaining: Vec<(Vec<u8>, ObjectId)> = view
        .branches()
        .iter()
        .filter(|(name, _)| name.as_slice() != args.branch.as_bytes())
        .cloned()
        .collect();
    let next_view = View::new(view.working_copy.clone(), remaining)?;
    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::PARKED_DROP,
        &next_view,
        &[],
        None,
    )?;
    super::finish(&repo, &mut idx, &signer).map_err(|source| CliError::RecordedThenFailed {
        op: super::log::hex_prefix(op.digest(), REVISION_PREFIX_CHARS),
        source: Box::new(source),
    })?;
    super::save::write_stdout(&format!(
        "dropped parked branch {} (run 'ord undo' to restore it)\n",
        escape(args.branch.as_bytes())
    ))
}

/// Prints `<Git_ID> <Revision>` per line, sorted, for every Git commit in the
/// replayed Mapping, including commits of older and undone exports and imports.
/// Reads under the shared lock, like `ord log`, and never reads `.git`.
fn mapping(args: &MappingArgs) -> Result<(), CliError> {
    let (repo, idx) = open_read()?;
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
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    super::save::print_snapshot_warnings(&report);
    super::finish(&repo, &mut idx, &signer)?;
    super::save::write_stdout(
        "colocated with Git; use Git normally, or run 'ord git sync' for an explicit sync\n",
    )
}

fn sync() -> Result<(), CliError> {
    let (repo, mut idx, signer, key_store) = open_write()?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    super::save::print_snapshot_warnings(&report);
    super::finish_sync(&repo, &mut idx, &signer)?;
    if crate::git::colocate::is_colocated(&repo) {
        super::save::write_stdout(
            "ran the Git bridge sync; continue with the next ord or Git command\n",
        )
    } else {
        super::save::write_stdout(
            "snapshotted the working copy; no colocated Git repository is configured, so the bridge did not run; run 'ord git colocate' to set it up\n",
        )
    }
}
