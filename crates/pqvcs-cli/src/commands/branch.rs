//! `ord branch {list, create, set, delete}` (alias `ord bookmark`): named
//! branches stored in `View.branches` and synced with colocated Git
//! `refs/heads/*`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::read_bounded;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::save::print_snapshot_warnings;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::refs::valid_ref_name;
use crate::json::{self, Json};
use crate::keys::current_signer;
use crate::repo::{flush_dir, LockMode, Repo};
use crate::revset;
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_git::bridge_context::DesiredHead;
use pqvcs_cli_git::git::drift::ref_for_branch;

const BRANCH_STATE_FILE: &str = "branch-state";
const MAX_BRANCH_STATE_BYTES: u64 = 256 * 1024;
const MAX_BRANCH_STATE_ENTRIES: usize = 2048;

/// Local advisory active-branch selection for a `View`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HeadSelection {
    /// Attached to the named branch (without `refs/heads/`).
    Attached(Vec<u8>),
    /// Explicitly detached (not attached to any branch).
    Detached,
}

impl HeadSelection {
    /// Converts this local selection into a colocated Git [`DesiredHead`].
    pub(crate) fn to_desired_head(&self) -> DesiredHead {
        match self {
            Self::Attached(name) => DesiredHead::Attached(ref_for_branch(name)),
            Self::Detached => DesiredHead::Detached,
        }
    }
}

/// Top-level arguments of `ord branch` (and `ord bookmark`).
#[derive(Debug, Args)]
pub(crate) struct BranchArgs {
    /// Branch subcommand (defaults to `list` when omitted).
    #[command(subcommand)]
    pub subcommand: Option<BranchCommand>,
}

/// Subcommands of `ord branch`.
#[derive(Debug, Subcommand)]
pub(crate) enum BranchCommand {
    /// List local branches in the current view.
    List(BranchListArgs),
    /// Create a new branch pointing to a saved revision.
    Create(BranchCreateArgs),
    /// Create or move a branch to point to a saved revision.
    Set(BranchSetArgs),
    /// Delete a branch from the current view.
    Delete(BranchDeleteArgs),
}

/// Arguments of `ord branch list`.
#[derive(Debug, Args)]
pub(crate) struct BranchListArgs {
    /// Emit machine-readable JSON (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord branch create`.
#[derive(Debug, Args)]
pub(crate) struct BranchCreateArgs {
    /// Branch name (must be a valid Git branch ref name under `refs/heads/*`).
    pub name: String,
    /// Target revision (defaults to `@-`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
}

/// Arguments of `ord branch set`.
#[derive(Debug, Args)]
pub(crate) struct BranchSetArgs {
    /// Branch name (must be a valid Git branch ref name under `refs/heads/*`).
    pub name: String,
    /// Target revision (defaults to `@-`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Allow moving an existing branch (accepted for compatibility; `set` moves by default).
    #[arg(short = 'f', long)]
    pub force: bool,
}

/// Arguments of `ord branch delete`.
#[derive(Debug, Args)]
pub(crate) struct BranchDeleteArgs {
    /// Name of the branch to delete.
    pub name: String,
}

/// Dispatches an `ord branch` invocation.
pub(crate) fn branch(args: &BranchArgs, ctx: &RunContext) -> Result<(), CliError> {
    match &args.subcommand {
        None => list(&BranchListArgs { json: false }, ctx),
        Some(BranchCommand::List(a)) => list(a, ctx),
        Some(BranchCommand::Create(a)) => create(a, ctx),
        Some(BranchCommand::Set(a)) => set(a, ctx),
        Some(BranchCommand::Delete(a)) => delete(a, ctx),
    }
}

fn branch_path_collides(a: &[u8], b: &[u8]) -> bool {
    (a.starts_with(b) && a.get(b.len()) == Some(&b'/'))
        || (b.starts_with(a) && b.get(a.len()) == Some(&b'/'))
}

pub(crate) fn find_branch_conflict<'a>(
    branches: &'a [(Vec<u8>, ObjectId)],
    candidate: &[u8],
) -> Option<&'a [u8]> {
    branches
        .iter()
        .find(|(existing, _)| branch_path_collides(existing.as_slice(), candidate))
        .map(|(existing, _)| existing.as_slice())
}

/// Validates a local branch name against Git ref naming rules under `refs/heads/*`.
pub(crate) fn validate_branch_name(name: &str) -> Result<(), CliError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.first() == Some(&b'-') || bytes == b"HEAD" {
        return Err(CliError::Branch(format!(
            "invalid branch name '{}'",
            escape(bytes)
        )));
    }
    let full_ref = [b"refs/heads/", bytes].concat();
    if !valid_ref_name(&full_ref) {
        return Err(CliError::Branch(format!(
            "invalid branch name '{}': must be a valid Git ref name",
            escape(bytes)
        )));
    }
    Ok(())
}

fn list(args: &BranchListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let current_view_id = idx.current_view().cloned();
    let view = match &current_view_id {
        Some(view_id) => Some(load_view(&repo, view_id)?),
        None => None,
    };
    let active = match (&view, &current_view_id) {
        (Some(v), Some(vid)) => active_branch_for_view(&repo, &idx, v, vid),
        _ => None,
    };

    if args.json {
        let mut items = Vec::new();
        if let Some(view) = &view {
            for (name, rev) in view.branches() {
                let change = load_change(&repo, rev)?;
                let is_current = active.as_deref() == Some(name.as_slice());
                items.push(Json::Object(vec![
                    ("name", Json::text(escape(name))),
                    ("revision", Json::text(format_object_id(rev))),
                    ("change_id", Json::text(change.id.render())),
                    ("current", Json::Bool(is_current)),
                ]));
            }
        }
        let body = json::success(
            "branch list",
            Json::Object(vec![("branches", Json::Array(items))]),
        );
        return write_stdout(&body);
    }

    let mut out = String::new();
    if let Some(view) = &view {
        for (name, rev) in view.branches() {
            let change = load_change(&repo, rev)?;
            let marker = if active.as_deref() == Some(name.as_slice()) {
                "* "
            } else {
                "  "
            };
            let _ = write!(
                out,
                "{marker}{}  {} {}",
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
    }
    write_stdout(&out)
}

fn create(args: &BranchCreateArgs, ctx: &RunContext) -> Result<(), CliError> {
    set_branch_impl(&args.name, args.revision.as_deref(), false, ctx)
}

fn set(args: &BranchSetArgs, ctx: &RunContext) -> Result<(), CliError> {
    set_branch_impl(&args.name, args.revision.as_deref(), true, ctx)
}

fn set_branch_impl(
    name: &str,
    revision: Option<&str>,
    allow_overwrite: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    validate_branch_name(name)?;

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "branch requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;

    let rev_expr = revision.unwrap_or("@-");
    let target = revset::resolve(&repo, &idx, rev_expr)?;
    if target == view.working_copy {
        return Err(CliError::Branch(
            "cannot point a branch to the working-copy change '@'; save it first or target a saved revision such as '@-'"
                .to_owned(),
        ));
    }

    let name_bytes = name.as_bytes();
    if let Some(conflict) = find_branch_conflict(view.branches(), name_bytes) {
        return Err(CliError::Branch(format!(
            "cannot create branch '{}': conflicts with existing branch '{}'; delete '{}' or choose a different name",
            escape(name_bytes),
            escape(conflict),
            escape(conflict),
        )));
    }
    let existed = view.branch(name_bytes).is_some();
    if existed && !allow_overwrite {
        return Err(CliError::Branch(format!(
            "branch '{}' already exists; use 'ord branch set {}' to move it",
            escape(name_bytes),
            escape(name_bytes),
        )));
    }

    let prev_selection = current_head_selection(&repo, &idx, &view, &view_id);

    let mut branches = view.branches().to_vec();
    branches.retain(|(existing, _)| existing.as_slice() != name_bytes);
    branches.push((name_bytes.to_vec(), target.clone()));
    let next_view = View::new_with_tags(view.working_copy.clone(), branches, view.tags().to_vec())?;
    let next_view_id = repo.store().put(&next_view.encode()?)?;

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::BRANCH,
        &next_view,
        &[],
        None,
    )?;

    if let Some(sel) = &prev_selection {
        let _ = record_head_selection(&repo, &next_view_id, sel);
    }

    let target_change = load_change(&repo, &target)?;
    let verb = if existed {
        "moved branch"
    } else {
        "created branch"
    };
    let text = format!(
        "{verb} {} -> {} {}\n",
        escape(name_bytes),
        prefix(&target_change.id.render(), CHANGE_PREFIX),
        hex_prefix(target.digest(), HEX_PREFIX),
    );
    write_stdout(&text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

fn delete(args: &BranchDeleteArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) =
        super::prepare_for_recovery(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "branch requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;

    let name_bytes = args.name.as_bytes();
    if view.branch(name_bytes).is_none() {
        return Err(CliError::Branch(format!(
            "branch '{}' does not exist",
            escape(name_bytes)
        )));
    }

    let prev_selection = current_head_selection(&repo, &idx, &view, &view_id);
    let deleting_active =
        matches!(&prev_selection, Some(HeadSelection::Attached(b)) if b.as_slice() == name_bytes);

    let mut branches = view.branches().to_vec();
    branches.retain(|(existing, _)| existing.as_slice() != name_bytes);
    let next_view = View::new_with_tags(view.working_copy.clone(), branches, view.tags().to_vec())?;
    let next_view_id = repo.store().put(&next_view.encode()?)?;

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::BRANCH,
        &next_view,
        &[],
        None,
    )?;

    if deleting_active {
        if let Some(prev) = &prev_selection {
            let _ = record_head_selection(&repo, &view_id, prev);
        }
        let _ = record_head_selection(&repo, &next_view_id, &HeadSelection::Detached);
        bridge.set_desired_head(DesiredHead::Detached);
    } else if let Some(sel) = &prev_selection {
        let _ = record_head_selection(&repo, &next_view_id, sel);
    }

    let text = format!("deleted branch {}\n", escape(name_bytes));
    write_stdout(&text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

/// Loads all saved `view_id -> HeadSelection` entries from `.ord/branch-state`.
fn load_branch_state(repo: &Repo) -> BTreeMap<String, HeadSelection> {
    let path = repo.dir().join(BRANCH_STATE_FILE);
    let Ok(pqvcs_kernel::regular_file::BoundedFile::Bytes(bytes)) =
        read_bounded(&path, MAX_BRANCH_STATE_BYTES)
    else {
        return BTreeMap::new();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return BTreeMap::new();
    };
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(view_key) = parts.next() else {
            continue;
        };
        let Some(kind) = parts.next() else {
            continue;
        };
        match kind {
            "attached" => {
                if let Some(hex_name) = parts.next() {
                    if let Ok(name) = hex::decode(hex_name) {
                        if !name.is_empty() {
                            map.insert(view_key.to_owned(), HeadSelection::Attached(name));
                        }
                    }
                }
            }
            "detached" => {
                map.insert(view_key.to_owned(), HeadSelection::Detached);
            }
            _ => {}
        }
    }
    map
}

/// Persists a `view_id -> HeadSelection` mapping in `.ord/branch-state`.
pub(crate) fn record_head_selection(
    repo: &Repo,
    view_id: &ObjectId,
    selection: &HeadSelection,
) -> Result<(), CliError> {
    let mut map = load_branch_state(repo);
    let key = view_id.render();
    map.insert(key, selection.clone());
    // Trim oldest entries lexicographically if the map ever grows huge.
    while map.len() > MAX_BRANCH_STATE_ENTRIES {
        if let Some(first_key) = map.keys().next().cloned() {
            map.remove(&first_key);
        } else {
            break;
        }
    }
    let mut out = String::new();
    for (view_key, sel) in &map {
        match sel {
            HeadSelection::Attached(name) => {
                let _ = writeln!(out, "{view_key} attached {}", hex::encode(name));
            }
            HeadSelection::Detached => {
                let _ = writeln!(out, "{view_key} detached");
            }
        }
    }
    let path = repo.dir().join(BRANCH_STATE_FILE);
    let temp = repo
        .dir()
        .join(format!("{BRANCH_STATE_FILE}.tmp-{}", std::process::id()));
    let write_res = fs::File::create(&temp).and_then(|mut file| {
        file.write_all(out.as_bytes())
            .and_then(|()| file.sync_all())
    });
    if let Err(source) = write_res {
        let _ = fs::remove_file(&temp);
        return Err(CliError::Io { path: temp, source });
    }
    if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &path) {
        let _ = fs::remove_file(&temp);
        return Err(CliError::Io { path, source });
    }
    flush_dir(repo.dir())
}

/// Looks up the recorded [`HeadSelection`] for a specific `view_id`.
pub(crate) fn lookup_head_selection(repo: &Repo, view_id: &ObjectId) -> Option<HeadSelection> {
    let map = load_branch_state(repo);
    map.get(&view_id.render()).cloned()
}

/// Resolves the current [`HeadSelection`] for `view_id`, combining `.ord/branch-state`
/// with the latest non-undone Git sync record (in colocated repos) and defaulting
/// to `main` when present.
pub(crate) fn current_head_selection(
    repo: &Repo,
    idx: &OpIndex,
    view: &View,
    view_id: &ObjectId,
) -> Option<HeadSelection> {
    let state_map = load_branch_state(repo);
    if let Some(sel) = state_map.get(&view_id.render()) {
        return Some(sel.clone());
    }
    // Walk backwards through non-undone operations to find the most recent
    // explicit head selection or Git sync head.
    let colocated = crate::git::colocate::is_colocated(repo);
    let mut sync_iter = idx.git_sync_entries().iter().rev().peekable();
    for op in idx.ops().iter().rev() {
        if op.undone {
            continue;
        }
        if let Some(sel) = state_map.get(&op.output_view.render()) {
            return Some(sel.clone());
        }
        if colocated && matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
            if let Some((_, sync_id)) = sync_iter.next() {
                if let Ok(bytes) = repo.store().get(sync_id) {
                    if let Ok(sync) = GitSyncRecord::decode(&bytes) {
                        match sync.head {
                            HeadState::Detached(_) => return Some(HeadSelection::Detached),
                            HeadState::Attached(head) | HeadState::Unborn(head) => {
                                if let Some(branch) = head.strip_prefix(b"refs/heads/") {
                                    if !branch.is_empty() {
                                        return Some(HeadSelection::Attached(branch.to_vec()));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if view.branch(b"main").is_some() {
        Some(HeadSelection::Attached(b"main".to_vec()))
    } else {
        None
    }
}

/// Returns the active branch name (without `refs/heads/`) for `view`, if attached
/// and present in `view.branches()`.
pub(crate) fn active_branch_for_view(
    repo: &Repo,
    idx: &OpIndex,
    view: &View,
    view_id: &ObjectId,
) -> Option<Vec<u8>> {
    match current_head_selection(repo, idx, view, view_id) {
        Some(HeadSelection::Attached(name)) if view.branch(&name).is_some() => Some(name),
        _ => None,
    }
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}

fn write_stdout(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<stdout>"),
            source,
        })
}
