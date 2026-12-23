//! `ord workspace add`, `ord workspace list`, and `ord workspace forget`.
//!
//! Linked workspaces share a single object store, operation log, and
//! configuration under the primary repository's `.ord/` directory while
//! maintaining separate working-copy directories, `View` entries, `wc-state`
//! caches, `checkout-pending` markers, and per-workspace active-run locks.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::{Component, Path, PathBuf};

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::keys::{current_signer, ensure_key_store_outside_repo, Signer};
use crate::ops::{record, OpIndex};
use crate::repo::{
    flush_dir, validate_workspace_name, LockMode, Repo, WorkspacePointer, REPO_DIR, WORKSPACES_DIR,
    WORKSPACE_POINTER_FILE, WORKSPACE_ROOT_FILE,
};
use crate::revset;
use crate::wc;

const ROOT_FILE: &str = WORKSPACE_ROOT_FILE;

/// Subcommands of `ord workspace`.
#[derive(Debug, Subcommand)]
pub enum WorkspaceCommand {
    /// Create a linked workspace backed by this repository.
    Add(WorkspaceAddArgs),
    /// List workspaces tracked in this repository.
    List(WorkspaceListArgs),
    /// Stop tracking a linked workspace without deleting its files or history.
    Forget(WorkspaceForgetArgs),
}

/// Arguments of `ord workspace add`.
#[derive(Debug, Args)]
pub struct WorkspaceAddArgs {
    /// Directory where the new linked workspace will be created.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
    /// Workspace name (defaults to the target directory's final path component).
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Base revision for the new workspace (defaults to the current workspace's revision).
    #[arg(short = 'r', long, value_name = "REV")]
    pub revision: Option<String>,
}

/// Arguments of `ord workspace list`.
#[derive(Debug, Args)]
pub struct WorkspaceListArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord workspace forget`.
#[derive(Debug, Args)]
pub struct WorkspaceForgetArgs {
    /// Name of the linked workspace to forget.
    #[arg(value_name = "NAME")]
    pub name: String,
}

/// Metadata returned when a linked workspace is created.
#[derive(Debug, Clone)]
pub(crate) struct AddedWorkspace {
    pub(crate) name: String,
    pub(crate) root: PathBuf,
    pub(crate) revision: ObjectId,
    pub(crate) change_id: ChangeId,
}

/// Dispatches `ord workspace <subcommand>`.
pub fn workspace(command: &WorkspaceCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        WorkspaceCommand::Add(args) => add(args, ctx),
        WorkspaceCommand::List(args) => list(args, ctx),
        WorkspaceCommand::Forget(args) => forget(args, ctx),
    }
}

fn add(args: &WorkspaceAddArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;

    let target = ctx.resolve_external(&args.path);
    let added = add_workspace_internal(
        &repo,
        &mut idx,
        &signer,
        &target,
        args.name.as_deref(),
        args.revision.as_deref(),
    )?;
    super::finish(&repo, &mut idx, &signer)?;

    println!(
        "created workspace {} at {} (change {}, revision {})",
        added.name,
        escape(added.root.to_string_lossy().as_bytes()),
        super::log::hex_prefix(&added.change_id.0, super::log::CHANGE_PREFIX),
        super::log::hex_prefix(added.revision.digest(), super::log::HEX_PREFIX),
    );
    Ok(())
}

fn list(args: &WorkspaceListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "workspace list needs the init operation first",
    ))?;
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;

    let mut items = Vec::new();
    for (ws_bytes, rev_id) in view.workspaces() {
        let name = String::from_utf8_lossy(ws_bytes).into_owned();
        let current = name == repo.workspace();
        let change = Change::decode(&repo.store().get(rev_id)?).map_err(KernelError::from)?;
        let root = workspace_root_path(&repo, &name);
        let active_run = super::agent::active_run_in_workspace_name(&repo, &name)?;
        items.push((name, current, change.id, rev_id.clone(), root, active_run));
    }

    if args.json {
        let json_items = items
            .iter()
            .map(|(name, current, change_id, rev_id, root, active_run)| {
                Json::Object(vec![
                    ("name", Json::text(name.clone())),
                    ("current", Json::Bool(*current)),
                    ("change_id", Json::text(hex::encode(change_id.0))),
                    ("revision", Json::text(rev_id.render())),
                    (
                        "root",
                        root.as_ref().map_or(Json::Null, |p| {
                            Json::text(escape(p.to_string_lossy().as_bytes()))
                        }),
                    ),
                    (
                        "active_run",
                        active_run
                            .as_ref()
                            .map_or(Json::Null, |id| Json::text(id.clone())),
                    ),
                ])
            })
            .collect();
        return super::log::print(&json::success(
            "workspace list",
            Json::Object(vec![("workspaces", Json::Array(json_items))]),
        ));
    }

    let mut out = String::new();
    for (name, current, change_id, rev_id, root, active_run) in &items {
        let marker = if *current { "*" } else { " " };
        let change_prefix = super::log::hex_prefix(&change_id.0, super::log::CHANGE_PREFIX);
        let rev_prefix = super::log::hex_prefix(rev_id.digest(), super::log::HEX_PREFIX);
        let root_str = root.as_ref().map_or_else(
            || "(path unknown)".to_owned(),
            |p| escape(p.to_string_lossy().as_bytes()),
        );
        if let Some(run_id) = active_run {
            let run_prefix = super::log::prefix(run_id, super::log::RUN_PREFIX);
            let _ = writeln!(
                out,
                "{marker} {name:<16} {change_prefix}  {rev_prefix}  {root_str}  [agent {run_prefix}]"
            );
        } else {
            let _ = writeln!(
                out,
                "{marker} {name:<16} {change_prefix}  {rev_prefix}  {root_str}"
            );
        }
    }
    super::log::print(&out)
}

fn forget(args: &WorkspaceForgetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;

    forget_workspace_internal(&repo, &mut idx, &signer, &args.name)?;
    super::finish(&repo, &mut idx, &signer)?;

    println!("forgot workspace {}", args.name);
    Ok(())
}

/// Creates a linked workspace at `target_path`, materializes the base revision's
/// tree, and records a `WORKSPACE_ADD` operation.
///
/// Shared by `ord workspace add` and `ord agent --isolated`.
pub(crate) fn add_workspace_internal(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    target_path: &Path,
    explicit_name: Option<&str>,
    revision_arg: Option<&str>,
) -> Result<AddedWorkspace, CliError> {
    let name = match explicit_name {
        Some(n) => n.to_owned(),
        None => target_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                CliError::Workspace(
                    "could not derive workspace name from path; pass --name <NAME>".to_owned(),
                )
            })?
            .to_owned(),
    };
    validate_workspace_name(&name)?;
    if name == View::DEFAULT_WORKSPACE {
        return Err(CliError::Workspace(
            "cannot create a linked workspace named 'default'".to_owned(),
        ));
    }

    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "workspace add needs the init operation first",
    ))?;
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    if view.workspace(name.as_bytes()).is_some() {
        return Err(CliError::Workspace(format!(
            "workspace '{name}' already exists"
        )));
    }

    let (target_norm, existed) = validate_and_normalize_target(repo, target_path)?;

    let base_rev = match revision_arg {
        Some(spec) => revset::resolve(repo, idx, spec)?,
        None => view.working_copy(repo.workspace())?.clone(),
    };
    let base_change = Change::decode(&repo.store().get(&base_rev)?).map_err(KernelError::from)?;
    let empty_tree_id = repo.store().put(&Tree::empty().encode()?)?;

    let change_id = ChangeId::random()?;
    let new_change = Change {
        id: change_id,
        tree: base_change.tree.clone(),
        parents: vec![base_rev],
        predecessors: Vec::new(),
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let new_rev = repo.store().put(&new_change.encode()?)?;
    let new_view = view.with_workspace(name.as_bytes().to_vec(), new_rev.clone())?;

    let shared_dir_canon =
        fs::canonicalize(repo.dir()).unwrap_or_else(|_| repo.dir().to_path_buf());
    let pointer = WorkspacePointer {
        name: name.clone(),
        repo: shared_dir_canon,
    };
    let pointer_text = pointer.render()?;

    let ws_meta_dir = repo.workspace_dir(&name);
    let local_meta_dir = target_norm.join(REPO_DIR);

    let setup_result = (|| -> Result<(PathBuf, Repo), CliError> {
        if !existed {
            fs::create_dir_all(&target_norm).map_err(|e| io_err(&target_norm, e))?;
        }
        let target_canon = fs::canonicalize(&target_norm).map_err(|e| io_err(&target_norm, e))?;
        let local_meta = target_canon.join(REPO_DIR);
        if fs::symlink_metadata(&local_meta).is_ok() {
            return Err(CliError::Workspace(format!(
                "workspace metadata directory '{}' already exists",
                escape(local_meta.to_string_lossy().as_bytes())
            )));
        }
        fs::create_dir(&local_meta).map_err(|e| io_err(&local_meta, e))?;
        write_file_durable(
            &local_meta.join(WORKSPACE_POINTER_FILE),
            pointer_text.as_bytes(),
        )?;

        fs::create_dir_all(&ws_meta_dir).map_err(|e| io_err(&ws_meta_dir, e))?;
        let root_str = target_canon.to_str().ok_or_else(|| {
            CliError::Workspace(
                "workspace path must be valid UTF-8 for linked workspaces".to_owned(),
            )
        })?;
        write_file_durable(
            &ws_meta_dir.join(ROOT_FILE),
            format!("{root_str}\n").as_bytes(),
        )?;

        let ws_repo = repo.for_workspace(name.clone(), target_canon.clone(), local_meta);
        wc::checkout::begin(&ws_repo, &empty_tree_id, &base_change.tree)?;
        Ok((target_canon, ws_repo))
    })();

    let (target_canon, ws_repo) = match setup_result {
        Ok(res) => res,
        Err(err) => {
            let _ = fs::remove_dir_all(&ws_meta_dir);
            if existed {
                let _ = fs::remove_dir_all(&local_meta_dir);
            } else {
                let _ = fs::remove_dir_all(&target_norm);
            }
            return Err(err);
        }
    };

    record(
        repo,
        idx,
        signer,
        op_type::WORKSPACE_ADD,
        &new_view,
        std::slice::from_ref(&new_rev),
        None,
    )?;

    wc::checkout::checkout(&ws_repo, idx, signer, &empty_tree_id, &base_change.tree)?;

    Ok(AddedWorkspace {
        name,
        root: target_canon,
        revision: new_rev,
        change_id,
    })
}

/// Removes `name` from the repository's `View`, records `WORKSPACE_FORGET`,
/// removes `<shared_dir>/workspaces/<name>/`, and cleans up `<wt>/.ord/workspace`
/// (and empty `<wt>/.ord`) without deleting user files or recorded revisions.
///
/// Shared by `ord workspace forget` and `ord agent --isolated` cleanup.
pub(crate) fn forget_workspace_internal(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    name: &str,
) -> Result<Option<PathBuf>, CliError> {
    validate_workspace_name(name)?;
    if name == View::DEFAULT_WORKSPACE {
        return Err(CliError::Workspace(
            "cannot forget the 'default' workspace".to_owned(),
        ));
    }

    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "workspace forget needs the init operation first",
    ))?;
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    if view.workspace(name.as_bytes()).is_none() {
        return Err(CliError::Workspace(format!("unknown workspace '{name}'")));
    }

    if let Some(run_id) = super::agent::active_run_in_workspace_name(repo, name)? {
        return Err(CliError::WorkspaceAgentActive {
            workspace: name.to_owned(),
            run_id,
        });
    }

    let recorded_root = workspace_root_path(repo, name);
    let new_view = view.without_workspace(name.as_bytes())?;
    record(
        repo,
        idx,
        signer,
        op_type::WORKSPACE_FORGET,
        &new_view,
        &[],
        None,
    )?;

    if let Some(root) = &recorded_root {
        let local_meta = root.join(REPO_DIR);
        let pointer_path = local_meta.join(WORKSPACE_POINTER_FILE);
        if let Ok(meta) = fs::symlink_metadata(&pointer_path) {
            if meta.is_file() {
                let _ = fs::remove_file(&pointer_path);
            }
        }
        if let Ok(meta) = fs::symlink_metadata(&local_meta) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let _ = fs::remove_dir(&local_meta);
            }
        }
    }

    let ws_meta_dir = repo.workspace_dir(name);
    if fs::symlink_metadata(&ws_meta_dir).is_ok() {
        let _ = fs::remove_dir_all(&ws_meta_dir);
    }

    Ok(recorded_root)
}

/// Returns the recorded filesystem root for workspace `name`, if known.
pub(crate) fn workspace_root_path(repo: &Repo, name: &str) -> Option<PathBuf> {
    if name == View::DEFAULT_WORKSPACE {
        return Some(repo.primary_root().to_path_buf());
    }
    let root_file = repo.workspace_dir(name).join(ROOT_FILE);
    let text = fs::read_to_string(root_file).ok()?;
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

/// Validates that `target_path` is a safe, empty (or non-existent) location
/// outside all existing workspaces and repositories, and returns its normalized
/// absolute path along with whether the directory already existed.
fn validate_and_normalize_target(
    repo: &Repo,
    target_path: &Path,
) -> Result<(PathBuf, bool), CliError> {
    let abs = std::path::absolute(target_path).map_err(|e| io_err(target_path, e))?;

    let existed = match fs::symlink_metadata(&abs) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::Workspace(
                    "workspace path must not be a symlink".to_owned(),
                ));
            }
            if !meta.is_dir() {
                return Err(CliError::Workspace(
                    "workspace path already exists and is not a directory".to_owned(),
                ));
            }
            let mut entries = fs::read_dir(&abs).map_err(|e| io_err(&abs, e))?;
            if entries.next().is_some() {
                return Err(CliError::Workspace(
                    "workspace target directory must be empty".to_owned(),
                ));
            }
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(io_err(&abs, e)),
    };

    let normalized = normalize_nonexistent_path(&abs)?;

    // Reject if any ancestor of the target already contains a `.ord` entry.
    for ancestor in normalized.ancestors() {
        let candidate = ancestor.join(REPO_DIR);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => {
                return Err(CliError::Workspace(format!(
                    "workspace path '{}' cannot be inside an existing workspace or repository",
                    escape(normalized.to_string_lossy().as_bytes())
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&candidate, e)),
        }
    }

    // Reject overlap with any known workspace root (neither nested inside nor containing one).
    let mut existing_roots = Vec::new();
    existing_roots.push(
        fs::canonicalize(repo.primary_root()).unwrap_or_else(|_| repo.primary_root().to_path_buf()),
    );
    existing_roots
        .push(fs::canonicalize(repo.root()).unwrap_or_else(|_| repo.root().to_path_buf()));
    let workspaces_root = repo.dir().join(WORKSPACES_DIR);
    if let Ok(entries) = fs::read_dir(&workspaces_root) {
        for entry in entries.flatten() {
            let root_file = entry.path().join(ROOT_FILE);
            if let Ok(text) = fs::read_to_string(root_file) {
                let trimmed = text.trim_end_matches(['\r', '\n']);
                if !trimmed.is_empty() {
                    let p = PathBuf::from(trimmed);
                    existing_roots.push(fs::canonicalize(&p).unwrap_or(p));
                }
            }
        }
    }

    for existing in &existing_roots {
        if normalized.starts_with(existing) || existing.starts_with(&normalized) {
            return Err(CliError::Workspace(format!(
                "workspace path '{}' overlaps with existing workspace '{}'",
                escape(normalized.to_string_lossy().as_bytes()),
                escape(existing.to_string_lossy().as_bytes())
            )));
        }
    }

    Ok((normalized, existed))
}

/// Canonicalizes the deepest existing ancestor of `path` and appends the
/// remaining normal path components without following symlinks.
fn normalize_nonexistent_path(path: &Path) -> Result<PathBuf, CliError> {
    let mut tail = Vec::new();
    let mut current = path.to_path_buf();
    loop {
        match fs::symlink_metadata(&current) {
            Ok(_) => {
                let mut base = fs::canonicalize(&current).map_err(|e| io_err(&current, e))?;
                for comp in tail.into_iter().rev() {
                    base.push(comp);
                }
                return Ok(base);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some(name) = current.file_name() else {
                    return Err(CliError::Workspace(
                        "invalid workspace target path".to_owned(),
                    ));
                };
                if matches!(
                    Path::new(name).components().next(),
                    Some(Component::ParentDir | Component::CurDir)
                ) {
                    return Err(CliError::Workspace(
                        "invalid workspace target path".to_owned(),
                    ));
                }
                tail.push(name.to_os_string());
                if !current.pop() {
                    return Err(CliError::Workspace(
                        "invalid workspace target path".to_owned(),
                    ));
                }
            }
            Err(e) => return Err(io_err(&current, e)),
        }
    }
}

fn write_file_durable(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = File::create(path).map_err(|e| io_err(path, e))?;
    file.write_all(bytes).map_err(|e| io_err(path, e))?;
    file.sync_all().map_err(|e| io_err(path, e))?;
    if let Some(parent) = path.parent() {
        flush_dir(parent)?;
    }
    Ok(())
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}
