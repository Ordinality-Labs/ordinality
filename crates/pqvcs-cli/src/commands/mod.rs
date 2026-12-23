//! One module per command (design.md, "CLI: commands"). Each command's
//! arguments are defined next to it, so `main.rs` only dispatches.

pub mod agent;
pub mod config;
pub(crate) mod dry_run;
pub mod duplicate;
pub(crate) mod editor;
pub mod file;
pub(crate) mod file_diff;
pub(crate) mod file_search;
pub mod gc;
pub mod git;
pub mod hosted;
pub mod init;
pub(crate) mod integrate;
pub mod key;
pub mod log;
pub(crate) mod log_graph;
pub mod merge;
pub(crate) mod mergetool;
pub mod proof_create;
pub(crate) mod proof_output;
pub mod proof_protect;
pub mod proof_show;
pub mod proof_verify;
pub mod provenance;
pub mod rebase;
pub mod redo;
pub mod rehearse;
pub mod resolve;
pub mod restore;
pub mod save;
pub mod status;
pub mod tag;
pub(crate) mod tree_path;
pub mod undo;
pub mod undo_run;
pub mod verify;
pub(crate) mod verify_output;
pub mod version;
pub mod who;

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::error::CliError;
use crate::git::binary::Git;
use crate::git::config::GitConfig;
use crate::git::import::ImportSummary;
use crate::git::mapping::{self, Mapping};
use crate::git::refs::GitState;
use crate::git::sync::ExportSummary;
use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::term::Presentation;
use crate::wc;
use crate::wc::scan::SnapshotReport;
use crate::wc::state::WcState;

/// Explicit directory context for running an `ord` command without mutating the
/// process working directory (`std::env::set_current_dir`).
///
/// - Default (neither `-C` nor `-R`): `repo_dir` and `external_dir` both equal
///   the caller's current directory; child commands inherit the caller's cwd.
/// - `-C <path>` (repeatable, Git-style): resolves each path relative to the
///   previous directory, validates that each step is an existing directory, and
///   uses that directory for repository discovery, repository-relative paths,
///   external paths, and `ord agent` child working directory.
/// - `-R` / `--repository <path>` (Jujutsu-style): validates and uses the
///   target directory for repository discovery and repository-relative paths,
///   while preserving the caller's current directory for external paths (such
///   as proof bundle outputs and `PQVCS_KEY_DIR`) and `ord agent` child
///   working directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunContext {
    repo_dir: PathBuf,
    external_dir: PathBuf,
    child_dir: Option<PathBuf>,
    presentation: Presentation,
}

impl RunContext {
    /// Builds a context from the process's current working directory with no
    /// `-C` or `-R` overrides.
    pub fn current() -> Result<Self, CliError> {
        Self::resolve(&[], None)
    }

    /// Resolves a context from global `-C` directories and/or `-R`/`--repository`
    /// without calling `std::env::set_current_dir`.
    pub fn resolve(directories: &[PathBuf], repository: Option<&Path>) -> Result<Self, CliError> {
        let caller_cwd = std::env::current_dir().map_err(|source| CliError::Io {
            path: PathBuf::from("<current directory>"),
            source,
        })?;
        Self::resolve_from(&caller_cwd, directories, repository)
    }

    /// Resolves a context starting from an explicit caller working directory.
    pub fn resolve_from(
        caller_cwd: &Path,
        directories: &[PathBuf],
        repository: Option<&Path>,
    ) -> Result<Self, CliError> {
        if !directories.is_empty() && repository.is_some() {
            return Err(KernelError::InvalidParams(
                "-C and -R/--repository cannot be used together",
            )
            .into());
        }
        let caller_abs = std::path::absolute(caller_cwd).map_err(|source| CliError::Io {
            path: caller_cwd.to_path_buf(),
            source,
        })?;
        if !directories.is_empty() {
            let mut effective = caller_abs;
            for dir in directories {
                effective = if dir.is_absolute() {
                    dir.clone()
                } else {
                    effective.join(dir)
                };
                ensure_existing_dir(&effective)?;
            }
            let effective = std::path::absolute(&effective).map_err(|source| CliError::Io {
                path: effective,
                source,
            })?;
            return Ok(Self {
                repo_dir: effective.clone(),
                external_dir: effective.clone(),
                child_dir: Some(effective),
                presentation: Presentation::plain(),
            });
        }
        if let Some(repo_path) = repository {
            let candidate = if repo_path.is_absolute() {
                repo_path.to_path_buf()
            } else {
                caller_abs.join(repo_path)
            };
            ensure_existing_dir(&candidate)?;
            let repo_dir = std::path::absolute(&candidate).map_err(|source| CliError::Io {
                path: candidate,
                source,
            })?;
            return Ok(Self {
                repo_dir,
                external_dir: caller_abs,
                child_dir: None,
                presentation: Presentation::plain(),
            });
        }
        Ok(Self {
            repo_dir: caller_abs.clone(),
            external_dir: caller_abs,
            child_dir: None,
            presentation: Presentation::plain(),
        })
    }

    /// Directory passed to [`Repo::open`] for repository discovery.
    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    /// Effective working directory for resolving repository-relative paths.
    pub fn work_dir(&self) -> &Path {
        &self.repo_dir
    }

    /// Base directory for resolving external file paths (caller cwd under
    /// default and `-R`; effective `-C` directory under `-C`).
    pub fn external_dir(&self) -> &Path {
        &self.external_dir
    }

    /// Working directory override for `ord agent` child commands (`Some` under
    /// `-C`, `None` otherwise so the child inherits the caller's cwd).
    pub fn child_dir(&self) -> Option<&Path> {
        self.child_dir.as_deref()
    }

    /// Resolves an external path against [`Self::external_dir`] when relative.
    pub fn resolve_external(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.external_dir.join(path)
        }
    }

    /// Attaches resolved terminal presentation settings to this run context.
    pub const fn with_presentation(mut self, presentation: Presentation) -> Self {
        self.presentation = presentation;
        self
    }

    /// Resolved terminal presentation settings (color, pager, and timestamp format).
    pub const fn presentation(&self) -> Presentation {
        self.presentation
    }
}

fn ensure_existing_dir(path: &Path) -> Result<(), CliError> {
    let metadata = fs::metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::NotADirectory,
                "target path is not a directory",
            ),
        });
    }
    Ok(())
}

/// Replays the operation log without modifying it, for commands holding
/// `LockMode::Read`. A missing or unreadable log is an error, and a torn tail
/// is left in place for the next writing command to recover, with a warning on
/// stderr.
pub(crate) fn open_index_read_only(repo: &Repo) -> Result<OpIndex, CliError> {
    let (idx, report) = OpIndex::open_read_only(repo)?;
    if report.unrecovered_tail_bytes > 0 {
        eprintln!(
            "ord: warning: the operation log ends in {} bytes of an unfinished operation, not shown; \
             the next command that writes moves them to a sidecar",
            report.unrecovered_tail_bytes
        );
    }
    Ok(idx)
}

/// Opens the operation log under `LockMode::Write`, recovering any torn tail
/// into a sidecar file and printing a warning on stderr when recovery
/// occurred.
pub(crate) fn open_index_write(repo: &Repo) -> Result<OpIndex, CliError> {
    let (idx, report) = OpIndex::open(repo)?;
    if report.discarded_tail_bytes > 0 {
        eprintln!(
            "ord: warning: discarded {} bytes of an unacknowledged operation log tail into a sidecar file",
            report.discarded_tail_bytes
        );
    }
    Ok(idx)
}

/// Cached per-invocation Git bridge and working-copy state shared across
/// [`prepare`], command rendering, and [`finish`] so routine colocated
/// commands avoid repeating Git discovery, config reads, ref scans, mapping
/// replays, working-copy state loads, and bridge-mark loads.
#[derive(Debug, Default)]
pub struct BridgeContext {
    mapping: Option<(usize, Option<ObjectId>, Mapping)>,
    git: Option<Git>,
    config: Option<GitConfig>,
    git_state: Option<GitState>,
    wc_state: Option<WcState>,
    bridge_marked: Option<BTreeSet<Vec<u8>>>,
}

impl BridgeContext {
    /// Stores a [`Mapping`] keyed by the current `idx.git_syncs()` snapshot.
    pub fn set_mapping(&mut self, idx: &OpIndex, mapping: Mapping) {
        let syncs = idx.git_syncs();
        self.mapping = Some((syncs.len(), syncs.last().cloned(), mapping));
    }

    /// Returns the cached [`Mapping`] if `idx.git_syncs()` has not changed
    /// since it was cached.
    pub fn mapping(&self, idx: &OpIndex) -> Option<&Mapping> {
        let (count, last, mapping) = self.mapping.as_ref()?;
        let syncs = idx.git_syncs();
        (*count == syncs.len() && last.as_ref() == syncs.last()).then_some(mapping)
    }

    /// Takes the cached [`Mapping`] if `idx.git_syncs()` has not changed,
    /// clearing any stale entry.
    pub fn take_mapping(&mut self, idx: &OpIndex) -> Option<Mapping> {
        let fresh = self.mapping(idx).is_some();
        if fresh {
            self.mapping.take().map(|(_, _, mapping)| mapping)
        } else {
            self.mapping = None;
            None
        }
    }

    /// Returns the cached [`Git`] handle, if any.
    pub fn git(&self) -> Option<&Git> {
        self.git.as_ref()
    }

    /// Takes the cached [`Git`] handle, if any.
    pub fn take_git(&mut self) -> Option<Git> {
        self.git.take()
    }

    /// Stores a [`Git`] handle for reuse in this command.
    pub fn set_git(&mut self, git: Git) {
        self.git = Some(git);
    }

    /// Returns the cached [`GitConfig`], if any.
    pub fn config(&self) -> Option<&GitConfig> {
        self.config.as_ref()
    }

    /// Takes the cached [`GitConfig`], if any.
    pub fn take_config(&mut self) -> Option<GitConfig> {
        self.config.take()
    }

    /// Stores a [`GitConfig`] for reuse in this command.
    pub fn set_config(&mut self, config: GitConfig) {
        self.config = Some(config);
    }

    /// Returns the cached [`GitState`], if any.
    pub fn git_state(&self) -> Option<&GitState> {
        self.git_state.as_ref()
    }

    /// Takes the cached [`GitState`], if any.
    pub fn take_git_state(&mut self) -> Option<GitState> {
        self.git_state.take()
    }

    /// Stores a [`GitState`] for reuse in this command.
    pub fn set_git_state(&mut self, state: GitState) {
        self.git_state = Some(state);
    }

    /// Returns the cached [`WcState`], if any.
    pub fn wc_state(&self) -> Option<&WcState> {
        self.wc_state.as_ref()
    }

    /// Takes the cached [`WcState`], if any.
    pub fn take_wc_state(&mut self) -> Option<WcState> {
        self.wc_state.take()
    }

    /// Stores a [`WcState`] for reuse in this command.
    pub fn set_wc_state(&mut self, state: WcState) {
        self.wc_state = Some(state);
    }

    /// Returns the cached bridge-marked paths, if any.
    pub fn bridge_marked(&self) -> Option<&BTreeSet<Vec<u8>>> {
        self.bridge_marked.as_ref()
    }

    /// Stores bridge-marked paths for reuse in this command.
    pub fn set_bridge_marked(&mut self, marked: BTreeSet<Vec<u8>>) {
        self.bridge_marked = Some(marked);
    }

    /// Clears the cached [`Mapping`].
    pub fn invalidate_mapping(&mut self) {
        self.mapping = None;
    }

    /// Clears the cached [`GitState`].
    pub fn invalidate_git_state(&mut self) {
        self.git_state = None;
    }

    /// Clears the cached [`WcState`].
    pub fn invalidate_wc_state(&mut self) {
        self.wc_state = None;
    }

    /// Clears state that a Git export mutates (`Mapping`, `GitState`, and
    /// `bridge_marked`).
    pub fn invalidate_after_export(&mut self) {
        self.mapping = None;
        self.git_state = None;
        self.bridge_marked = None;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExportResumePolicy {
    Strict,
    AllowRecoverySupersede,
}

/// Pre-snapshot recovery and colocated Git import run before scanning the
/// working copy (M3 design.md, "Architecture"): verify the key store is
/// outside the repository, retry Pending_Paths, resume a pending Checkout,
/// resume a colocated Git export, close dead Agent_Runs (signed by the
/// Device_Key from `key_store`), and import from colocated Git.
pub fn prepare_before_snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    key_store: &KeyStore,
) -> Result<BridgeContext, CliError> {
    prepare_before_snapshot_with_policy(repo, idx, signer, key_store, ExportResumePolicy::Strict)
        .map(|(_, ctx)| ctx)
}

fn prepare_before_snapshot_with_policy(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    key_store: &KeyStore,
    resume_policy: ExportResumePolicy,
) -> Result<(ImportSummary, BridgeContext), CliError> {
    crate::keys::ensure_key_store_outside_repo(repo.root(), key_store)?;
    let (_, mut cached_state) = wc::checkout::retry_pending_with_state(repo, idx, signer)?;
    if wc::checkout::resume_report(repo, idx, signer)?.is_some() {
        cached_state = None;
    }
    let colocated = has_colocated_git(repo);
    if colocated {
        let ops_before = idx.ops().len();
        match resume_policy {
            ExportResumePolicy::Strict => crate::git::sync::resume_export(repo, idx, signer)?,
            ExportResumePolicy::AllowRecoverySupersede => {
                crate::git::sync::resume_export_for_recovery(repo, idx, signer)?;
            }
        }
        if idx.ops().len() != ops_before {
            cached_state = None;
        }
    }
    let ops_before = idx.ops().len();
    agent::close_dead_runs(repo, idx, key_store, signer)?;
    if idx.ops().len() != ops_before {
        cached_state = None;
    }
    let mut ctx = BridgeContext::default();
    if let Some(state) = cached_state {
        ctx.set_wc_state(state);
    }
    let summary = if colocated {
        let ops_before = idx.ops().len();
        let summary =
            crate::git::sync::import_before_snapshot_with_context(repo, idx, signer, &mut ctx)?;
        if idx.ops().len() != ops_before || !summary.is_empty() {
            ctx.invalidate_wc_state();
        }
        summary
    } else {
        ImportSummary::default()
    };
    Ok((summary, ctx))
}

/// What every writing command does before its own work, in this order
/// (M3 design.md, "Architecture"): retry Pending_Paths, resume a pending
/// Checkout, resume a colocated Git export, close dead Agent_Runs (signed by
/// the Device_Key from `key_store`), import from colocated Git, then Snapshot.
/// `include` is `ord save --include`'s paths, relative to the root and
/// `/`-separated, and empty for every other command.
pub fn prepare(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    key_store: &KeyStore,
    include: &[Vec<u8>],
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    let mut ctx = prepare_before_snapshot(repo, idx, signer, key_store)?;
    let report = wc::scan::snapshot_with_context(repo, idx, signer, include, &mut ctx)?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], but allows recovery commands
/// (`ord undo`, `ord tag delete`) to proceed when a pending Git export is
/// blocked by an unexportable reference conflict so their replacement export
/// can supersede it.
pub(crate) fn prepare_for_recovery(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    key_store: &KeyStore,
    include: &[Vec<u8>],
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    let (_, mut ctx) = prepare_before_snapshot_with_policy(
        repo,
        idx,
        signer,
        key_store,
        ExportResumePolicy::AllowRecoverySupersede,
    )?;
    let report = wc::scan::snapshot_with_context(repo, idx, signer, include, &mut ctx)?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], returning the Git import
/// summary for `ord git sync`.
pub(crate) fn prepare_sync(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    key_store: &KeyStore,
) -> Result<(SnapshotReport, ImportSummary, BridgeContext), CliError> {
    let (import_summary, mut ctx) = prepare_before_snapshot_with_policy(
        repo,
        idx,
        signer,
        key_store,
        ExportResumePolicy::Strict,
    )?;
    let snapshot = wc::scan::snapshot_with_context(repo, idx, signer, &[], &mut ctx)?;
    Ok((snapshot, import_summary, ctx))
}

/// Whether the Bridge runs for this Repository (Requirement 4.8).
fn has_colocated_git(repo: &Repo) -> bool {
    crate::git::colocate::is_colocated(repo)
}

fn load_object<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

/// Whether any Revision reachable from the View, apart from the working-copy
/// change itself, has no mapped Git commit. Mapped revisions end the walk,
/// matching export's ancestry search.
fn mapping_lacks_exportable_revision(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    view: &View,
) -> Result<bool, CliError> {
    let working: Change = load_object(repo, &view.working_copy)?;
    let mut work: Vec<ObjectId> = working.parents.clone();
    work.extend(view.branches().iter().map(|(_, revision)| revision.clone()));
    work.extend(view.tags().iter().map(|(_, revision)| revision.clone()));
    let mut seen = HashSet::new();
    while let Some(revision) = work.pop() {
        if !seen.insert(revision.clone()) {
            continue;
        }
        if idx
            .creator(&revision)
            .is_some_and(|operation| operation.undone)
        {
            continue;
        }
        if mapping.git_for_revision(&revision).is_some() {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

/// Whether this successful writing command needs a Git export: the first
/// sync, a View different from the last Git sync boundary, or an Exportable
/// Revision missing from the mapping.
fn export_needed(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    ctx: Option<&BridgeContext>,
) -> Result<bool, CliError> {
    if mapping.sync_point().is_none() || crate::git::sync::has_pending_export(repo) {
        return Ok(true);
    }
    let current_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git export needs a current view",
    ))?;
    let changed_since_import = idx
        .ops()
        .iter()
        .rev()
        .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .is_none_or(|op| op.output_view != *current_id);
    if changed_since_import {
        return Ok(true);
    }
    let wc_state = ctx.and_then(BridgeContext::wc_state);
    let bridge_marked = ctx.and_then(BridgeContext::bridge_marked);
    if crate::git::sync::marks_need_update_with_cache(repo, wc_state, bridge_marked)? {
        return Ok(true);
    }
    let view: View = load_object(repo, current_id)?;
    mapping_lacks_exportable_revision(repo, idx, mapping, &view)
}

/// Completes a successful writing command while its repository lock is held:
/// export to colocated Git when the View, skip-worktree marks, or exportable
/// revision set requires it. Read-only commands never call this hook.
pub fn finish(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Result<(), CliError> {
    finish_with_context(repo, idx, signer, None)
}

/// Same as [`finish`], reusing cached [`Mapping`], [`WcState`], and
/// `bridge_marked` state from `ctx` when still valid.
pub(crate) fn finish_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    mut ctx: Option<&mut BridgeContext>,
) -> Result<(), CliError> {
    if !has_colocated_git(repo) {
        return Ok(());
    }
    let cached_mapping = ctx.as_deref_mut().and_then(|c| c.take_mapping(idx));
    let mapping = match cached_mapping {
        Some(mapping) => mapping,
        None => mapping::load(repo, idx)?,
    };
    if export_needed(repo, idx, &mapping, ctx.as_deref())? {
        let observed = ctx.as_deref_mut().and_then(BridgeContext::take_git_state);
        crate::git::sync::export_with_observed(repo, idx, signer, &mapping, observed)?;
        if let Some(ctx) = ctx {
            ctx.invalidate_after_export();
        }
    } else if let Some(ctx) = ctx {
        ctx.set_mapping(idx, mapping);
    }
    Ok(())
}

/// Runs an explicit Git export for `ord git sync`, bypassing the fast-path
/// View/mapping gate so deferred ref updates retry once a blocking Git
/// operation finishes.
pub fn finish_sync(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
) -> Result<ExportSummary, CliError> {
    finish_sync_with_context(repo, idx, signer, None)
}

/// Same as [`finish_sync`], reusing a cached [`Mapping`] from `ctx` when valid.
pub(crate) fn finish_sync_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    mut ctx: Option<&mut BridgeContext>,
) -> Result<ExportSummary, CliError> {
    if !has_colocated_git(repo) {
        return Err(CliError::NotColocated);
    }
    let cached_mapping = ctx.as_deref_mut().and_then(|c| c.take_mapping(idx));
    let mapping = match cached_mapping {
        Some(mapping) => mapping,
        None => mapping::load(repo, idx)?,
    };
    let observed = ctx.as_deref_mut().and_then(BridgeContext::take_git_state);
    let summary = crate::git::sync::export_with_observed(repo, idx, signer, &mapping, observed)?;
    if let Some(ctx) = ctx {
        ctx.invalidate_after_export();
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_context_chains_c_flags_and_preserves_r_external_dir() {
        let root = std::env::temp_dir().join(format!(
            "ord-run-context-test-{}",
            hex::encode(pqvcs_kernel::history::ChangeId::random().unwrap().0)
        ));
        let a = root.join("a");
        let b = a.join("b");
        let file = root.join("file.txt");
        fs::create_dir_all(&b).unwrap();
        fs::write(&file, b"hi").unwrap();

        let default_ctx = RunContext::resolve_from(&root, &[], None).unwrap();
        assert_eq!(default_ctx.repo_dir(), root);
        assert_eq!(default_ctx.work_dir(), root);
        assert_eq!(default_ctx.external_dir(), root);
        assert_eq!(default_ctx.child_dir(), None);

        let chained_c =
            RunContext::resolve_from(&root, &[PathBuf::from("a"), PathBuf::from("b")], None)
                .unwrap();
        assert_eq!(chained_c.repo_dir(), b);
        assert_eq!(chained_c.work_dir(), b);
        assert_eq!(chained_c.external_dir(), b);
        assert_eq!(chained_c.child_dir(), Some(b.as_path()));
        assert_eq!(
            chained_c.resolve_external(Path::new("out.ocp")),
            b.join("out.ocp")
        );

        let repo_flag = RunContext::resolve_from(&root, &[], Some(Path::new("a/b"))).unwrap();
        assert_eq!(repo_flag.repo_dir(), b);
        assert_eq!(repo_flag.work_dir(), b);
        assert_eq!(repo_flag.external_dir(), root);
        assert_eq!(repo_flag.child_dir(), None);
        assert_eq!(
            repo_flag.resolve_external(Path::new("out.ocp")),
            root.join("out.ocp")
        );

        assert!(RunContext::resolve_from(&root, &[PathBuf::from("missing")], None).is_err());
        assert!(RunContext::resolve_from(&root, &[PathBuf::from("file.txt")], None).is_err());
        assert!(RunContext::resolve_from(&root, &[], Some(Path::new("missing"))).is_err());
        assert!(RunContext::resolve_from(&root, &[], Some(Path::new("file.txt"))).is_err());
        assert!(
            RunContext::resolve_from(&root, &[PathBuf::from("a")], Some(Path::new("a"))).is_err()
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn clean_prepare_and_finish_load_wc_state_once() {
        let mut f = crate::ops::test_support::fixture();
        crate::ops::test_support::init(&mut f);
        fs::write(f.repo.root().join("a.txt"), b"hello").unwrap();
        crate::wc::scan::snapshot_with(&f.repo, &mut f.idx, &f.device, &[]).unwrap();

        let meta = fs::metadata(f.repo.root().join("a.txt")).unwrap();
        let file_mtime_ms = crate::wc::state::mtime_ns(&meta) / 1_000_000;
        let mut s = WcState::load(&f.repo).unwrap();
        s.written_ms = file_mtime_ms + 10_000;
        s.save(&f.repo).unwrap();

        let key_dir = crate::ops::test_support::TestDir::new();
        let key_store = KeyStore::file(key_dir.0.clone());

        crate::wc::state::reset_load_count();
        let (report, mut bridge) =
            prepare(&f.repo, &mut f.idx, &f.device, &key_store, &[]).unwrap();
        finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut bridge)).unwrap();

        assert_eq!(
            crate::wc::state::load_count(),
            1,
            "clean prepare + finish_with_context must decode wc-state once"
        );
        assert!(report.op.is_none());
        assert!(bridge
            .wc_state()
            .is_some_and(|s| s.records.contains_key(&b"a.txt"[..])));
    }

    #[test]
    fn prepare_invalidates_cached_wc_state_after_recovery_and_git_import() {
        use crate::wc::state::{Entry, PathState, WcRecord};
        use pqvcs_kernel::history::EntryKind;
        use pqvcs_kernel::object::Blob;

        let key_dir = crate::ops::test_support::TestDir::new();
        let key_store = KeyStore::file(key_dir.0.clone());

        // 1. retry_pending: pending removal resolved on disk updates returned WcState.
        {
            let mut f = crate::ops::test_support::fixture();
            crate::ops::test_support::init(&mut f);
            fs::write(f.repo.root().join("gone.txt"), b"old").unwrap();
            let blob_id = f
                .repo
                .store()
                .put(
                    &Blob {
                        content: b"old".to_vec(),
                    }
                    .encode()
                    .unwrap(),
                )
                .unwrap();
            let mut s = WcState::new(10_000);
            s.records.insert(
                b"gone.txt".to_vec(),
                WcRecord {
                    state: PathState::Pending {
                        wanted: None,
                        disk: blob_id,
                        reason: crate::wc::state::reason::READ_ONLY.to_vec(),
                    },
                    size: 3,
                    mtime_ns: 1,
                },
            );
            s.save(&f.repo).unwrap();

            crate::wc::state::reset_load_count();
            let (_, bridge) = prepare(&f.repo, &mut f.idx, &f.device, &key_store, &[]).unwrap();
            assert!(!f.repo.root().join("gone.txt").exists());
            assert!(bridge
                .wc_state()
                .is_some_and(|s| !s.records.contains_key(&b"gone.txt"[..])));
            assert_eq!(
                crate::wc::state::load_count(),
                1,
                "retry_pending should pass its updated WcState directly to scan"
            );
        }

        // 2. checkout::resume: resuming a recorded checkout updates wc-state on disk
        //    and invalidates the cached state from retry_pending.
        {
            let mut f = crate::ops::test_support::fixture();
            crate::ops::test_support::init(&mut f);
            let old_view_id = f.idx.current_view().unwrap().clone();
            let old_view: View = load_object(&f.repo, &old_view_id).unwrap();
            let old_change: Change = load_object(&f.repo, &old_view.working_copy).unwrap();
            let from_tree = old_change.tree.clone();

            let blob_id = f
                .repo
                .store()
                .put(
                    &Blob {
                        content: b"resumed".to_vec(),
                    }
                    .encode()
                    .unwrap(),
                )
                .unwrap();
            let mut entries = std::collections::BTreeMap::new();
            entries.insert(
                b"resumed.txt".to_vec(),
                Entry {
                    kind: EntryKind::File,
                    target: blob_id,
                },
            );
            let to_tree = crate::wc::tree::build_tree(f.repo.store(), &entries).unwrap();
            let new_change = Change {
                id: old_change.id,
                parents: old_change.parents,
                predecessors: vec![old_view.working_copy],
                tree: to_tree.clone(),
                description: Vec::new(),
                time: 100,
            };
            let new_rev = f.repo.store().put(&new_change.encode().unwrap()).unwrap();
            let new_view = View::new(new_rev.clone(), Vec::new()).unwrap();
            crate::ops::record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &new_view,
                std::slice::from_ref(&new_rev),
                None,
            )
            .unwrap();
            crate::wc::checkout::begin(&f.repo, &from_tree, &to_tree).unwrap();

            crate::wc::state::reset_load_count();
            let (_, bridge) = prepare(&f.repo, &mut f.idx, &f.device, &key_store, &[]).unwrap();
            assert_eq!(
                fs::read(f.repo.root().join("resumed.txt")).unwrap(),
                b"resumed"
            );
            assert!(bridge
                .wc_state()
                .is_some_and(|s| s.records.contains_key(&b"resumed.txt"[..])));
            assert!(
                crate::wc::state::load_count() >= 2,
                "checkout::resume must invalidate cached wc-state so scan reloads from disk"
            );
        }

        // 3. close_dead_runs: closing a dead agent run saves wc-state and invalidates cache.
        {
            let mut f = crate::ops::test_support::fixture();
            crate::ops::test_support::init(&mut f);
            let view_id = f.idx.current_view().unwrap().clone();
            let view: View = load_object(&f.repo, &view_id).unwrap();
            let run_id = [0x42u8; 16];
            let agent_key =
                pqvcs_kernel::crypto::KeyPair::generate(pqvcs_kernel::crypto::Profile::Default)
                    .unwrap();
            let delegation_rec = pqvcs_kernel::record::DelegationRecord {
                delegator: f.device.key().key_id(),
                agent_public_key: agent_key.public().clone(),
                workload: b"local:agent".to_vec(),
                agent_run: run_id.to_vec(),
                scopes: vec![pqvcs_kernel::record::DelegationScope {
                    repository: f.repo.config().repository.to_vec(),
                    patterns: vec![b"**".to_vec()],
                    actions: vec![pqvcs_kernel::record::ActionType::Land],
                }],
                not_before: 0,
                expiry: u64::MAX,
            };
            let delegation = pqvcs_kernel::record::SignedRecord::sign(
                &delegation_rec,
                f.device.key(),
                pqvcs_kernel::crypto::Profile::Default,
            )
            .unwrap();
            let delegation_id = delegation.entry_id(f.repo.config().hash);
            let agent_signer = Signer::Agent {
                key: agent_key,
                delegation,
                delegation_id,
                run: run_id,
            };
            let run_dir = f.repo.dir().join("runs").join(hex::encode(run_id));
            fs::create_dir_all(&run_dir).unwrap();
            fs::write(run_dir.join("active"), b"").unwrap();
            crate::ops::record(
                &f.repo,
                &mut f.idx,
                &agent_signer,
                op_type::RUN_START,
                &view,
                &[],
                None,
            )
            .unwrap();
            fs::write(f.repo.root().join("agent.txt"), b"from-agent").unwrap();

            crate::wc::state::reset_load_count();
            let (_, bridge) = prepare(&f.repo, &mut f.idx, &f.device, &key_store, &[]).unwrap();
            assert!(bridge
                .wc_state()
                .is_some_and(|s| s.records.contains_key(&b"agent.txt"[..])));
            assert!(
                crate::wc::state::load_count() >= 2,
                "close_dead_runs must invalidate cached wc-state so scan reloads from disk"
            );
        }

        // 4. colocated Git import: importing a new Git commit invalidates cached wc-state.
        {
            let home = crate::git::binary::test_support::TestDir::new("prepare-git-home");
            let mut env = crate::git::binary::test_support::EnvGuard::new();
            crate::git::binary::test_support::isolate_git_env(&mut env, home.path());

            let mut f = crate::ops::test_support::fixture();
            crate::ops::test_support::init(&mut f);
            let root = f.repo.root().to_path_buf();
            let run_git = |args: &[&str]| {
                let out = crate::git::binary::test_support::real_git(&root, args);
                assert!(out.status.success(), "git {args:?}: {out:?}");
            };
            run_git(&["init", "-q"]);
            run_git(&["symbolic-ref", "HEAD", "refs/heads/main"]);
            fs::write(
                f.repo.dir().join("git").join("config"),
                b"format = 1\nobject_format = sha1\n",
            )
            .unwrap_or_else(|_| {
                fs::create_dir_all(f.repo.dir().join("git")).unwrap();
                fs::write(
                    f.repo.dir().join("git").join("config"),
                    b"format = 1\nobject_format = sha1\n",
                )
                .unwrap();
            });
            fs::write(root.join("git.txt"), b"v1").unwrap();
            run_git(&["add", "git.txt"]);
            run_git(&["-c", "maintenance.auto=false", "commit", "-qm", "initial"]);

            crate::wc::state::reset_load_count();
            let (_, bridge) = prepare(&f.repo, &mut f.idx, &f.device, &key_store, &[]).unwrap();
            assert!(bridge
                .wc_state()
                .is_some_and(|s| s.records.contains_key(&b"git.txt"[..])));
            assert!(
                crate::wc::state::load_count() >= 2,
                "colocated Git import must invalidate cached wc-state so scan reloads from disk"
            );
        }
    }

    #[test]
    fn bridge_context_invalidates_stale_mapping_and_after_export() {
        use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
        use pqvcs_kernel::history::ChangeId;

        use crate::ops::record;
        use crate::ops::test_support::{fixture, init, revision, view};

        let mut f = fixture();
        let wc = init(&mut f);
        let mut ctx = BridgeContext::default();
        ctx.set_mapping(&f.idx, Mapping::empty());
        assert!(ctx.mapping(&f.idx).is_some());

        // Appending a new GitSyncRecord invalidates the cached mapping automatically.
        let rev = revision(&f.repo, ChangeId([7; 16]), None, b"sync");
        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![],
            vec![rev.clone()],
        )
        .unwrap();
        let sync_id = f.repo.store().put(&sync.encode().unwrap()).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::GIT_EXPORT,
            &view(&wc, None),
            &[sync_id],
            None,
        )
        .unwrap();
        assert!(
            ctx.mapping(&f.idx).is_none(),
            "stale mapping must not be returned after git_syncs grows"
        );
        assert!(ctx.take_mapping(&f.idx).is_none());

        // invalidate_after_export clears mapping, git_state, and bridge_marked.
        ctx.set_mapping(&f.idx, Mapping::empty());
        ctx.set_git_state(GitState {
            head: HeadState::Unborn(b"refs/heads/main".to_vec()),
            head_commit: None,
            refs: std::collections::BTreeMap::new(),
            raw_tag_oids: std::collections::BTreeMap::new(),
        });
        ctx.set_bridge_marked(BTreeSet::from([b"a.txt".to_vec()]));
        ctx.invalidate_after_export();
        assert!(ctx.mapping(&f.idx).is_none());
        assert!(ctx.git_state().is_none());
        assert!(ctx.bridge_marked().is_none());
    }
}
