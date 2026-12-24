//! Linked-workspace opening, lock-hierarchy, and revision helpers for [`Repo`].

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::FsStore;

#[cfg(windows)]
use super::probe_config_regular_metadata;
use super::{
    check_entry_owner, check_file_owner, check_oplog_owner, io_err, lock_open_file, normalize_cwd,
    open_file_nofollow, probe_repo_dir, probe_repo_file, read_config_from_file, resolve_lock_wait,
    write_lock_info, FileAccess, LockMode, OpenedRepoFiles, OwnerCheckSubject, Repo,
    LOCK_INFO_FILE, LOCK_WAIT_ENV, REPO_DIR,
};
use crate::display::escape;
use crate::error::CliError;
use crate::workspace::{
    detect_foreign_path, workspace_branch_name, workspace_lock_path, workspace_state_dir,
    workspace_state_path, WorkspaceHandle, WorkspaceLink, WorkspaceRole, WorkspaceState,
    WORKSPACE_LINK_FILE,
};

impl Repo {
    pub(super) fn discover_dir_checked(
        cwd: &Path,
        mut check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Option<PathBuf>, CliError> {
        let cwd = normalize_cwd(cwd)?;
        for root in cwd.ancestors() {
            let dir = root.join(REPO_DIR);
            let Some(dir_subject) = probe_repo_dir(&dir) else {
                continue;
            };
            let config_path = dir.join("config");
            let link_path = dir.join(WORKSPACE_LINK_FILE);
            #[cfg(windows)]
            {
                match probe_config_regular_metadata(&config_path) {
                    Ok(()) => {
                        refuse_dual_config_and_link(
                            &dir,
                            &dir_subject,
                            &link_path,
                            &mut check_owner,
                        )?;
                        check_owner(&dir, &dir_subject)?;
                        return Ok(Some(dir));
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if let Some(shared_dir) = discover_linked_shared_dir(
                            &dir,
                            &dir_subject,
                            &link_path,
                            &mut check_owner,
                        )? {
                            return Ok(Some(shared_dir));
                        }
                        if fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none()) {
                            continue;
                        }
                        check_owner(&dir, &dir_subject)?;
                        return Err(io_err(&config_path, e));
                    }
                    Err(e) => {
                        check_owner(&dir, &dir_subject)?;
                        return Err(io_err(&config_path, e));
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let config_subject = match probe_repo_file(&config_path) {
                    Ok(subject) => {
                        refuse_dual_config_and_link(
                            &dir,
                            &dir_subject,
                            &link_path,
                            &mut check_owner,
                        )?;
                        subject
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if let Some(shared_dir) = discover_linked_shared_dir(
                            &dir,
                            &dir_subject,
                            &link_path,
                            &mut check_owner,
                        )? {
                            return Ok(Some(shared_dir));
                        }
                        if fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none()) {
                            continue;
                        }
                        check_owner(&dir, &dir_subject)?;
                        return Err(io_err(&config_path, e));
                    }
                    Err(e) => {
                        check_owner(&dir, &dir_subject)?;
                        return Err(io_err(&config_path, e));
                    }
                };
                check_owner(&dir, &dir_subject)?;
                check_owner(&config_path, &config_subject)?;
                check_entry_owner(&dir.join("lock"), false, &mut check_owner)?;
                check_oplog_owner(&dir.join("oplog"), &mut check_owner)?;
                return Ok(Some(dir));
            }
        }
        Ok(None)
    }

    pub(super) fn finish_open_with_workspace(
        root: &Path,
        dir: &Path,
        files: OpenedRepoFiles,
        mode: LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
        workspace: Option<WorkspaceHandle>,
    ) -> Result<Self, CliError> {
        // Config first, so a repository that must not run is refused without
        // waiting for its lock.
        let config = read_config_from_file(&files.config_path, files.config_file)?;
        let wait = resolve_lock_wait(
            lock_timeout,
            std::env::var(LOCK_WAIT_ENV).ok().as_deref(),
            config.lock_timeout_ms,
        );
        let lock_dir = workspace.as_ref().map_or(dir, |ws| ws.state_dir.as_path());
        let lock_info_path = lock_dir.join(LOCK_INFO_FILE);
        let lock = lock_open_file(
            &files.lock_path,
            &lock_info_path,
            files.lock_file,
            mode,
            wait,
        )?;
        if mode == LockMode::Write {
            write_lock_info(lock_dir, &lock_info_path, command);
        }
        Ok(Self {
            root: root.to_path_buf(),
            dir: dir.to_path_buf(),
            store: FsStore::new(dir, config.hash),
            config,
            mode,
            workspace,
            lock_wait: wait,
            _lock: Some(lock),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn open_linked_workspace(
        linked_root: &Path,
        link_dir: &Path,
        link_path: &Path,
        mode: LockMode,
        lock_access: FileAccess,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
        check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Self, CliError> {
        let (link_file, link_meta) =
            open_file_nofollow(link_path, FileAccess::Read).map_err(|e| {
                CliError::Workspace(format!(
                    "cannot open workspace-link at {}: {e}; run 'ord workspace relink' to repair",
                    escape(link_path.as_os_str().as_encoded_bytes())
                ))
            })?;
        check_file_owner(link_path, &link_file, &link_meta, check_owner)?;
        drop(link_file);

        let link = WorkspaceLink::load(link_path)?;
        let shared_dir = validate_linked_shared_dir(&link, check_owner)?;

        let config_path = shared_dir.join("config");
        let (config_file, config_meta) = open_file_nofollow(&config_path, FileAccess::Read)
            .map_err(|e| io_err(&config_path, e))?;
        check_file_owner(&config_path, &config_file, &config_meta, check_owner)?;

        let state_dir = workspace_state_dir(&shared_dir, link.id);
        let Some(state_dir_subject) = probe_repo_dir(&state_dir) else {
            return Err(CliError::Workspace(format!(
                "workspace state directory missing or invalid at {}; run 'ord workspace doctor' to inspect",
                escape(state_dir.as_os_str().as_encoded_bytes())
            )));
        };
        check_owner(&state_dir, &state_dir_subject)?;

        let state_path = workspace_state_path(&shared_dir, link.id);
        let (state_file, state_meta) =
            open_file_nofollow(&state_path, FileAccess::Read).map_err(|e| {
                CliError::Workspace(format!(
                    "cannot open workspace state at {}: {e}; run 'ord workspace doctor' to inspect",
                    escape(state_path.as_os_str().as_encoded_bytes())
                ))
            })?;
        check_file_owner(&state_path, &state_file, &state_meta, check_owner)?;
        drop(state_file);
        let state = WorkspaceState::load(&state_path)?;
        if state.id != link.id || state.role != WorkspaceRole::Linked {
            return Err(CliError::Workspace(format!(
                "workspace state at {} does not match link id {}; run 'ord workspace doctor'",
                escape(state_path.as_os_str().as_encoded_bytes()),
                link.id.to_hex()
            )));
        }

        let ws_lock_path = workspace_lock_path(&shared_dir, link.id);
        let (ws_lock_file, ws_lock_meta) =
            open_file_nofollow(&ws_lock_path, lock_access).map_err(|e| io_err(&ws_lock_path, e))?;
        check_file_owner(&ws_lock_path, &ws_lock_file, &ws_lock_meta, check_owner)?;

        let handle = WorkspaceHandle {
            id: state.id,
            branch: workspace_branch_name(&state.name).into_bytes(),
            name: state.name,
            state_dir,
            link_dir: link_dir.to_path_buf(),
        };

        Self::finish_open_with_workspace(
            linked_root,
            &shared_dir,
            OpenedRepoFiles {
                config_path,
                config_file,
                lock_path: ws_lock_path,
                lock_file: ws_lock_file,
            },
            mode,
            lock_timeout,
            command,
            Some(handle),
        )
    }

    /// Active linked workspace metadata, or `None` when opened on the primary workspace.
    pub fn workspace(&self) -> Option<&WorkspaceHandle> {
        self.workspace.as_ref()
    }

    /// Returns `true` when this handle was opened on a linked workspace.
    pub fn is_linked_workspace(&self) -> bool {
        self.workspace.is_some()
    }

    /// Directory holding this workspace's `wc-state` and `checkout-pending`.
    ///
    /// Returns `<shared>/.ord` for the primary workspace and
    /// `<shared>/.ord/workspaces/<id-hex>` for a linked workspace.
    pub fn wc_state_dir(&self) -> &Path {
        match &self.workspace {
            Some(ws) => &ws.state_dir,
            None => &self.dir,
        }
    }

    /// Root directory of the primary workspace (the parent of `<shared>/.ord`).
    pub fn primary_root(&self) -> PathBuf {
        self.dir
            .parent()
            .map_or_else(|| self.root.clone(), Path::to_path_buf)
    }

    /// Acquires the shared `<shared>/.ord/lock` in `mode` for the duration of `f`.
    ///
    /// - For the primary workspace, `.ord/lock` is already held by `self`, so
    ///   this validates `mode` and runs `f` directly.
    /// - For a linked workspace, `self` already holds its per-workspace lock, so
    ///   acquiring `.ord/lock` here preserves the strict lock order
    ///   (`workspace lock -> shared .ord/lock`) and releases `.ord/lock` as
    ///   soon as `f` returns.
    pub fn with_shared_lock<T>(
        &self,
        mode: LockMode,
        f: impl FnOnce() -> Result<T, CliError>,
    ) -> Result<T, CliError> {
        if mode == LockMode::Write && self.mode != LockMode::Write {
            return Err(pqvcs_kernel::KernelError::InvalidParams(
                "shared write lock requires LockMode::Write",
            )
            .into());
        }
        if !self.is_linked_workspace() {
            return f();
        }
        let lock_path = self.dir.join("lock");
        let lock_access = match mode {
            LockMode::Write => FileAccess::ReadWrite,
            LockMode::Read => FileAccess::Read,
        };
        let (lock_file, _) =
            open_file_nofollow(&lock_path, lock_access).map_err(|e| io_err(&lock_path, e))?;
        let lock_info_path = self.dir.join(LOCK_INFO_FILE);
        let _shared_guard =
            lock_open_file(&lock_path, &lock_info_path, lock_file, mode, self.lock_wait)?;
        f()
    }

    /// Returns the working-copy revision in `view` for the opened workspace.
    ///
    /// For the primary workspace this is `&view.working_copy`. For a linked
    /// workspace `<name>` this is the revision of branch `workspace:<name>`.
    pub fn workspace_revision<'a>(&self, view: &'a View) -> Result<&'a ObjectId, CliError> {
        match &self.workspace {
            None => Ok(&view.working_copy),
            Some(ws) => view.branch(&ws.branch).ok_or_else(|| {
                CliError::Workspace(format!(
                    "workspace '{}' branch '{}' is missing from the current view; run 'ord workspace doctor' to inspect",
                    escape(ws.name.as_bytes()),
                    escape(&ws.branch)
                ))
            }),
        }
    }

    /// Returns a new [`View`] with this workspace's working-copy revision set to `rev`.
    ///
    /// For the primary workspace this replaces `view.working_copy` while keeping
    /// all branches and tags. For a linked workspace this preserves
    /// `view.working_copy`, all other branches, and tags, updating only
    /// `workspace:<name>`.
    pub fn view_with_workspace_revision(
        &self,
        view: &View,
        rev: ObjectId,
    ) -> Result<View, CliError> {
        match &self.workspace {
            None => Ok(View::new_with_tags(
                rev,
                view.branches().to_vec(),
                view.tags().to_vec(),
            )?),
            Some(ws) => {
                let mut branches = view.branches().to_vec();
                branches.retain(|(name, _)| name.as_slice() != ws.branch.as_slice());
                branches.push((ws.branch.clone(), rev));
                Ok(View::new_with_tags(
                    view.working_copy.clone(),
                    branches,
                    view.tags().to_vec(),
                )?)
            }
        }
    }
}

/// Refuses an ambiguous `.ord` directory that contains both `config` and `workspace-link`.
pub(super) fn refuse_dual_config_and_link(
    dir: &Path,
    dir_subject: &OwnerCheckSubject,
    link_path: &Path,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(), CliError> {
    if fs::symlink_metadata(link_path).is_ok() {
        check_owner(dir, dir_subject)?;
        return Err(CliError::Workspace(format!(
            "ambiguous .ord directory at {}: contains both 'config' and '{}'; run 'ord workspace doctor'",
            escape(dir.as_os_str().as_encoded_bytes()),
            WORKSPACE_LINK_FILE
        )));
    }
    Ok(())
}

/// If `link_path` is a regular file, validates ownership and follows the workspace link once.
pub(super) fn discover_linked_shared_dir(
    dir: &Path,
    dir_subject: &OwnerCheckSubject,
    link_path: &Path,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<Option<PathBuf>, CliError> {
    if let Ok(link_subject) = probe_repo_file(link_path) {
        check_owner(dir, dir_subject)?;
        check_owner(link_path, &link_subject)?;
        let link = WorkspaceLink::load(link_path)?;
        let shared_dir = validate_linked_shared_dir(&link, check_owner)?;
        return Ok(Some(shared_dir));
    }
    Ok(None)
}

/// Validates that a `workspace-link` target points to a real, owned shared `.ord`
/// directory and refuses link chains (following `workspace-link` at most once).
fn validate_linked_shared_dir(
    link: &WorkspaceLink,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<PathBuf, CliError> {
    let shared_str = link.shared_dir.to_string_lossy();
    if let Some(diag) = detect_foreign_path(&shared_str) {
        return Err(CliError::Workspace(format!(
            "cannot follow workspace-link: {}; run 'ord workspace relink' with path '{}'",
            diag.reason, diag.mapped_path
        )));
    }
    let shared_dir = link.shared_dir.clone();
    let Some(shared_subject) = probe_repo_dir(&shared_dir) else {
        return Err(CliError::Workspace(format!(
            "shared repository directory at {} is missing or not a real directory; run 'ord workspace doctor' or 'ord workspace relink'",
            escape(shared_dir.as_os_str().as_encoded_bytes())
        )));
    };
    check_owner(&shared_dir, &shared_subject)?;
    // Refuse link chains: the shared directory must not itself be a linked workspace.
    let nested_link = shared_dir.join(WORKSPACE_LINK_FILE);
    if fs::symlink_metadata(&nested_link).is_ok() {
        return Err(CliError::Workspace(format!(
            "refusing workspace-link chain: shared directory {} contains '{}'; point workspace-link directly at the primary .ord directory",
            escape(shared_dir.as_os_str().as_encoded_bytes()),
            WORKSPACE_LINK_FILE
        )));
    }
    check_entry_owner(&shared_dir.join("lock"), false, check_owner)?;
    check_oplog_owner(&shared_dir.join("oplog"), check_owner)?;
    Ok(shared_dir)
}
