//! Cached repository discovery metadata and direct open helpers that skip
//! repeated ancestor walks while preserving all ownership, symlink, secondary
//! workspace, and lock checks.

use std::fs;
#[cfg(windows)]
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(not(windows))]
use super::check_entry_owner;
#[cfg(not(windows))]
use super::probe_repo_file;
#[cfg(unix)]
use super::require_owner;
use super::{
    check_file_owner, check_oplog_owner, lock, normalize_cwd, open_file_nofollow, probe_repo_dir,
    FileAccess, LockMode, OpenedRepoFiles, OplogCheck, OwnerCheckSubject, Repo,
    DEFAULT_WORKSPACE_NAME, REPO_DIR,
};
#[cfg(windows)]
use super::{probe_config_regular_metadata, WindowsOwnerChecker};
use crate::error::CliError;

#[derive(Debug, Clone, PartialEq, Eq)]
enum DiscoveredWorkspaceKind {
    Primary,
    Secondary { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedOwner {
    #[cfg(unix)]
    uid: u32,
    #[cfg(windows)]
    checker: WindowsOwnerChecker,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedDiscovery {
    workspace_kind: DiscoveredWorkspaceKind,
    owner: VerifiedOwner,
}

/// Metadata for a discovered `.ord` repository, preserving both the local
/// workspace root (for secondary workspaces) and the shared primary `.ord`
/// directory (for preferences and shared store access).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredRepo {
    /// Workspace root directory (parent of the local `.ord` directory).
    pub root: PathBuf,
    /// Local workspace `.ord` directory (`<root>/.ord`).
    pub workspace_dir: PathBuf,
    /// Shared primary `.ord` directory (equals `workspace_dir` for primary workspaces).
    pub repo_dir: PathBuf,
    /// Verified discovery metadata captured by [`Repo::discover_repo`], when available.
    verified: Option<VerifiedDiscovery>,
}

impl DiscoveredRepo {
    /// Constructs a [`DiscoveredRepo`] from already-known paths without cached
    /// discovery verification metadata. Opening this handle falls back to full
    /// root validation.
    pub fn new(root: PathBuf, workspace_dir: PathBuf, repo_dir: PathBuf) -> Self {
        Self {
            root,
            workspace_dir,
            repo_dir,
            verified: None,
        }
    }
}

#[cfg(windows)]
pub(super) fn lazy_windows_owner_checker() -> impl FnMut(&Path, &File) -> Result<(), CliError> {
    let mut checker: Option<WindowsOwnerChecker> = None;
    move |path: &Path, file: &File| {
        checker
            .get_or_insert_with(WindowsOwnerChecker::current_process)
            .check_handle(path, file)
    }
}

impl Repo {
    /// Discovers the nearest `.ord` repository above `cwd` without opening
    /// `.ord/config` or acquiring a lock, returning both the local workspace
    /// root and the shared primary `.ord` directory. Returns `Ok(None)` when
    /// not inside a repository.
    pub fn discover_repo(cwd: &Path) -> Result<Option<DiscoveredRepo>, CliError> {
        #[cfg(unix)]
        let uid = rustix::process::geteuid().as_raw();
        #[cfg(unix)]
        let check_owner = |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
        #[cfg(unix)]
        let verified_owner = Some(VerifiedOwner { uid });
        #[cfg(windows)]
        let checker = WindowsOwnerChecker::current_process();
        #[cfg(windows)]
        let check_owner = {
            let checker = checker.clone();
            move |path: &Path, file: &File| checker.check_handle(path, file)
        };
        #[cfg(windows)]
        let verified_owner = Some(VerifiedOwner { checker });
        #[cfg(not(any(unix, windows)))]
        let check_owner = |_: &Path, _: &fs::Metadata| Ok(());
        #[cfg(not(any(unix, windows)))]
        let verified_owner = Some(VerifiedOwner {});
        Self::discover_repo_checked_with_owner(cwd, check_owner, verified_owner)
    }

    #[cfg(test)]
    pub(super) fn discover_repo_checked(
        cwd: &Path,
        check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Option<DiscoveredRepo>, CliError> {
        Self::discover_repo_checked_with_owner(cwd, check_owner, None)
    }

    fn discover_repo_checked_with_owner(
        cwd: &Path,
        mut check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
        verified_owner: Option<VerifiedOwner>,
    ) -> Result<Option<DiscoveredRepo>, CliError> {
        let cwd = normalize_cwd(cwd)?;
        for root in cwd.ancestors() {
            let dir = root.join(REPO_DIR);
            let Some(dir_subject) = probe_repo_dir(&dir) else {
                continue;
            };
            if let Some(res) = crate::repo_workspace::try_discover_secondary_workspace_dir(
                &dir,
                &dir_subject,
                &mut check_owner,
            ) {
                let pointer = res?;
                return Ok(Some(DiscoveredRepo {
                    root: root.to_path_buf(),
                    workspace_dir: dir,
                    repo_dir: pointer.primary,
                    verified: verified_owner.map(|owner| VerifiedDiscovery {
                        workspace_kind: DiscoveredWorkspaceKind::Secondary { name: pointer.name },
                        owner,
                    }),
                }));
            }
            let config_path = dir.join("config");
            #[cfg(windows)]
            {
                if let Err(e) = probe_config_regular_metadata(&config_path) {
                    if e.kind() == io::ErrorKind::NotFound
                        && fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none())
                    {
                        continue;
                    }
                    check_owner(&dir, &dir_subject)?;
                    return Err(CliError::io(config_path.as_path(), e));
                }
                check_owner(&dir, &dir_subject)?;
                return Ok(Some(DiscoveredRepo {
                    root: root.to_path_buf(),
                    workspace_dir: dir.clone(),
                    repo_dir: dir,
                    verified: verified_owner.map(|owner| VerifiedDiscovery {
                        workspace_kind: DiscoveredWorkspaceKind::Primary,
                        owner,
                    }),
                }));
            }
            #[cfg(not(windows))]
            {
                let config_subject = match probe_repo_file(&config_path) {
                    Ok(subject) => subject,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none()) {
                            continue;
                        }
                        check_owner(&dir, &dir_subject)?;
                        return Err(CliError::io(config_path.as_path(), e));
                    }
                    Err(e) => {
                        check_owner(&dir, &dir_subject)?;
                        return Err(CliError::io(config_path.as_path(), e));
                    }
                };
                check_owner(&dir, &dir_subject)?;
                check_owner(&config_path, &config_subject)?;
                check_entry_owner(&dir.join("lock"), true, &mut check_owner)?;
                return Ok(Some(DiscoveredRepo {
                    root: root.to_path_buf(),
                    workspace_dir: dir.clone(),
                    repo_dir: dir,
                    verified: verified_owner.map(|owner| VerifiedDiscovery {
                        workspace_kind: DiscoveredWorkspaceKind::Primary,
                        owner,
                    }),
                }));
            }
        }
        Ok(None)
    }

    /// Opens an already-discovered repository directly at `discovered.root`
    /// without re-walking ancestor directories, while preserving all
    /// ownership, symlink, secondary-workspace, and lock security checks.
    ///
    /// Defers `.ord/oplog` ownership verification until
    /// [`Repo::verify_oplog_owner`] is called, matching
    /// [`Repo::open_without_oplog_check_with_options`].
    pub fn open_discovered_without_oplog_check_with_options(
        discovered: &DiscoveredRepo,
        mode: LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
    ) -> Result<Self, CliError> {
        Self::open_discovered_without_oplog_check_with_mode_selector(
            discovered,
            |_| mode,
            lock_timeout,
            command,
        )
    }

    /// Opens an already-discovered repository directly at `discovered.root`
    /// without re-walking ancestor directories, selecting the [`LockMode`] via
    /// `select_mode` once the workspace `.ord` directory is located (before
    /// opening or acquiring `.ord/lock`), while deferring `.ord/oplog`
    /// ownership verification until [`Repo::verify_oplog_owner`] is called.
    pub fn open_discovered_without_oplog_check_with_mode_selector(
        discovered: &DiscoveredRepo,
        select_mode: impl FnOnce(&Path) -> LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
    ) -> Result<Self, CliError> {
        let mut select_mode = Some(select_mode);
        let mut select_mode_once = |workspace_dir: &Path| {
            select_mode
                .take()
                .map_or(LockMode::Read, |select| select(workspace_dir))
        };

        if let Some(verified) = &discovered.verified {
            #[cfg(unix)]
            let uid = verified.owner.uid;
            #[cfg(unix)]
            let mut check_owner =
                |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
            #[cfg(windows)]
            let checker = &verified.owner.checker;
            #[cfg(windows)]
            let mut check_owner = |path: &Path, file: &File| checker.check_handle(path, file);
            #[cfg(not(any(unix, windows)))]
            let mut check_owner = |_: &Path, _: &fs::Metadata| Ok(());

            let config_path = discovered.repo_dir.join("config");
            let (config_file, config_meta) =
                match open_file_nofollow(&config_path, FileAccess::Read) {
                    Ok(opened) => opened,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        return match Self::try_open_at_root(
                            &discovered.root,
                            &mut select_mode_once,
                            lock_timeout,
                            command,
                            OplogCheck::Defer,
                            &mut check_owner,
                        )? {
                            Some(repo) => Ok(repo),
                            None => Err(CliError::NoRepository),
                        };
                    }
                    Err(e) => return Err(CliError::io(config_path.as_path(), e)),
                };
            check_file_owner(&config_path, &config_file, &config_meta, &mut check_owner)?;

            let mode = select_mode_once(&discovered.workspace_dir);
            let lock_access = match mode {
                LockMode::Write => FileAccess::ReadWrite,
                LockMode::Read => FileAccess::Read,
            };
            let lock_path = discovered.workspace_dir.join("lock");
            let lock_file = match lock::open_or_create_lock_file(
                &discovered.workspace_dir,
                &lock_path,
                lock_access,
                &mut check_owner,
            ) {
                Ok(file) => file,
                Err(CliError::Io { ref source, .. })
                    if source.kind() == io::ErrorKind::NotFound =>
                {
                    let mut fixed_mode = |_: &Path| mode;
                    return match Self::try_open_at_root(
                        &discovered.root,
                        &mut fixed_mode,
                        lock_timeout,
                        command,
                        OplogCheck::Defer,
                        &mut check_owner,
                    )? {
                        Some(repo) => Ok(repo),
                        None => Err(CliError::NoRepository),
                    };
                }
                Err(e) => return Err(e),
            };

            let workspace_name = match &verified.workspace_kind {
                DiscoveredWorkspaceKind::Primary => DEFAULT_WORKSPACE_NAME.to_owned(),
                DiscoveredWorkspaceKind::Secondary { name } => name.clone(),
            };

            return Self::finish_open(
                &discovered.root,
                &discovered.repo_dir,
                &discovered.workspace_dir,
                workspace_name,
                OpenedRepoFiles {
                    config_path,
                    config_file,
                    lock_path,
                    lock_file,
                },
                mode,
                lock_timeout,
                command,
                false,
            );
        }

        #[cfg(unix)]
        let uid = rustix::process::geteuid().as_raw();
        #[cfg(unix)]
        let mut check_owner =
            |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
        #[cfg(windows)]
        let checker = WindowsOwnerChecker::current_process();
        #[cfg(windows)]
        let mut check_owner = |path: &Path, file: &File| checker.check_handle(path, file);
        #[cfg(not(any(unix, windows)))]
        let mut check_owner = |_: &Path, _: &fs::Metadata| Ok(());

        match Self::try_open_at_root(
            &discovered.root,
            &mut select_mode_once,
            lock_timeout,
            command,
            OplogCheck::Defer,
            &mut check_owner,
        )? {
            Some(repo) => Ok(repo),
            None => Err(CliError::NoRepository),
        }
    }

    /// Attempts to open a repository at the single candidate `root` directory.
    ///
    /// Returns `Ok(None)` if `<root>/.ord` does not exist or is an empty
    /// directory (so ancestor-walk callers can continue walking upward).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_open_at_root(
        root: &Path,
        select_mode: &mut impl FnMut(&Path) -> LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
        oplog_check: OplogCheck,
        check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Option<Self>, CliError> {
        let dir = root.join(REPO_DIR);
        // Only a real directory with something in it counts: a file or a link
        // named `.ord` is not a repository, an empty `.ord` is not either,
        // and `.ord-init-*` never matches this name.
        let Some(dir_subject) = probe_repo_dir(&dir) else {
            return Ok(None);
        };
        if let Some(res) = crate::repo_workspace::try_open_secondary_workspace(
            root,
            &dir,
            &dir_subject,
            select_mode,
            lock_timeout,
            command,
            oplog_check,
            check_owner,
        ) {
            return res.map(Some);
        }
        let config_path = dir.join("config");
        let (config_file, config_meta) = match open_file_nofollow(&config_path, FileAccess::Read) {
            Ok(opened) => opened,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none()) {
                    return Ok(None);
                }
                check_owner(&dir, &dir_subject)?;
                return Err(CliError::io(config_path.as_path(), e));
            }
            Err(e) => {
                check_owner(&dir, &dir_subject)?;
                return Err(CliError::io(config_path.as_path(), e));
            }
        };
        check_owner(&dir, &dir_subject)?;
        check_file_owner(&config_path, &config_file, &config_meta, check_owner)?;

        let mode = select_mode(&dir);
        let lock_access = match mode {
            LockMode::Write => FileAccess::ReadWrite,
            LockMode::Read => FileAccess::Read,
        };
        let lock_path = dir.join("lock");
        // Self-heal a missing `.ord/lock` safely while preserving ownership and symlink checks.
        let lock_file = lock::open_or_create_lock_file(&dir, &lock_path, lock_access, check_owner)?;

        if oplog_check == OplogCheck::Verify {
            check_oplog_owner(&dir.join("oplog"), check_owner)?;
        }

        Self::finish_open(
            root,
            &dir,
            &dir,
            DEFAULT_WORKSPACE_NAME.to_owned(),
            OpenedRepoFiles {
                config_path,
                config_file,
                lock_path,
                lock_file,
            },
            mode,
            lock_timeout,
            command,
            oplog_check == OplogCheck::Verify,
        )
        .map(Some)
    }
}

#[cfg(test)]
mod tests;
