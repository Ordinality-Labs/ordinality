//! Cached repository discovery metadata and direct open helpers that skip
//! repeated ancestor walks while preserving all ownership, symlink, secondary
//! workspace, and lock checks.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use super::require_owner;
#[cfg(windows)]
use super::WindowsOwnerChecker;
use super::{
    check_file_owner, check_oplog_owner, lock, normalize_cwd, open_file_nofollow, probe_repo_dir,
    read_config_from_file, Config, FileAccess, LockMode, OpenedRepoFiles, OplogCheck,
    OwnerCheckSubject, Repo, DEFAULT_WORKSPACE_NAME, REPO_DIR,
};
use crate::error::CliError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DiscoveredWorkspaceKind {
    Primary,
    Secondary { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VerifiedOwner {
    #[cfg(unix)]
    pub(super) uid: u32,
    #[cfg(windows)]
    pub(super) checker: WindowsOwnerChecker,
}

/// One-shot verified discovery handoff captured by
/// [`Repo::discover_repo_with_handoff`].
///
/// Consuming this handoff when opening the discovered repository lets open
/// skip repeated owner-context lookup (`geteuid` / `WindowsOwnerChecker`),
/// `.ord` directory probes, `.ord/workspace` pointer reads, `.ord` ownership
/// checks, and (when captured) `.ord/config` reopen/ownership checks.
///
/// This type is intentionally not `Clone`: each handoff is consumed at most
/// once, and dropping it closes any held `.ord/config` file handle so commands
/// that exit without opening the repository never leak descriptors.
#[derive(Debug)]
pub struct VerifiedRepoDiscovery {
    workspace_kind: DiscoveredWorkspaceKind,
    owner: VerifiedOwner,
    config_file: Option<File>,
}

impl VerifiedRepoDiscovery {
    pub(super) fn owner(&self) -> &VerifiedOwner {
        &self.owner
    }

    pub(super) fn into_parts(self) -> (DiscoveredWorkspaceKind, VerifiedOwner, Option<File>) {
        (self.workspace_kind, self.owner, self.config_file)
    }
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
}

impl DiscoveredRepo {
    /// Constructs a [`DiscoveredRepo`] from already-known paths.
    pub fn new(root: PathBuf, workspace_dir: PathBuf, repo_dir: PathBuf) -> Self {
        Self {
            root,
            workspace_dir,
            repo_dir,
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
    /// Discovers the nearest `.ord` repository directory above `cwd` without
    /// acquiring a lock. For secondary workspaces, resolves and returns the
    /// shared primary `.ord` directory. Returns `Ok(None)` when not inside a
    /// repository.
    pub fn discover_dir(cwd: &Path) -> Result<Option<PathBuf>, CliError> {
        Self::discover_repo(cwd).map(|opt| opt.map(|d| d.repo_dir))
    }

    #[cfg(test)]
    pub(super) fn discover_dir_checked(
        cwd: &Path,
        check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Option<PathBuf>, CliError> {
        Self::discover_repo_checked(cwd, check_owner).map(|opt| opt.map(|d| d.repo_dir))
    }

    /// Discovers the nearest `.ord` repository above `cwd` without acquiring a
    /// lock, returning both the local workspace root and the shared primary
    /// `.ord` directory. Returns `Ok(None)` when not inside a repository.
    pub fn discover_repo(cwd: &Path) -> Result<Option<DiscoveredRepo>, CliError> {
        Self::discover_repo_with_handoff(cwd).map(|opt| opt.map(|(discovered, _)| discovered))
    }

    /// Discovers the nearest `.ord` repository above `cwd` without acquiring a
    /// lock, returning both [`DiscoveredRepo`] metadata and a one-shot
    /// [`VerifiedRepoDiscovery`] handoff for the immediately following open.
    pub fn discover_repo_with_handoff(
        cwd: &Path,
    ) -> Result<Option<(DiscoveredRepo, VerifiedRepoDiscovery)>, CliError> {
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
        Self::discover_repo_checked_with_owner(cwd, check_owner, verified_owner).map(|opt| {
            opt.and_then(|(discovered, handoff)| handoff.map(|verified| (discovered, verified)))
        })
    }

    #[cfg(test)]
    pub(super) fn discover_repo_checked(
        cwd: &Path,
        check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Option<DiscoveredRepo>, CliError> {
        Self::discover_repo_checked_with_owner(cwd, check_owner, None)
            .map(|opt| opt.map(|(discovered, _)| discovered))
    }

    fn discover_repo_checked_with_owner(
        cwd: &Path,
        mut check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
        verified_owner: Option<VerifiedOwner>,
    ) -> Result<Option<(DiscoveredRepo, Option<VerifiedRepoDiscovery>)>, CliError> {
        let cwd = normalize_cwd(cwd)?;
        for root in cwd.ancestors() {
            let dir = root.join(REPO_DIR);
            let Some(dir_subject) = probe_repo_dir(&dir) else {
                continue;
            };
            // Probe `.ord/config` before `.ord/workspace` so primary
            // repositories avoid a guaranteed failing `.ord/workspace` open.
            // `init_secondary_workspace` never creates `.ord/config` inside a
            // secondary `.ord` directory, so a malformed `.ord` containing both
            // files is treated as a primary repository.
            let config_path = dir.join("config");
            let (config_file, config_meta) =
                match open_file_nofollow(&config_path, FileAccess::Read) {
                    Ok(opened) => opened,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if let Some(res) =
                            crate::repo_workspace::try_discover_secondary_workspace_dir(
                                &dir,
                                &dir_subject,
                                &mut check_owner,
                            )
                        {
                            let (pointer, config_file) = res?;
                            let discovered = DiscoveredRepo {
                                root: root.to_path_buf(),
                                workspace_dir: dir,
                                repo_dir: pointer.primary,
                            };
                            let handoff = verified_owner.map(|owner| VerifiedRepoDiscovery {
                                workspace_kind: DiscoveredWorkspaceKind::Secondary {
                                    name: pointer.name,
                                },
                                owner,
                                config_file: Some(config_file),
                            });
                            return Ok(Some((discovered, handoff)));
                        }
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
            check_file_owner(&config_path, &config_file, &config_meta, &mut check_owner)?;
            let discovered = DiscoveredRepo {
                root: root.to_path_buf(),
                workspace_dir: dir.clone(),
                repo_dir: dir,
            };
            let handoff = verified_owner.map(|owner| VerifiedRepoDiscovery {
                workspace_kind: DiscoveredWorkspaceKind::Primary,
                owner,
                config_file: Some(config_file),
            });
            return Ok(Some((discovered, handoff)));
        }
        Ok(None)
    }

    /// Opens an already-discovered repository directly at `discovered.root`
    /// without re-walking ancestor directories, while preserving all
    /// ownership, symlink, secondary-workspace, and lock security checks.
    ///
    /// When `verified` is `Some`, consumes the one-shot discovery handoff to
    /// skip repeated owner-context lookup, `.ord` probes, `.ord/workspace`
    /// reads, and `.ord` / `.ord/config` ownership checks. When `None`, falls
    /// back to full root verification.
    ///
    /// Defers `.ord/oplog` ownership verification until
    /// [`Repo::verify_oplog_owner`] is called, matching
    /// [`Repo::open_without_oplog_check_with_options`].
    pub fn open_discovered_without_oplog_check_with_options(
        discovered: &DiscoveredRepo,
        verified: Option<VerifiedRepoDiscovery>,
        mode: LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
    ) -> Result<Self, CliError> {
        Self::open_discovered_without_oplog_check_with_mode_selector(
            discovered,
            verified,
            |_, _| mode,
            lock_timeout,
            command,
        )
    }

    /// Opens an already-discovered repository directly at `discovered.root`
    /// without re-walking ancestor directories, selecting the [`LockMode`] via
    /// `select_mode` once the shared primary `.ord` directory and workspace
    /// `.ord` directory are located (before opening or acquiring `.ord/lock`),
    /// while deferring `.ord/oplog` ownership verification until
    /// [`Repo::verify_oplog_owner`] is called.
    ///
    /// When `verified` is `Some`, consumes the one-shot discovery handoff to
    /// skip repeated owner-context lookup, `.ord` probes, `.ord/workspace`
    /// reads, and `.ord` / `.ord/config` ownership checks. When `None`, falls
    /// back to full root verification.
    pub fn open_discovered_without_oplog_check_with_mode_selector(
        discovered: &DiscoveredRepo,
        verified: Option<VerifiedRepoDiscovery>,
        select_mode: impl FnOnce(&Path, &Path) -> LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
    ) -> Result<Self, CliError> {
        if let Some(verified) = verified {
            #[cfg(unix)]
            let uid = verified.owner.uid;
            #[cfg(unix)]
            let mut check_owner =
                |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
            #[cfg(windows)]
            let checker = verified.owner.checker.clone();
            #[cfg(windows)]
            let mut check_owner = |path: &Path, file: &File| checker.check_handle(path, file);
            #[cfg(not(any(unix, windows)))]
            let mut check_owner = |_: &Path, _: &fs::Metadata| Ok(());

            return Self::open_discovered_with_checker(
                discovered,
                Some(verified),
                select_mode,
                lock_timeout,
                command,
                &mut check_owner,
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

        Self::open_discovered_with_checker(
            discovered,
            None,
            select_mode,
            lock_timeout,
            command,
            &mut check_owner,
        )
    }

    /// Reads and parses `.ord/config` for an already-discovered repository
    /// without opening or acquiring `.ord/lock`, while preserving all
    /// ownership, symlink, and secondary-workspace security checks.
    ///
    /// When `verified` is `Some`, consumes the one-shot discovery handoff to
    /// skip repeated owner-context lookup, `.ord` probes, `.ord/workspace`
    /// reads, and `.ord` / `.ord/config` ownership checks. When `None`, falls
    /// back to full root verification at `discovered.root`.
    pub fn read_discovered_config(
        discovered: &DiscoveredRepo,
        verified: Option<VerifiedRepoDiscovery>,
    ) -> Result<Config, CliError> {
        if let Some(verified) = verified {
            #[cfg(unix)]
            let uid = verified.owner.uid;
            #[cfg(unix)]
            let mut check_owner =
                |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
            #[cfg(windows)]
            let checker = verified.owner.checker.clone();
            #[cfg(windows)]
            let mut check_owner = |path: &Path, file: &File| checker.check_handle(path, file);
            #[cfg(not(any(unix, windows)))]
            let mut check_owner = |_: &Path, _: &fs::Metadata| Ok(());

            return Self::read_discovered_config_with_checker(
                discovered,
                Some(verified),
                &mut check_owner,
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

        Self::read_discovered_config_with_checker(discovered, None, &mut check_owner)
    }

    fn read_discovered_config_with_checker(
        discovered: &DiscoveredRepo,
        verified: Option<VerifiedRepoDiscovery>,
        check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Config, CliError> {
        if let Some(verified) = verified {
            let config_path = discovered.repo_dir.join("config");
            let config_file = match verified.config_file {
                Some(file) => file,
                None => {
                    let (file, meta) = match open_file_nofollow(&config_path, FileAccess::Read) {
                        Ok(opened) => opened,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            return match Self::try_read_config_at_root(
                                &discovered.root,
                                check_owner,
                            )? {
                                Some(config) => Ok(config),
                                None => Err(CliError::NoRepository),
                            };
                        }
                        Err(e) => return Err(CliError::io(config_path.as_path(), e)),
                    };
                    check_file_owner(&config_path, &file, &meta, check_owner)?;
                    file
                }
            };
            return read_config_from_file(&config_path, config_file);
        }

        match Self::try_read_config_at_root(&discovered.root, check_owner)? {
            Some(config) => Ok(config),
            None => Err(CliError::NoRepository),
        }
    }

    fn try_read_config_at_root(
        root: &Path,
        check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Option<Config>, CliError> {
        let dir = root.join(REPO_DIR);
        let Some(dir_subject) = probe_repo_dir(&dir) else {
            return Ok(None);
        };
        // Probe `.ord/config` before `.ord/workspace` (see
        // `discover_repo_checked_with_owner` for the secondary-workspace invariant).
        let config_path = dir.join("config");
        let (config_file, config_meta) = match open_file_nofollow(&config_path, FileAccess::Read) {
            Ok(opened) => opened,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Some(res) = crate::repo_workspace::try_discover_secondary_workspace_dir(
                    &dir,
                    &dir_subject,
                    check_owner,
                ) {
                    let (pointer, config_file) = res?;
                    let config_path = pointer.primary.join("config");
                    return read_config_from_file(&config_path, config_file).map(Some);
                }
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
        read_config_from_file(&config_path, config_file).map(Some)
    }

    fn open_discovered_with_checker(
        discovered: &DiscoveredRepo,
        verified: Option<VerifiedRepoDiscovery>,
        select_mode: impl FnOnce(&Path, &Path) -> LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
        check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Self, CliError> {
        let mut select_mode = Some(select_mode);
        let mut select_mode_once = |primary_dir: &Path, workspace_dir: &Path| {
            select_mode
                .take()
                .map_or(LockMode::Read, |select| select(primary_dir, workspace_dir))
        };

        if let Some(verified) = verified {
            let config_path = discovered.repo_dir.join("config");
            let config_file = match verified.config_file {
                Some(file) => file,
                None => {
                    let (file, meta) = match open_file_nofollow(&config_path, FileAccess::Read) {
                        Ok(opened) => opened,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            return match Self::try_open_at_root(
                                &discovered.root,
                                &mut select_mode_once,
                                lock_timeout,
                                command,
                                OplogCheck::Defer,
                                check_owner,
                            )? {
                                Some(repo) => Ok(repo),
                                None => Err(CliError::NoRepository),
                            };
                        }
                        Err(e) => return Err(CliError::io(config_path.as_path(), e)),
                    };
                    check_file_owner(&config_path, &file, &meta, check_owner)?;
                    file
                }
            };

            let mode = select_mode_once(&discovered.repo_dir, &discovered.workspace_dir);
            let lock_access = match mode {
                LockMode::Write => FileAccess::ReadWrite,
                LockMode::Read => FileAccess::Read,
            };
            let lock_path = discovered.workspace_dir.join("lock");
            let lock_file = match lock::open_or_create_lock_file(
                &discovered.workspace_dir,
                &lock_path,
                lock_access,
                check_owner,
            ) {
                Ok(file) => file,
                Err(CliError::Io { ref source, .. })
                    if source.kind() == io::ErrorKind::NotFound =>
                {
                    let mut fixed_mode = |_: &Path, _: &Path| mode;
                    return match Self::try_open_at_root(
                        &discovered.root,
                        &mut fixed_mode,
                        lock_timeout,
                        command,
                        OplogCheck::Defer,
                        check_owner,
                    )? {
                        Some(repo) => Ok(repo),
                        None => Err(CliError::NoRepository),
                    };
                }
                Err(e) => return Err(e),
            };

            let workspace_name = match verified.workspace_kind {
                DiscoveredWorkspaceKind::Primary => DEFAULT_WORKSPACE_NAME.to_owned(),
                DiscoveredWorkspaceKind::Secondary { name } => name,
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

        match Self::try_open_at_root(
            &discovered.root,
            &mut select_mode_once,
            lock_timeout,
            command,
            OplogCheck::Defer,
            check_owner,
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
        select_mode: &mut impl FnMut(&Path, &Path) -> LockMode,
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
        // Probe `.ord/config` before `.ord/workspace` (see
        // `discover_repo_checked_with_owner` for the secondary-workspace invariant).
        let config_path = dir.join("config");
        let (config_file, config_meta) = match open_file_nofollow(&config_path, FileAccess::Read) {
            Ok(opened) => opened,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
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

        let mode = select_mode(&dir, &dir);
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
mod secondary_tests;
#[cfg(test)]
pub(crate) mod tests;
