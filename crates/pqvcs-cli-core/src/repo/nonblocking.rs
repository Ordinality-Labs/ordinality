//! Non-blocking read-only repository open and `.ord/lock` probe helpers.

use std::fs::{self, TryLockError};
use std::io;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use pqvcs_kernel_store::FsStore;

use super::discovered::DiscoveredWorkspaceKind;
#[cfg(unix)]
use super::require_owner;
#[cfg(windows)]
use super::WindowsOwnerChecker;
use super::{
    check_file_owner, check_oplog_owner, normalize_cwd, open_file_nofollow, probe_repo_dir,
    read_config_from_file, DiscoveredRepo, FileAccess, OwnerCheckSubject, Repo,
    VerifiedRepoDiscovery, DEFAULT_WORKSPACE_NAME, REPO_DIR,
};
use crate::error::CliError;

/// How a command holds the repository lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    /// Exclusive: the command writes the repository.
    Write,
    /// Shared: `log`, `who` and `verify`.
    Read,
}

/// Outcome of a non-blocking shared lock probe on `.ord/lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockProbeStatus {
    /// Shared lock was acquired without blocking; no active writer holds `.ord/lock`.
    Available,
    /// Another process currently holds an exclusive write lock on `.ord/lock`.
    WriterActive,
    /// The `.ord/lock` file is missing.
    Missing,
}

impl Repo {
    /// Opens the repository nearest to `cwd` in strictly read-only mode without
    /// blocking on `.ord/lock`.
    ///
    /// Probes `.ord/lock` once with a non-blocking shared lock (`try_lock_shared`).
    /// If another process holds an exclusive write lock (`WouldBlock`) or `.ord/lock`
    /// is missing, returns the read-only `Repo` along with the corresponding
    /// [`LockProbeStatus`] so diagnostic commands like `ord doctor` never hang
    /// behind an active writer.
    pub fn open_read_only_nonblocking(cwd: &Path) -> Result<(Self, LockProbeStatus), CliError> {
        #[cfg(unix)]
        let uid = rustix::process::geteuid().as_raw();
        #[cfg(unix)]
        let check_owner = |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
        #[cfg(windows)]
        let checker = WindowsOwnerChecker::current_process();
        #[cfg(windows)]
        let check_owner = |path: &Path, file: &std::fs::File| checker.check_handle(path, file);
        #[cfg(not(any(unix, windows)))]
        let check_owner = |_: &Path, _: &fs::Metadata| Ok(());
        Self::open_read_only_nonblocking_checked(cwd, check_owner)
    }

    /// Opens an already-discovered repository directly at `discovered.root` in
    /// strictly read-only mode without blocking on `.ord/lock` or re-walking
    /// ancestor directories.
    ///
    /// When `verified` is `Some`, consumes the one-shot discovery handoff to
    /// skip repeated owner-context lookup, `.ord` probes, `.ord/workspace`
    /// reads, `.ord` ownership checks, and (when captured) `.ord/config`
    /// reopen/ownership checks while preserving [`LockProbeStatus`] semantics.
    pub fn open_discovered_read_only_nonblocking(
        discovered: &DiscoveredRepo,
        verified: Option<VerifiedRepoDiscovery>,
    ) -> Result<(Self, LockProbeStatus), CliError> {
        if let Some(verified) = verified {
            #[cfg(unix)]
            let uid = verified.owner().uid;
            #[cfg(unix)]
            let mut check_owner =
                |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
            #[cfg(windows)]
            let checker = verified.owner().checker.clone();
            #[cfg(windows)]
            let mut check_owner =
                |path: &Path, file: &std::fs::File| checker.check_handle(path, file);
            #[cfg(not(any(unix, windows)))]
            let mut check_owner = |_: &Path, _: &fs::Metadata| Ok(());

            return Self::open_discovered_read_only_nonblocking_with_checker(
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
        let mut check_owner = |path: &Path, file: &std::fs::File| checker.check_handle(path, file);
        #[cfg(not(any(unix, windows)))]
        let mut check_owner = |_: &Path, _: &fs::Metadata| Ok(());

        Self::open_discovered_read_only_nonblocking_with_checker(discovered, None, &mut check_owner)
    }

    pub(super) fn open_discovered_read_only_nonblocking_with_checker(
        discovered: &DiscoveredRepo,
        verified: Option<VerifiedRepoDiscovery>,
        check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<(Self, LockProbeStatus), CliError> {
        if let Some(verified) = verified {
            let (workspace_kind, _owner, config_file) = verified.into_parts();
            let config_path = discovered.repo_dir.join("config");
            let config_file = match config_file {
                Some(file) => file,
                None => {
                    let (file, meta) = match open_file_nofollow(&config_path, FileAccess::Read) {
                        Ok(opened) => opened,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            return match Self::try_open_at_root_read_only_nonblocking(
                                &discovered.root,
                                check_owner,
                            )? {
                                Some(opened) => Ok(opened),
                                None => Err(CliError::NoRepository),
                            };
                        }
                        Err(e) => return Err(CliError::io(&config_path, e)),
                    };
                    check_file_owner(&config_path, &file, &meta, check_owner)?;
                    file
                }
            };
            check_oplog_owner(&discovered.repo_dir.join("oplog"), check_owner)?;
            let workspace_name = match workspace_kind {
                DiscoveredWorkspaceKind::Primary => DEFAULT_WORKSPACE_NAME.to_owned(),
                DiscoveredWorkspaceKind::Secondary { name } => name,
            };
            let config = read_config_from_file(&config_path, config_file)?;
            let lock_path = discovered.workspace_dir.join("lock");
            let (lock, probe_status) = probe_lock_file_nonblocking(&lock_path, check_owner)?;
            let repo = Self {
                root: discovered.root.clone(),
                dir: discovered.repo_dir.clone(),
                workspace_dir: discovered.workspace_dir.clone(),
                workspace_name,
                store: FsStore::new(&discovered.repo_dir, config.hash),
                config,
                mode: LockMode::Read,
                lock_info: None,
                _lock: lock,
                oplog_owner_checked: AtomicBool::new(true),
            };
            return Ok((repo, probe_status));
        }

        match Self::try_open_at_root_read_only_nonblocking(&discovered.root, check_owner)? {
            Some(opened) => Ok(opened),
            None => Err(CliError::NoRepository),
        }
    }

    fn open_read_only_nonblocking_checked(
        cwd: &Path,
        mut check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<(Self, LockProbeStatus), CliError> {
        let cwd = normalize_cwd(cwd)?;
        for root in cwd.ancestors() {
            if let Some(opened) =
                Self::try_open_at_root_read_only_nonblocking(root, &mut check_owner)?
            {
                return Ok(opened);
            }
        }
        Err(CliError::NoRepository)
    }

    fn try_open_at_root_read_only_nonblocking(
        root: &Path,
        check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Option<(Self, LockProbeStatus)>, CliError> {
        let dir = root.join(REPO_DIR);
        let Some(dir_subject) = probe_repo_dir(&dir) else {
            return Ok(None);
        };
        // Probe `.ord/config` before `.ord/workspace` so primary repositories
        // avoid a guaranteed failing `.ord/workspace` open.
        // `init_secondary_workspace` never creates `.ord/config` inside a
        // secondary `.ord` directory, so a malformed `.ord` containing both
        // files is treated as a primary repository.
        let config_path = dir.join("config");
        let (config_file, config_meta) = match open_file_nofollow(&config_path, FileAccess::Read) {
            Ok(opened) => opened,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Some(res) = crate::repo_workspace::try_open_secondary_workspace_nonblocking(
                    root,
                    &dir,
                    &dir_subject,
                    check_owner,
                ) {
                    return res.map(Some);
                }
                if fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none()) {
                    return Ok(None);
                }
                check_owner(&dir, &dir_subject)?;
                return Err(CliError::io(&config_path, e));
            }
            Err(e) => {
                check_owner(&dir, &dir_subject)?;
                return Err(CliError::io(&config_path, e));
            }
        };
        check_owner(&dir, &dir_subject)?;
        check_file_owner(&config_path, &config_file, &config_meta, check_owner)?;
        check_oplog_owner(&dir.join("oplog"), check_owner)?;

        let config = read_config_from_file(&config_path, config_file)?;
        let lock_path = dir.join("lock");
        let (lock, probe_status) = probe_lock_file_nonblocking(&lock_path, check_owner)?;
        let repo = Self {
            root: root.to_path_buf(),
            dir: dir.clone(),
            workspace_dir: dir.clone(),
            workspace_name: DEFAULT_WORKSPACE_NAME.to_owned(),
            store: FsStore::new(&dir, config.hash),
            config,
            mode: LockMode::Read,
            lock_info: None,
            _lock: lock,
            oplog_owner_checked: AtomicBool::new(true),
        };
        Ok(Some((repo, probe_status)))
    }
}

/// Strictly read-only, non-blocking shared lock probe on `lock_path`.
pub(crate) fn probe_lock_file_nonblocking(
    lock_path: &Path,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(Option<std::fs::File>, LockProbeStatus), CliError> {
    match open_file_nofollow(lock_path, FileAccess::Read) {
        Ok((lock_file, lock_meta)) => {
            check_file_owner(lock_path, &lock_file, &lock_meta, check_owner)?;
            match lock_file.try_lock_shared() {
                Ok(()) => Ok((Some(lock_file), LockProbeStatus::Available)),
                Err(TryLockError::WouldBlock) => Ok((None, LockProbeStatus::WriterActive)),
                Err(TryLockError::Error(e)) => Err(CliError::io(lock_path, e)),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((None, LockProbeStatus::Missing)),
        Err(e) => Err(CliError::io(lock_path, e)),
    }
}
