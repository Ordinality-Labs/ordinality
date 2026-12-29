//! Secondary workspace pointers, per-workspace working-copy revision tracking,
//! and short-lived shared oplog locking for [`Repo`].

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::FsStore;

use crate::error::CliError;
use crate::repo::lock::{
    check_current_owner_subject, check_file_current_owner, open_or_create_lock_file,
};
use crate::repo::nonblocking::probe_lock_file_nonblocking;
use crate::repo::{
    check_entry_owner, check_file_owner, check_oplog_owner, claim, create_flushed, exists,
    flush_dir, io_err, lock_open_file, make_init_dir, not_repo_dir_error, open_file_nofollow,
    probe_repo_dir, read_config_from_file, resolve_lock_wait, set_metadata_entries_owner,
    set_metadata_entry_owner, unclaim, validate_repo_owner, write_lock_info, LockMode,
    LockProbeStatus, OplogCheck, Repo, DEFAULT_WORKSPACE_NAME, FORMAT, LOCK_INFO_FILE,
    LOCK_WAIT_ENV, REPO_DIR,
};
use crate::temp_name;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileAccess {
    Read,
    ReadWrite,
    #[cfg(windows)]
    SecurityOnly,
}

#[cfg(not(windows))]
pub(crate) type OwnerCheckSubject = fs::Metadata;
#[cfg(windows)]
pub(crate) type OwnerCheckSubject = File;

/// File inside a secondary workspace's `.ord` directory pointing to the primary `.ord`.
pub(crate) const WORKSPACE_POINTER_FILE: &str = "workspace";
/// Local file inside `<workspace>/.ord` tracking the last checked-out working-copy revision.
pub(crate) const WC_REV_FILE: &str = "wc-rev";
/// Short-lived shared oplog lock file inside the primary `.ord` directory.
pub(crate) const OPLOG_LOCK_FILE: &str = "oplog.lock";
/// Maximum bytes read from `.ord/workspace` or `.ord/wc-rev`.
pub(crate) const MAX_WORKSPACE_FILE_LEN: u64 = 4096;

pub(crate) struct OpenedRepoFiles {
    pub(crate) config_path: PathBuf,
    pub(crate) config_file: File,
    pub(crate) lock_path: PathBuf,
    pub(crate) lock_file: File,
}

/// Holds the short-lived shared oplog lock (`.ord/oplog.lock`) until dropped,
/// or acts as a no-op guard when a primary single-workspace handle already
/// holds `.ord/lock` in a compatible mode.
#[derive(Debug)]
pub(crate) struct OplogLockGuard {
    _file: Option<File>,
}

impl Drop for OplogLockGuard {
    fn drop(&mut self) {
        if let Some(file) = self._file.take() {
            let _ = file.unlock();
        }
    }
}

#[cfg(test)]
impl OplogLockGuard {
    pub(crate) const fn is_holding_lock(&self) -> bool {
        self._file.is_some()
    }
}

/// Parsed `.ord/workspace` pointer file in a secondary workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkspacePointer {
    /// The workspace's unique name (never `"default"`).
    pub(crate) name: String,
    /// Absolute path to the primary repository's `.ord` directory.
    pub(crate) primary: PathBuf,
}

impl WorkspacePointer {
    /// Renders the pointer file in strict key-value format.
    pub(crate) fn render(&self) -> String {
        format!(
            "format = {FORMAT}\nname = {}\nprimary = {}\n",
            self.name,
            self.primary.to_string_lossy()
        )
    }

    /// Parses a `.ord/workspace` pointer file.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, CliError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| CliError::Workspace("invalid UTF-8 in .ord/workspace".to_owned()))?;
        let mut format = None;
        let mut name = None;
        let mut primary = None;
        for line in text.lines() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once(" = ") else {
                return Err(CliError::Workspace(
                    "malformed line in .ord/workspace".to_owned(),
                ));
            };
            match key {
                "format" => {
                    if format.is_some() {
                        return Err(CliError::Workspace(
                            "duplicate 'format' in .ord/workspace".to_owned(),
                        ));
                    }
                    let parsed: u64 = value.parse().map_err(|_| {
                        CliError::Workspace("invalid format version in .ord/workspace".to_owned())
                    })?;
                    if parsed != FORMAT {
                        return Err(CliError::Workspace(format!(
                            "unsupported workspace pointer format {parsed}"
                        )));
                    }
                    format = Some(parsed);
                }
                "name" => {
                    if name.is_some() {
                        return Err(CliError::Workspace(
                            "duplicate 'name' in .ord/workspace".to_owned(),
                        ));
                    }
                    Repo::validate_workspace_name(value)?;
                    name = Some(value.to_owned());
                }
                "primary" => {
                    if primary.is_some() {
                        return Err(CliError::Workspace(
                            "duplicate 'primary' in .ord/workspace".to_owned(),
                        ));
                    }
                    if value.is_empty() || value.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
                    {
                        return Err(CliError::Workspace(
                            "invalid 'primary' path in .ord/workspace".to_owned(),
                        ));
                    }
                    primary = Some(PathBuf::from(value));
                }
                other => {
                    return Err(CliError::Workspace(format!(
                        "unknown key '{other}' in .ord/workspace"
                    )));
                }
            }
        }
        if format.is_none() {
            return Err(CliError::Workspace(
                "missing 'format' in .ord/workspace".to_owned(),
            ));
        }
        let name =
            name.ok_or_else(|| CliError::Workspace("missing 'name' in .ord/workspace".to_owned()))?;
        let primary = primary
            .ok_or_else(|| CliError::Workspace("missing 'primary' in .ord/workspace".to_owned()))?;
        Ok(Self { name, primary })
    }
}

/// Reads and parses an already-opened `.ord/workspace` pointer file.
pub(crate) fn read_workspace_pointer_from_file(
    path: &Path,
    file: File,
) -> Result<WorkspacePointer, CliError> {
    #[cfg(test)]
    crate::repo::discovered::tests::test_hooks::record_workspace_pointer_read();
    let mut bytes = Vec::new();
    file.take(MAX_WORKSPACE_FILE_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| io_err(path, e))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_WORKSPACE_FILE_LEN) {
        return Err(CliError::Workspace(".ord/workspace is too long".to_owned()));
    }
    WorkspacePointer::parse(&bytes)
}

pub(crate) fn try_discover_secondary_workspace_dir(
    dir: &Path,
    dir_subject: &OwnerCheckSubject,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Option<Result<(WorkspacePointer, File), CliError>> {
    let ws_path = dir.join(WORKSPACE_POINTER_FILE);
    let (ws_file, ws_meta) = open_file_nofollow(&ws_path, FileAccess::Read).ok()?;
    Some(discover_secondary_workspace_dir(
        dir,
        dir_subject,
        &ws_path,
        ws_file,
        &ws_meta,
        check_owner,
    ))
}

fn discover_secondary_workspace_dir(
    dir: &Path,
    dir_subject: &OwnerCheckSubject,
    ws_path: &Path,
    ws_file: File,
    ws_meta: &fs::Metadata,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(WorkspacePointer, File), CliError> {
    check_owner(dir, dir_subject)?;
    check_file_owner(ws_path, &ws_file, ws_meta, check_owner)?;
    let pointer = read_workspace_pointer_from_file(ws_path, ws_file)?;
    let primary_dir = &pointer.primary;
    let Some(primary_subject) = probe_repo_dir(primary_dir) else {
        return Err(not_repo_dir_error(primary_dir));
    };
    check_owner(primary_dir, &primary_subject)?;
    let config_path = primary_dir.join("config");
    let (config_file, config_meta) =
        open_file_nofollow(&config_path, FileAccess::Read).map_err(|e| io_err(&config_path, e))?;
    check_file_owner(&config_path, &config_file, &config_meta, check_owner)?;
    check_entry_owner(&dir.join("lock"), true, check_owner)?;
    check_oplog_owner(&primary_dir.join("oplog"), check_owner)?;
    Ok((pointer, config_file))
}

pub(crate) fn try_open_secondary_workspace_nonblocking(
    root: &Path,
    dir: &Path,
    dir_subject: &OwnerCheckSubject,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Option<Result<(Repo, LockProbeStatus), CliError>> {
    let ws_path = dir.join(WORKSPACE_POINTER_FILE);
    let (ws_file, ws_meta) = open_file_nofollow(&ws_path, FileAccess::Read).ok()?;
    Some(open_secondary_workspace_nonblocking(
        root,
        dir,
        dir_subject,
        &ws_path,
        ws_file,
        &ws_meta,
        check_owner,
    ))
}

fn open_secondary_workspace_nonblocking(
    root: &Path,
    dir: &Path,
    dir_subject: &OwnerCheckSubject,
    ws_path: &Path,
    ws_file: File,
    ws_meta: &fs::Metadata,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(Repo, LockProbeStatus), CliError> {
    check_owner(dir, dir_subject)?;
    check_file_owner(ws_path, &ws_file, ws_meta, check_owner)?;
    let pointer = read_workspace_pointer_from_file(ws_path, ws_file)?;
    let primary_dir = pointer.primary;
    let Some(primary_subject) = probe_repo_dir(&primary_dir) else {
        return Err(not_repo_dir_error(&primary_dir));
    };
    check_owner(&primary_dir, &primary_subject)?;

    let config_path = primary_dir.join("config");
    let (config_file, config_meta) =
        open_file_nofollow(&config_path, FileAccess::Read).map_err(|e| io_err(&config_path, e))?;
    check_file_owner(&config_path, &config_file, &config_meta, check_owner)?;
    check_oplog_owner(&primary_dir.join("oplog"), check_owner)?;

    let config = read_config_from_file(&config_path, config_file)?;
    let lock_path = dir.join("lock");
    let (lock, probe_status) = probe_lock_file_nonblocking(&lock_path, check_owner)?;
    let repo = Repo {
        root: root.to_path_buf(),
        dir: primary_dir.clone(),
        workspace_dir: dir.to_path_buf(),
        workspace_name: pointer.name,
        store: FsStore::new(&primary_dir, config.hash),
        config,
        mode: LockMode::Read,
        lock_info: None,
        _lock: lock,
        oplog_owner_checked: AtomicBool::new(true),
        #[cfg(target_os = "linux")]
        defer_staging_sync: false,
    };
    Ok((repo, probe_status))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_open_secondary_workspace(
    root: &Path,
    dir: &Path,
    dir_subject: &OwnerCheckSubject,
    select_mode: &mut impl FnMut(&Path) -> LockMode,
    lock_timeout: Option<Duration>,
    command: Option<&str>,
    oplog_check: OplogCheck,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Option<Result<Repo, CliError>> {
    let ws_path = dir.join(WORKSPACE_POINTER_FILE);
    let (ws_file, ws_meta) = open_file_nofollow(&ws_path, FileAccess::Read).ok()?;
    Some(open_secondary_workspace(
        root,
        dir,
        dir_subject,
        &ws_path,
        ws_file,
        &ws_meta,
        select_mode,
        lock_timeout,
        command,
        oplog_check,
        check_owner,
    ))
}

#[allow(clippy::too_many_arguments)]
fn open_secondary_workspace(
    root: &Path,
    dir: &Path,
    dir_subject: &OwnerCheckSubject,
    ws_path: &Path,
    ws_file: File,
    ws_meta: &fs::Metadata,
    select_mode: &mut impl FnMut(&Path) -> LockMode,
    lock_timeout: Option<Duration>,
    command: Option<&str>,
    oplog_check: OplogCheck,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<Repo, CliError> {
    check_owner(dir, dir_subject)?;
    check_file_owner(ws_path, &ws_file, ws_meta, check_owner)?;
    let pointer = read_workspace_pointer_from_file(ws_path, ws_file)?;
    let primary_dir = pointer.primary;
    let Some(primary_subject) = probe_repo_dir(&primary_dir) else {
        return Err(not_repo_dir_error(&primary_dir));
    };
    check_owner(&primary_dir, &primary_subject)?;

    let config_path = primary_dir.join("config");
    let (config_file, config_meta) =
        open_file_nofollow(&config_path, FileAccess::Read).map_err(|e| io_err(&config_path, e))?;
    check_file_owner(&config_path, &config_file, &config_meta, check_owner)?;

    let mode = select_mode(dir);
    let lock_access = match mode {
        LockMode::Write => FileAccess::ReadWrite,
        LockMode::Read => FileAccess::Read,
    };
    let lock_path = dir.join("lock");
    let lock_file = open_or_create_lock_file(dir, &lock_path, lock_access, check_owner)?;

    if oplog_check == OplogCheck::Verify {
        check_oplog_owner(&primary_dir.join("oplog"), check_owner)?;
    }

    Repo::finish_open(
        root,
        &primary_dir,
        dir,
        pointer.name,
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
}

impl Repo {
    /// Same as [`Repo::open_with_options`], but defers `.ord/oplog` ownership
    /// and reparse-point verification until [`Repo::verify_oplog_owner`] is
    /// called (for example by `OpIndex::open` or `OpIndex::open_read_only`).
    ///
    /// Intended for commands that only inspect or update configuration and
    /// preferences and never touch `.ord/oplog`.
    pub fn open_without_oplog_check_with_options(
        cwd: &Path,
        mode: LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
    ) -> Result<Self, CliError> {
        Self::open_with_options_and_oplog_check(
            cwd,
            |_| mode,
            lock_timeout,
            command,
            OplogCheck::Defer,
        )
    }

    /// Opens the repository nearest to `cwd` in a single discovery pass,
    /// selecting the [`LockMode`] via `select_mode` once the shared `.ord`
    /// directory is located (before opening or acquiring `.ord/lock`), while
    /// deferring `.ord/oplog` ownership verification until
    /// [`Repo::verify_oplog_owner`] is called.
    pub fn open_without_oplog_check_with_mode_selector(
        cwd: &Path,
        select_mode: impl FnOnce(&Path) -> LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
    ) -> Result<Self, CliError> {
        Self::open_with_options_and_oplog_check(
            cwd,
            select_mode,
            lock_timeout,
            command,
            OplogCheck::Defer,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_open(
        root: &Path,
        shared_dir: &Path,
        workspace_dir: &Path,
        workspace_name: String,
        files: OpenedRepoFiles,
        mode: LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
        oplog_owner_checked: bool,
    ) -> Result<Self, CliError> {
        // Config first, so a repository that must not run is refused without
        // waiting for its lock.
        let config = read_config_from_file(&files.config_path, files.config_file)?;
        let wait = resolve_lock_wait(
            lock_timeout,
            crate::env::var(LOCK_WAIT_ENV).ok().as_deref(),
            config.lock_timeout_ms,
        );
        let lock_info_path = workspace_dir.join(LOCK_INFO_FILE);
        let lock = lock_open_file(
            &files.lock_path,
            &lock_info_path,
            files.lock_file,
            mode,
            wait,
        )?;
        let lock_info = if mode == LockMode::Write {
            write_lock_info(&lock_info_path, command)
        } else {
            None
        };
        Ok(Self {
            root: root.to_path_buf(),
            dir: shared_dir.to_path_buf(),
            workspace_dir: workspace_dir.to_path_buf(),
            workspace_name,
            store: FsStore::new(shared_dir, config.hash),
            config,
            mode,
            lock_info,
            _lock: Some(lock),
            oplog_owner_checked: AtomicBool::new(oplog_owner_checked),
            #[cfg(target_os = "linux")]
            defer_staging_sync: false,
        })
    }

    /// The implicit primary workspace name.
    pub const DEFAULT_WORKSPACE_NAME: &'static str = DEFAULT_WORKSPACE_NAME;

    /// Validates a secondary workspace name.
    pub fn validate_workspace_name(name: &str) -> Result<(), CliError> {
        if name.is_empty() {
            return Err(CliError::Workspace(
                "workspace name must not be empty".to_owned(),
            ));
        }
        if name == DEFAULT_WORKSPACE_NAME {
            return Err(CliError::Workspace(
                "workspace name 'default' is reserved for the primary workspace".to_owned(),
            ));
        }
        if name == "."
            || name == ".."
            || name.bytes().any(|b| {
                b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b':' | b'*' | b'?' | b'"')
            })
        {
            return Err(CliError::Workspace(format!(
                "invalid workspace name '{}'",
                crate::display::escape(name.as_bytes())
            )));
        }
        Ok(())
    }

    /// Creates a secondary workspace `.ord` directory inside `ws_root` pointing
    /// at `primary_dir` (the primary repository's `.ord` directory), built
    /// atomically via a temporary directory and rename, and returns it opened
    /// for writing.
    pub fn init_secondary_workspace(
        ws_root: &Path,
        name: &str,
        primary_dir: &Path,
        initial_rev: &ObjectId,
    ) -> Result<Self, CliError> {
        Self::validate_workspace_name(name)?;
        let ws_root = std::path::absolute(ws_root).map_err(|e| io_err(ws_root, e))?;
        let primary_dir = std::path::absolute(primary_dir).map_err(|e| io_err(primary_dir, e))?;
        let target = ws_root.join(REPO_DIR);
        if exists(&target)? {
            return Err(CliError::RepositoryExists(target));
        }
        let temp = make_init_dir(&ws_root)?;
        let pointer = WorkspacePointer {
            name: name.to_owned(),
            primary: primary_dir.clone(),
        };
        let built = (|| -> Result<(), CliError> {
            create_flushed(
                &temp.join(WORKSPACE_POINTER_FILE),
                pointer.render().as_bytes(),
            )?;
            create_flushed(&temp.join("lock"), b"")?;
            create_flushed(
                &temp.join(WC_REV_FILE),
                format!("{}\n", initial_rev.render()).as_bytes(),
            )?;
            create_flushed(&temp.join("head"), b"detached\n")?;
            flush_dir(&temp)?;
            set_metadata_entries_owner(
                &temp,
                &[WORKSPACE_POINTER_FILE, "lock", WC_REV_FILE, "head"],
            )?;
            validate_repo_owner(&primary_dir)?;
            let oplog_lock_path = primary_dir.join(OPLOG_LOCK_FILE);
            match File::create_new(&oplog_lock_path) {
                Ok(created) => {
                    created
                        .sync_all()
                        .map_err(|e| io_err(&oplog_lock_path, e))?;
                    flush_dir(&primary_dir)?;
                    set_metadata_entries_owner(&primary_dir, &[OPLOG_LOCK_FILE])?;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(io_err(&oplog_lock_path, e)),
            }
            claim(&target)?;
            match pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target) {
                Ok(()) => flush_dir(&ws_root),
                Err(source) => {
                    unclaim(&target);
                    if exists(&target)? {
                        Err(CliError::RepositoryExists(target.clone()))
                    } else {
                        Err(io_err(&target, source))
                    }
                }
            }
        })();
        if let Err(e) = built {
            let _ = crate::helpers::remove_dir_tree_no_follow(&temp);
            return Err(e);
        }
        Self::open(&ws_root, LockMode::Write)
    }

    /// Atomically updates `<workspace_dir>/workspace` with a new workspace name
    /// pointing at `primary_dir`.
    pub fn write_workspace_pointer(
        workspace_dir: &Path,
        name: &str,
        primary_dir: &Path,
    ) -> Result<(), CliError> {
        Self::validate_workspace_name(name)?;
        let primary_dir = std::path::absolute(primary_dir).map_err(|e| io_err(primary_dir, e))?;
        let pointer = WorkspacePointer {
            name: name.to_owned(),
            primary: primary_dir,
        };
        let target = workspace_dir.join(WORKSPACE_POINTER_FILE);
        let (temp, mut file) = temp_name::create_temp_file(workspace_dir, |suffix| {
            format!("{WORKSPACE_POINTER_FILE}.tmp-{suffix}")
        })
        .map_err(|(path, source)| io_err(&path, source))?;
        let written = file
            .write_all(pointer.render().as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = written {
            let _ = fs::remove_file(&temp);
            return Err(io_err(&target, e));
        }
        if let Err(e) = set_metadata_entry_owner(&temp) {
            let _ = fs::remove_file(&temp);
            return Err(e);
        }
        if let Err(e) = pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target) {
            let _ = fs::remove_file(&temp);
            return Err(io_err(&target, e));
        }
        flush_dir(workspace_dir)
    }

    /// This workspace's local `.ord` directory (working-copy lock, `wc-state`,
    /// `checkout-pending`, `wc-rev`). Equal to [`Self::dir`] for the primary
    /// (`default`) workspace.
    pub fn workspace_dir(&self) -> &Path {
        &self.workspace_dir
    }

    /// The name of this workspace (`"default"` for the primary workspace).
    pub fn workspace_name(&self) -> &str {
        &self.workspace_name
    }

    /// Whether this handle was opened from a secondary workspace.
    pub fn is_secondary_workspace(&self) -> bool {
        self.workspace_dir != self.dir
    }

    /// Resolves this workspace's working-copy revision from `view`.
    /// Returns [`CliError::WorkspaceForgotten`] if a secondary workspace is no
    /// longer present in `view`.
    pub fn workspace_working_copy<'a>(&self, view: &'a View) -> Result<&'a ObjectId, CliError> {
        view.workspace(self.workspace_name.as_bytes())
            .ok_or_else(|| CliError::WorkspaceForgotten(self.workspace_name.clone()))
    }

    /// Reads `<workspace>/.ord/wc-rev`, returning `None` if the file does not
    /// exist yet (e.g. a single-workspace repository created before multi-workspace
    /// tracking).
    pub fn read_wc_rev(&self) -> Result<Option<ObjectId>, CliError> {
        let path = self.workspace_dir.join(WC_REV_FILE);
        let (file, _) = match open_file_nofollow(&path, FileAccess::Read) {
            Ok(opened) => opened,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(&path, e)),
        };
        let mut bytes = Vec::new();
        file.take(MAX_WORKSPACE_FILE_LEN.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| io_err(&path, e))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| CliError::corrupt_local_metadata(&path, "corrupt .ord/wc-rev"))?
            .trim();
        let id = ObjectId::parse(text).map_err(|_| {
            CliError::corrupt_local_metadata(&path, format!("corrupt .ord/wc-rev: '{text}'"))
        })?;
        Ok(Some(id))
    }

    /// Atomically writes `<workspace>/.ord/wc-rev` to `rev`.
    pub fn write_wc_rev(&self, rev: &ObjectId) -> Result<(), CliError> {
        if let Ok(Some(existing)) = self.read_wc_rev()
            && existing == *rev
        {
            return Ok(());
        }
        let target = self.workspace_dir.join(WC_REV_FILE);
        let (temp, mut file) = temp_name::create_temp_file(&self.workspace_dir, |suffix| {
            format!("{WC_REV_FILE}.tmp-{suffix}")
        })
        .map_err(|(path, source)| io_err(&path, source))?;
        let content = format!("{}\n", rev.render());
        let written = file
            .write_all(content.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        let renamed =
            written.and_then(|()| pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target));
        if let Err(e) = renamed {
            let _ = fs::remove_file(&temp);
            return Err(io_err(&target, e));
        }
        flush_dir(&self.workspace_dir)
    }

    /// Atomically writes `<workspace>/.ord/wc-rev` to `rev` without per-file
    /// or per-directory fsyncs, for callers that immediately issue a coalesced
    /// `syncfs(2)` barrier on Linux.
    #[cfg(target_os = "linux")]
    pub(crate) fn write_wc_rev_nosync(&self, rev: &ObjectId) -> Result<(), CliError> {
        let target = self.workspace_dir.join(WC_REV_FILE);
        let (temp, mut file) = temp_name::create_temp_file(&self.workspace_dir, |suffix| {
            format!("{WC_REV_FILE}.tmp-{suffix}")
        })
        .map_err(|(path, source)| io_err(&path, source))?;
        let content = format!("{}\n", rev.render());
        let written = file.write_all(content.as_bytes());
        drop(file);
        let renamed =
            written.and_then(|()| pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target));
        if let Err(e) = renamed {
            let _ = fs::remove_file(&temp);
            return Err(io_err(&target, e));
        }
        Ok(())
    }

    /// Returns the active workspace's working-copy revision from `view`,
    /// failing with [`CliError::StaleWorkspace`] if `.ord/wc-rev` disagrees.
    pub fn checked_workspace_working_copy<'a>(
        &self,
        view: &'a View,
    ) -> Result<&'a ObjectId, CliError> {
        let ws_rev = self.workspace_working_copy(view)?;
        if let Some(local_rev) = self.read_wc_rev()?
            && local_rev != *ws_rev
        {
            return Err(CliError::StaleWorkspace {
                workspace: self.workspace_name().to_owned(),
            });
        }
        Ok(ws_rev)
    }

    /// Returns a copy of `view` with the active workspace's revision updated to `rev`.
    pub fn with_workspace_revision(&self, view: &View, rev: ObjectId) -> Result<View, CliError> {
        Ok(view.with_workspace_revision(self.workspace_name().as_bytes(), rev)?)
    }

    /// Best-effort sync of `.ord/wc-rev` from a stored `View` object id.
    pub fn sync_wc_rev_from_view_id(&self, view_id: Option<&ObjectId>) {
        if let Some(ws_rev) = view_id
            .and_then(|id| self.store().get(id).ok())
            .and_then(|bytes| View::decode(&bytes).ok())
            .and_then(|view| self.workspace_working_copy(&view).ok().cloned())
        {
            let _ = self.write_wc_rev(&ws_rev);
        }
    }

    /// Verifies ownership of an already-opened `.ord/oplog` handle and its
    /// metadata if oplog verification was deferred when this [`Repo`] was opened.
    pub(crate) fn verify_opened_oplog_owner(
        &self,
        path: &Path,
        file: &File,
        metadata: &fs::Metadata,
    ) -> io::Result<()> {
        if self.oplog_owner_checked.load(Ordering::Acquire) {
            return Ok(());
        }
        let res = check_file_current_owner(path, file, metadata);
        if let Err(err) = res {
            return Err(match err {
                CliError::Io { source, .. } => source,
                other => io::Error::other(other.to_string()),
            });
        }
        self.oplog_owner_checked.store(true, Ordering::Release);
        Ok(())
    }

    /// Whether this primary-workspace handle can skip `.ord/oplog.lock` when it
    /// does not exist: either it already holds `.ord/lock` in a mode compatible
    /// with `mode`, or it is a non-blocking read-only probe (`_lock: None`,
    /// `LockMode::Read`) that must not block on or require `.ord/lock`.
    fn can_skip_missing_oplog_lock(&self, mode: LockMode) -> bool {
        !self.is_secondary_workspace()
            && matches!(
                (self.mode, mode),
                (LockMode::Write, _) | (LockMode::Read, LockMode::Read)
            )
    }

    /// Acquires the short-lived shared oplog lock (`.ord/oplog.lock`) in the
    /// primary `.ord` directory so concurrent workspaces can scan independently
    /// and serialize only around oplog reads/appends.
    pub(crate) fn lock_oplog(&self, mode: LockMode) -> Result<OplogLockGuard, CliError> {
        self.lock_oplog_checked(mode, check_current_owner_subject)
    }

    pub(crate) fn lock_oplog_checked(
        &self,
        mode: LockMode,
        mut check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<OplogLockGuard, CliError> {
        let path = self.dir.join(OPLOG_LOCK_FILE);
        let access = match mode {
            LockMode::Write => FileAccess::ReadWrite,
            LockMode::Read => FileAccess::Read,
        };
        let file = match open_file_nofollow(&path, access) {
            Ok((f, meta)) => {
                check_file_owner(&path, &f, &meta, &mut check_owner)?;
                f
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if self.can_skip_missing_oplog_lock(mode) {
                    return Ok(OplogLockGuard { _file: None });
                }
                if mode == LockMode::Write {
                    open_or_create_lock_file(&self.dir, &path, access, &mut check_owner)?
                } else {
                    // Secondary workspace without oplog.lock: fall back to shared
                    // lock on primary `.ord/lock`.
                    let fallback = self.dir.join("lock");
                    let (f, meta) = open_file_nofollow(&fallback, FileAccess::Read)
                        .map_err(|oe| io_err(&fallback, oe))?;
                    check_file_owner(&fallback, &f, &meta, &mut check_owner)?;
                    let wait = resolve_lock_wait(
                        None,
                        crate::env::var(LOCK_WAIT_ENV).ok().as_deref(),
                        self.config.lock_timeout_ms,
                    );
                    let lock_info_path = self.dir.join(LOCK_INFO_FILE);
                    let locked =
                        lock_open_file(&fallback, &lock_info_path, f, LockMode::Read, wait)?;
                    return Ok(OplogLockGuard {
                        _file: Some(locked),
                    });
                }
            }
            Err(e) => return Err(io_err(&path, e)),
        };
        let wait = resolve_lock_wait(
            None,
            crate::env::var(LOCK_WAIT_ENV).ok().as_deref(),
            self.config.lock_timeout_ms,
        );
        let oplog_lock_info_path = self.dir.join("oplog.lock.info");
        let locked = lock_open_file(&path, &oplog_lock_info_path, file, mode, wait)?;
        Ok(OplogLockGuard {
            _file: Some(locked),
        })
    }
}
