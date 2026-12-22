//! The repository layout, config, lock and discovery (Requirement 6).
//!
//! [`Repo::init`] builds the whole layout in `<root>/.sor-init-<random>` and
//! renames it to `<root>/.sor`, so a crash never leaves a half-made `.sor`.
//! [`Repo::open`] walks up to the nearest `.sor`, parses `.sor/config`
//! strictly and takes the lock on `.sor/lock`.
//!
//! The init Operation, the signer file and the device key belong to later
//! tasks (6.2, 6.3, 9.1): this module builds the empty layout only.

use std::borrow::Cow;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, File, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{ChangeId, View};
use pqvcs_kernel::store::FsStore;

use crate::error::CliError;
use crate::temp_name;
use crate::wc::portable::{NameFolding, Normalization};

/// The repository directory's name (`Repo_Dir`).
pub(crate) const REPO_DIR: &str = ".sor";
/// Pointer file inside a secondary workspace's local `.sor` directory.
pub(crate) const WORKSPACE_POINTER_FILE: &str = "workspace";
/// Subdirectory inside the shared `.sor` directory holding per-workspace state.
pub(crate) const WORKSPACES_DIR: &str = "workspaces";
/// Per-workspace active-run lock file name inside `workspaces/<name>/`.
pub(crate) const ACTIVE_RUN_FILE: &str = "active-run";
/// Per-workspace recorded root path file inside `workspaces/<name>/`.
pub(crate) const WORKSPACE_ROOT_FILE: &str = "root";
/// Maximum length of a workspace pointer file.
const MAX_WORKSPACE_POINTER_LEN: u64 = 4096;
/// Prefix of the temporary directory `init` builds in.
const INIT_PREFIX: &str = ".sor-init-";
/// The only `format` value this build knows.
const FORMAT: u64 = 1;
/// `max_new_file_size` when `ord init` writes the config (Requirement 6.2).
pub const DEFAULT_MAX_NEW_FILE_SIZE: u64 = 1_048_576;
/// A config longer than this is refused unread: the real one is under 200 bytes.
const MAX_CONFIG_LEN: u64 = 4096;
/// Pre-sized buffer capacity for reading `config` (`MAX_CONFIG_LEN + 1`).
const CONFIG_READ_CAP: usize = 4097;
const _: () = assert!(CONFIG_READ_CAP as u64 == MAX_CONFIG_LEN.saturating_add(1));
/// How long a command waits for the lock (Requirement 6.8).
const LOCK_WAIT: Duration = Duration::from_secs(30);
/// How often a waiting command retries the lock.
const LOCK_POLL: Duration = Duration::from_millis(100);
/// Test-only: the lock wait in milliseconds, in place of 30 seconds.
pub const LOCK_WAIT_ENV: &str = "ORD_TEST_LOCK_WAIT_MS";

/// How a command holds the repository lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    /// Exclusive: the command writes the repository.
    Write,
    /// Shared: `log`, `who` and `verify`.
    Read,
}

/// The parsed `.sor/config` (Requirement 6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The repository format; only 1 exists.
    pub format: u64,
    /// The repository ID: 16 random bytes.
    pub repository: [u8; 16],
    /// The hash algorithm of every Object_ID.
    pub hash: HashAlgorithm,
    /// The signature profile.
    pub profile: Profile,
    /// Whether the disk treats names case-insensitively (the case probe).
    pub case_insensitive: bool,
    /// How the disk treats canonically equivalent Unicode names. Configs
    /// written before the key existed lack it; that reads as `none`.
    pub normalization: Normalization,
    /// The size above which new untracked files are skipped; 0 means no limit.
    pub max_new_file_size: u64,
    /// Optional shell command executed before `ord save` snapshots and records.
    pub pre_save_hook: Option<String>,
    /// Whether colocated repositories also execute their Git `pre-commit` hook
    /// before `ord save` (opt-in, default `false`).
    pub git_pre_commit_hook: bool,
}

impl Config {
    /// The config text: the keys of Requirement 6.2 in order, LF endings,
    /// followed by any non-default optional hook settings.
    pub fn render(&self) -> String {
        let profile = match self.profile {
            Profile::Default => "default",
            Profile::Strict => "strict",
        };
        let mut rendered = format!(
            "format = {}\nrepository = {}\nhash = {}\nprofile = {}\ncase_insensitive = {}\nnormalization = {}\nmax_new_file_size = {}\n",
            self.format,
            hex::encode(self.repository),
            self.hash.name(),
            profile,
            self.case_insensitive,
            self.normalization.as_str(),
            self.max_new_file_size,
        );
        if let Some(command) = &self.pre_save_hook {
            rendered.push_str("pre_save_hook = ");
            rendered.push_str(command);
            rendered.push('\n');
        }
        if self.git_pre_commit_hook {
            rendered.push_str("git_pre_commit_hook = true\n");
        }
        rendered
    }

    /// How names compare on the Working_Copy's disk.
    pub fn name_folding(&self) -> NameFolding {
        NameFolding {
            case: self.case_insensitive,
            normalization: self.normalization,
        }
    }

    /// Parses config text. Every key must appear exactly once as
    /// `key = value`, except `normalization`, which may be absent
    /// (`none`); unknown keys, repeated keys, unknown values and a missing
    /// final LF are errors that name the key and value (Requirements 6.2, 6.7).
    /// Never panics on any input.
    pub fn parse(bytes: &[u8]) -> Result<Self, CliError> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(bad("config", "not UTF-8"));
        };
        let Some(body) = text.strip_suffix('\n') else {
            return Err(bad("config", "no final newline"));
        };
        let mut format = None;
        let mut repository = None;
        let mut hash = None;
        let mut profile = None;
        let mut case_insensitive = None;
        let mut normalization = None;
        let mut max_new_file_size = None;
        let mut pre_save_hook = None;
        let mut git_pre_commit_hook = None;
        for line in body.split('\n') {
            let Some((key, value)) = line.split_once(" = ") else {
                return Err(bad(line, ""));
            };
            let invalid = || bad(key, value);
            let repeated = match key {
                "format" => format
                    .replace((value == "1").then_some(FORMAT).ok_or_else(invalid)?)
                    .is_some(),
                "repository" => repository
                    .replace(parse_id(value).ok_or_else(invalid)?)
                    .is_some(),
                "hash" => hash
                    .replace(HashAlgorithm::from_name(value.as_bytes()).ok_or_else(invalid)?)
                    .is_some(),
                "profile" => profile
                    .replace(match value {
                        "default" => Profile::Default,
                        "strict" => Profile::Strict,
                        _ => return Err(invalid()),
                    })
                    .is_some(),
                "case_insensitive" => case_insensitive
                    .replace(parse_bool_setting(value).ok_or_else(invalid)?)
                    .is_some(),
                "normalization" => normalization
                    .replace(match value {
                        "none" => Normalization::None,
                        "canonical" => Normalization::Canonical,
                        "hfs" => Normalization::Hfs,
                        _ => return Err(invalid()),
                    })
                    .is_some(),
                "max_new_file_size" => max_new_file_size
                    .replace(parse_size(value).ok_or_else(invalid)?)
                    .is_some(),
                "pre_save_hook" => pre_save_hook
                    .replace(parse_hook_command(value).ok_or_else(invalid)?)
                    .is_some(),
                "git_pre_commit_hook" => git_pre_commit_hook
                    .replace(parse_bool_setting(value).ok_or_else(invalid)?)
                    .is_some(),
                _ => return Err(invalid()),
            };
            if repeated {
                return Err(bad(key, value));
            }
        }
        let missing = |key: &str| bad(key, "missing");
        Ok(Self {
            format: format.ok_or_else(|| missing("format"))?,
            repository: repository.ok_or_else(|| missing("repository"))?,
            hash: hash.ok_or_else(|| missing("hash"))?,
            profile: profile.ok_or_else(|| missing("profile"))?,
            case_insensitive: case_insensitive.ok_or_else(|| missing("case_insensitive"))?,
            normalization: normalization.unwrap_or_default(),
            max_new_file_size: max_new_file_size.ok_or_else(|| missing("max_new_file_size"))?,
            pre_save_hook,
            git_pre_commit_hook: git_pre_commit_hook.unwrap_or(false),
        })
    }
}

/// A [`CliError::Config`] with `key` and `value` cut to a printable length and
/// escaped, since both come from a file that may be hostile.
pub(crate) fn bad(key: &str, value: &str) -> CliError {
    let tidy = |s: &str| s.chars().take(64).flat_map(char::escape_debug).collect();
    CliError::Config {
        key: tidy(key),
        value: tidy(value),
    }
}

/// 32 lowercase hex digits as 16 bytes.
fn parse_id(s: &str) -> Option<[u8; 16]> {
    let lower = s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let mut id = [0u8; 16];
    (lower && hex::decode_to_slice(s, &mut id).is_ok()).then_some(id)
}

/// A decimal byte count of digits only that fits a `u64`.
pub(crate) fn parse_size(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// Strict lowercase boolean (`"true"` or `"false"`).
pub(crate) fn parse_bool_setting(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// A single-line non-empty pre-save hook command without line breaks or NUL bytes.
pub(crate) fn parse_hook_command(s: &str) -> Option<String> {
    if s.trim().is_empty() || s.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return None;
    }
    Some(s.to_owned())
}

/// Validates a workspace name for CLI creation and pointer files.
///
/// Names must be 1..=64 ASCII bytes starting with an ASCII alphanumeric
/// character and containing only `[A-Za-z0-9._-]`, must not end with `.`,
/// and must not be a Windows reserved device name.
pub fn validate_workspace_name(name: &str) -> Result<(), CliError> {
    if name.is_empty() || name.len() > 64 {
        return Err(CliError::Workspace(
            "workspace name must be 1 to 64 ASCII characters".to_owned(),
        ));
    }
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(CliError::Workspace(
            "workspace name cannot be empty".to_owned(),
        ));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(CliError::Workspace(format!(
            "invalid workspace name '{}': must start with an ASCII letter or digit",
            crate::display::escape(bytes)
        )));
    }
    if bytes.last() == Some(&b'.') {
        return Err(CliError::Workspace(format!(
            "invalid workspace name '{}': cannot end with '.'",
            crate::display::escape(bytes)
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CliError::Workspace(format!(
            "invalid workspace name '{}': allowed characters are ASCII letters, digits, '.', '-', and '_'",
            crate::display::escape(bytes)
        )));
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(CliError::Workspace(format!(
            "invalid workspace name '{}': reserved device name",
            crate::display::escape(bytes)
        )));
    }
    Ok(())
}

/// Parsed pointer file (`<wt>/.sor/workspace`) linking a secondary workspace
/// to the primary repository's shared metadata directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkspacePointer {
    pub(crate) name: String,
    pub(crate) repo: PathBuf,
}

impl WorkspacePointer {
    pub(crate) fn render(&self) -> Result<String, CliError> {
        validate_workspace_name(&self.name)?;
        if self.name == View::DEFAULT_WORKSPACE {
            return Err(CliError::Workspace(
                "secondary workspace pointer cannot use the reserved name 'default'".to_owned(),
            ));
        }
        let repo_str = self.repo.to_str().ok_or_else(|| {
            CliError::Workspace(
                "repository path must be valid UTF-8 for linked workspaces".to_owned(),
            )
        })?;
        if repo_str.is_empty() || repo_str.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(CliError::Workspace(
                "repository path contains unsupported control characters".to_owned(),
            ));
        }
        Ok(format!(
            "format = 1\nname = {}\nrepo = {}\n",
            self.name, repo_str
        ))
    }

    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, CliError> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(CliError::Workspace(
                "invalid workspace pointer: not UTF-8".to_owned(),
            ));
        };
        let Some(body) = text.strip_suffix('\n') else {
            return Err(CliError::Workspace(
                "invalid workspace pointer: missing final newline".to_owned(),
            ));
        };
        let mut format = None;
        let mut name = None;
        let mut repo = None;
        for line in body.split('\n') {
            let Some((key, value)) = line.split_once(" = ") else {
                return Err(CliError::Workspace(
                    "invalid workspace pointer entry".to_owned(),
                ));
            };
            let repeated = match key {
                "format" => {
                    if value != "1" {
                        return Err(CliError::Workspace(format!(
                            "unsupported workspace pointer format '{}'",
                            crate::display::escape(value.as_bytes())
                        )));
                    }
                    format.replace(1u64).is_some()
                }
                "name" => {
                    validate_workspace_name(value)?;
                    if value == View::DEFAULT_WORKSPACE {
                        return Err(CliError::Workspace(
                            "secondary workspace pointer cannot use the reserved name 'default'"
                                .to_owned(),
                        ));
                    }
                    name.replace(value.to_owned()).is_some()
                }
                "repo" => {
                    if value.is_empty() || value.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(CliError::Workspace(
                            "invalid workspace pointer repository path".to_owned(),
                        ));
                    }
                    repo.replace(PathBuf::from(value)).is_some()
                }
                _ => {
                    return Err(CliError::Workspace(format!(
                        "unknown workspace pointer key '{}'",
                        crate::display::escape(key.as_bytes())
                    )));
                }
            };
            if repeated {
                return Err(CliError::Workspace(format!(
                    "duplicate workspace pointer key '{key}'"
                )));
            }
        }
        let _ = format.ok_or_else(|| {
            CliError::Workspace("invalid workspace pointer: missing format".to_owned())
        })?;
        let name = name.ok_or_else(|| {
            CliError::Workspace("invalid workspace pointer: missing name".to_owned())
        })?;
        let repo = repo.ok_or_else(|| {
            CliError::Workspace("invalid workspace pointer: missing repo".to_owned())
        })?;
        if !repo.is_absolute() {
            return Err(CliError::Workspace(
                "invalid workspace pointer: repo path must be absolute".to_owned(),
            ));
        }
        Ok(Self { name, repo })
    }
}

fn read_workspace_pointer_from_file(
    path: &Path,
    mut file: File,
) -> Result<WorkspacePointer, CliError> {
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(MAX_WORKSPACE_POINTER_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| io_err(path, e))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_WORKSPACE_POINTER_LEN {
        return Err(CliError::Workspace(
            "workspace pointer file exceeds maximum allowed length".to_owned(),
        ));
    }
    WorkspacePointer::parse(&bytes)
}

/// An opened repository: its root, shared metadata dir, local workspace dir,
/// workspace name, config, object store and lock.
#[derive(Debug)]
pub struct Repo {
    root: PathBuf,
    dir: PathBuf,
    local_dir: PathBuf,
    workspace: String,
    config: Config,
    store: FsStore,
    mode: LockMode,
    /// Holds the lock until the `Repo` is dropped, or the process dies.
    /// `None` only for borrowed workspace views created via [`Self::for_workspace`]
    /// while the caller already holds the repository lock.
    _lock: Option<File>,
}

impl Repo {
    /// Creates a repository in `root` with an empty Operation_Log, an empty
    /// Object_Store, `signers/`, `runs/` and the lock file, and returns it
    /// opened for writing (Requirements 6.1, 6.4, 6.5, 5.9).
    ///
    /// Everything is built in `<root>/.sor-init-<random>`, flushed, and then
    /// renamed to `.sor`. If `.sor` exists, or appears before the rename, the
    /// temporary directory is removed and the error is
    /// [`CliError::RepositoryExists`]. Any other failure also removes it.
    pub fn init(root: &Path, hash: HashAlgorithm, profile: Profile) -> Result<Self, CliError> {
        Self::init_with(root, hash, profile, || ())
    }

    /// [`init`](Self::init), calling `before_rename` after the layout is built.
    /// Tests use it to make `.sor` appear in that window.
    fn init_with(
        root: &Path,
        hash: HashAlgorithm,
        profile: Profile,
        before_rename: impl FnOnce(),
    ) -> Result<Self, CliError> {
        let target = root.join(REPO_DIR);
        if exists(&target)? {
            return Err(CliError::RepositoryExists(target));
        }
        let temp = make_init_dir(root)?;
        let built = build_layout(&temp, hash, profile).and_then(|()| {
            set_init_metadata_owner(&temp)?;
            before_rename();
            validate_repo_owner(&temp)?;
            claim(&target)?;
            match fs::rename(&temp, &target) {
                Ok(()) => flush_dir(root),
                Err(source) => {
                    unclaim(&target);
                    if exists(&target)? {
                        Err(CliError::RepositoryExists(target.clone()))
                    } else {
                        Err(io_err(&target, source))
                    }
                }
            }
        });
        if let Err(e) = built {
            // Best effort: the temporary directory is ours and useless now.
            let _ = fs::remove_dir_all(&temp);
            return Err(e);
        }
        Self::open_dir(
            root,
            &target,
            &target,
            View::DEFAULT_WORKSPACE.to_owned(),
            LockMode::Write,
            lock_wait(None),
        )
    }

    /// Discovers the nearest `.sor` repository directory above `cwd` without
    /// opening `.sor/config` or acquiring a lock. Returns `Ok(None)` when not
    /// inside a repository.
    pub fn discover_dir(cwd: &Path) -> Result<Option<PathBuf>, CliError> {
        #[cfg(unix)]
        let uid = rustix::process::geteuid().as_raw();
        #[cfg(unix)]
        let check_owner = |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
        #[cfg(windows)]
        let user = crate::windows_owner::current_process_sid().map_err(|e| io_err(cwd, e))?;
        #[cfg(windows)]
        let mut checker = WindowsOwnerChecker::new(user);
        #[cfg(windows)]
        let check_owner = |path: &Path, file: &File| checker.check_handle(path, file);
        #[cfg(not(any(unix, windows)))]
        let check_owner = |_: &Path, _: &fs::Metadata| Ok(());
        Self::discover_dir_checked(cwd, check_owner)
    }

    fn discover_dir_checked(
        cwd: &Path,
        mut check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Option<PathBuf>, CliError> {
        let cwd = normalize_cwd(cwd)?;
        for root in cwd.ancestors() {
            let dir = root.join(REPO_DIR);
            let Some(dir_subject) = probe_repo_dir(&dir) else {
                continue;
            };
            if let Some(pointer) = resolve_workspace_pointer(&dir, &dir_subject, &mut check_owner)?
            {
                check_entry_owner(&pointer.repo.join("config"), false, &mut check_owner)?;
                check_entry_owner(&pointer.repo.join("lock"), false, &mut check_owner)?;
                check_oplog_owner(&pointer.repo.join("oplog"), &mut check_owner)?;
                return Ok(Some(pointer.repo));
            }
            let config_path = dir.join("config");
            let config_subject = match probe_repo_file(&config_path) {
                Ok(subject) => subject,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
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
        Ok(None)
    }

    /// Opens the repository nearest to `cwd`, walking up through its parents,
    /// and takes the lock (Requirements 6.6 to 6.8). [`CliError::NoRepository`]
    /// if there is none; [`CliError::Locked`] after the lock wait, 30 seconds
    /// unless [`LOCK_WAIT_ENV`] shortens it.
    pub fn open(cwd: &Path, mode: LockMode) -> Result<Self, CliError> {
        let wait = lock_wait(std::env::var(LOCK_WAIT_ENV).ok().as_deref());
        Self::open_with(cwd, mode, wait)
    }

    fn open_with(cwd: &Path, mode: LockMode, wait: Duration) -> Result<Self, CliError> {
        #[cfg(unix)]
        let uid = rustix::process::geteuid().as_raw();
        #[cfg(unix)]
        let check_owner = |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
        #[cfg(windows)]
        let user = crate::windows_owner::current_process_sid().map_err(|e| io_err(cwd, e))?;
        #[cfg(windows)]
        let mut checker = WindowsOwnerChecker::new(user);
        #[cfg(windows)]
        let check_owner = |path: &Path, file: &File| checker.check_handle(path, file);
        #[cfg(not(any(unix, windows)))]
        let check_owner = |_: &Path, _: &fs::Metadata| Ok(());
        Self::open_checked(cwd, mode, wait, check_owner)
    }

    fn open_checked(
        cwd: &Path,
        mode: LockMode,
        wait: Duration,
        mut check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Self, CliError> {
        let cwd = normalize_cwd(cwd)?;
        let lock_access = match mode {
            LockMode::Write => FileAccess::ReadWrite,
            LockMode::Read => FileAccess::Read,
        };
        for root in cwd.ancestors() {
            let dir = root.join(REPO_DIR);
            // Only a real directory with something in it counts: a file or a link
            // named `.sor` is not a repository, an empty `.sor` is not either,
            // and `.sor-init-*` never matches this name.
            let Some(dir_subject) = probe_repo_dir(&dir) else {
                continue;
            };
            if let Some(pointer) = resolve_workspace_pointer(&dir, &dir_subject, &mut check_owner)?
            {
                let config_path = pointer.repo.join("config");
                let (config_file, config_meta) = open_file_nofollow(&config_path, FileAccess::Read)
                    .map_err(|e| io_err(&config_path, e))?;
                check_file_owner(&config_path, &config_file, &config_meta, &mut check_owner)?;

                let lock_path = pointer.repo.join("lock");
                let (lock_file, lock_meta) = open_file_nofollow(&lock_path, lock_access)
                    .map_err(|e| io_err(&lock_path, e))?;
                check_file_owner(&lock_path, &lock_file, &lock_meta, &mut check_owner)?;

                check_oplog_owner(&pointer.repo.join("oplog"), &mut check_owner)?;

                return Self::finish_open(
                    root,
                    &dir,
                    &pointer.repo,
                    pointer.name,
                    OpenedRepoFiles {
                        config_path,
                        config_file,
                        lock_path,
                        lock_file,
                    },
                    mode,
                    wait,
                );
            }

            let config_path = dir.join("config");
            let (config_file, config_meta) =
                match open_file_nofollow(&config_path, FileAccess::Read) {
                    Ok(opened) => opened,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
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
            check_file_owner(&config_path, &config_file, &config_meta, &mut check_owner)?;

            let lock_path = dir.join("lock");
            let (lock_file, lock_meta) =
                open_file_nofollow(&lock_path, lock_access).map_err(|e| io_err(&lock_path, e))?;
            check_file_owner(&lock_path, &lock_file, &lock_meta, &mut check_owner)?;

            check_oplog_owner(&dir.join("oplog"), &mut check_owner)?;

            return Self::finish_open(
                root,
                &dir,
                &dir,
                View::DEFAULT_WORKSPACE.to_owned(),
                OpenedRepoFiles {
                    config_path,
                    config_file,
                    lock_path,
                    lock_file,
                },
                mode,
                wait,
            );
        }
        Err(CliError::NoRepository)
    }

    fn open_dir(
        root: &Path,
        local_dir: &Path,
        shared_dir: &Path,
        workspace: String,
        mode: LockMode,
        wait: Duration,
    ) -> Result<Self, CliError> {
        let config_path = shared_dir.join("config");
        let (config_file, _) = open_file_nofollow(&config_path, FileAccess::Read)
            .map_err(|e| io_err(&config_path, e))?;
        let lock_path = shared_dir.join("lock");
        let lock_access = match mode {
            LockMode::Write => FileAccess::ReadWrite,
            LockMode::Read => FileAccess::Read,
        };
        let (lock_file, _) =
            open_file_nofollow(&lock_path, lock_access).map_err(|e| io_err(&lock_path, e))?;
        Self::finish_open(
            root,
            local_dir,
            shared_dir,
            workspace,
            OpenedRepoFiles {
                config_path,
                config_file,
                lock_path,
                lock_file,
            },
            mode,
            wait,
        )
    }

    fn finish_open(
        root: &Path,
        local_dir: &Path,
        shared_dir: &Path,
        workspace: String,
        files: OpenedRepoFiles,
        mode: LockMode,
        wait: Duration,
    ) -> Result<Self, CliError> {
        // Config first, so a repository that must not run is refused without
        // waiting for its lock.
        let config = read_config_from_file(&files.config_path, files.config_file)?;
        let lock = lock_open_file(&files.lock_path, files.lock_file, mode, wait)?;
        Ok(Self {
            root: root.to_path_buf(),
            dir: shared_dir.to_path_buf(),
            local_dir: local_dir.to_path_buf(),
            workspace,
            store: FsStore::new(shared_dir, config.hash),
            config,
            mode,
            _lock: Some(lock),
        })
    }

    /// Creates a handle targeting another workspace in the same repository
    /// without re-acquiring the repository lock (the caller must keep `self`
    /// alive for the duration of the returned handle).
    pub(crate) fn for_workspace(
        &self,
        workspace: String,
        root: PathBuf,
        local_dir: PathBuf,
    ) -> Self {
        Self {
            root,
            dir: self.dir.clone(),
            local_dir,
            workspace,
            store: FsStore::new(&self.dir, self.config.hash),
            config: self.config.clone(),
            mode: self.mode,
            _lock: None,
        }
    }

    /// The directory that holds `.sor`: this workspace's Working_Copy root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The shared repository metadata directory (object store, oplog, config,
    /// lock, signers, runs).
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// This workspace's local `.sor` directory (equals [`Self::dir`] for the
    /// primary `"default"` workspace).
    pub fn local_dir(&self) -> &Path {
        &self.local_dir
    }

    /// This workspace's name (`"default"` for the primary workspace).
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Whether this handle targets the primary `"default"` workspace.
    pub fn is_default_workspace(&self) -> bool {
        self.workspace == View::DEFAULT_WORKSPACE
    }

    /// The directory holding this workspace's `wc-state` cache and
    /// `checkout-pending` marker.
    ///
    /// For `"default"`, this is [`Self::dir`] so existing single-workspace
    /// layouts remain unchanged; for secondary workspaces, this is
    /// `<shared_dir>/workspaces/<workspace>`.
    pub fn workspace_state_dir(&self) -> PathBuf {
        if self.is_default_workspace() {
            self.dir.clone()
        } else {
            self.workspace_dir(&self.workspace)
        }
    }

    /// The per-workspace metadata directory `<shared_dir>/workspaces/<name>`.
    pub fn workspace_dir(&self, name: &str) -> PathBuf {
        self.dir.join(WORKSPACES_DIR).join(name)
    }

    /// The per-workspace active-run lock file path for this workspace.
    pub fn active_run_lock_path(&self) -> PathBuf {
        self.active_run_lock_path_for(&self.workspace)
    }

    /// The per-workspace active-run lock file path for workspace `name`.
    pub fn active_run_lock_path_for(&self, name: &str) -> PathBuf {
        self.workspace_dir(name).join(ACTIVE_RUN_FILE)
    }

    /// The primary workspace's root directory (parent of [`Self::dir`]).
    pub fn primary_root(&self) -> &Path {
        self.dir.parent().unwrap_or(&self.root)
    }

    /// The parsed config.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The Object_Store, `.sor/objects`.
    pub fn store(&self) -> &FsStore {
        &self.store
    }

    /// How this repository handle holds `.sor/lock`.
    pub fn lock_mode(&self) -> LockMode {
        self.mode
    }

    /// Atomically replaces `.sor/config` under the repository's write lock.
    ///
    /// Renders `config` via [`Config::render`], verifies it round-trips through
    /// [`Config::parse`], writes to a sibling temporary file in `.sor`, flushes
    /// with `sync_all`, renames atomically over `.sor/config`, and calls
    /// [`flush_dir`] on `.sor`.
    pub fn write_config(&mut self, config: Config) -> Result<(), CliError> {
        if self.mode != LockMode::Write {
            return Err(pqvcs_kernel::KernelError::InvalidParams(
                "writing .sor/config requires LockMode::Write",
            )
            .into());
        }
        let rendered = config.render();
        let bytes = rendered.as_bytes();
        if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_CONFIG_LEN) {
            return Err(bad("config", "too long"));
        }
        Config::parse(bytes)?;

        let (temp, mut file) = make_config_temp(&self.dir)?;
        if let Err(source) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(io_err(&temp, source));
        }
        drop(file);

        let target = self.dir.join("config");
        if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target) {
            let _ = fs::remove_file(&temp);
            return Err(io_err(&target, source));
        }
        flush_dir(&self.dir)?;
        self.config = config;
        Ok(())
    }
}

/// Creates a unique sibling temporary file in `.sor` for atomic config writes.
fn make_config_temp(repo_dir: &Path) -> Result<(PathBuf, File), CliError> {
    temp_name::create_temp_file(repo_dir, |suffix| format!("config.tmp-{suffix}"))
        .map_err(|(path, source)| io_err(&path, source))
}

struct OpenedRepoFiles {
    config_path: PathBuf,
    config_file: File,
    lock_path: PathBuf,
    lock_file: File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileAccess {
    Read,
    ReadWrite,
    #[cfg(windows)]
    SecurityOnly,
}

#[cfg(not(windows))]
type OwnerCheckSubject = fs::Metadata;
#[cfg(windows)]
type OwnerCheckSubject = File;

/// Normalizes `cwd` to an absolute path, skipping `std::path::absolute` when
/// `cwd` is already absolute and contains no `.` or `..` path segments.
fn normalize_cwd(cwd: &Path) -> Result<Cow<'_, Path>, CliError> {
    if cwd.is_absolute()
        && !cwd
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        && !cwd
            .as_os_str()
            .as_encoded_bytes()
            .split(|&b| b == b'/' || (cfg!(windows) && b == b'\\'))
            .any(|segment| segment == b".")
    {
        return Ok(Cow::Borrowed(cwd));
    }
    std::path::absolute(cwd)
        .map(Cow::Owned)
        .map_err(|e| io_err(cwd, e))
}

fn not_regular_file_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "expected a regular repository file",
    )
}

fn not_repo_dir_error(path: &Path) -> CliError {
    io_err(
        path,
        io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a repository directory",
        ),
    )
}

#[cfg(any(unix, windows))]
fn owner_denied(path: &Path) -> CliError {
    io_err(
        path,
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "repository metadata is not owned by the current user; use a repository you own",
        ),
    )
}

#[cfg(not(windows))]
fn probe_repo_dir(dir: &Path) -> Option<OwnerCheckSubject> {
    let metadata = fs::symlink_metadata(dir).ok()?;
    metadata.is_dir().then_some(metadata)
}

#[cfg(windows)]
fn probe_repo_dir(dir: &Path) -> Option<OwnerCheckSubject> {
    let (handle, metadata) = open_dir_handle(dir).ok()?;
    is_real_dir(&metadata).then_some(handle)
}

fn resolve_workspace_pointer(
    dir: &Path,
    dir_subject: &OwnerCheckSubject,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<Option<WorkspacePointer>, CliError> {
    let pointer_path = dir.join(WORKSPACE_POINTER_FILE);
    let (pointer_file, pointer_meta) = match open_file_nofollow(&pointer_path, FileAccess::Read) {
        Ok(opened) => opened,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            check_owner(dir, dir_subject)?;
            return Err(io_err(&pointer_path, e));
        }
    };
    check_owner(dir, dir_subject)?;
    check_file_owner(&pointer_path, &pointer_file, &pointer_meta, check_owner)?;
    let pointer = read_workspace_pointer_from_file(&pointer_path, pointer_file)?;
    let shared_subject = probe_shared_repo_dir(&pointer.repo)?;
    if fs::symlink_metadata(pointer.repo.join(WORKSPACE_POINTER_FILE)).is_ok() {
        return Err(CliError::Workspace(
            "chained workspace pointers are not allowed".to_owned(),
        ));
    }
    check_owner(&pointer.repo, &shared_subject)?;
    Ok(Some(pointer))
}

fn probe_shared_repo_dir(dir: &Path) -> Result<OwnerCheckSubject, CliError> {
    if let Some(subject) = probe_repo_dir(dir) {
        return Ok(subject);
    }
    let _ = fs::symlink_metadata(dir).map_err(|e| io_err(dir, e))?;
    Err(io_err(
        dir,
        io::Error::new(
            io::ErrorKind::InvalidData,
            "workspace pointer must target a real repository directory, not a symlink",
        ),
    ))
}

#[cfg(not(windows))]
fn check_file_owner(
    path: &Path,
    _file: &File,
    metadata: &fs::Metadata,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(), CliError> {
    check_owner(path, metadata)
}

#[cfg(windows)]
fn check_file_owner(
    path: &Path,
    file: &File,
    _metadata: &fs::Metadata,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(), CliError> {
    check_owner(path, file)
}

#[cfg(not(windows))]
fn probe_repo_file(path: &Path) -> io::Result<OwnerCheckSubject> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() {
        return Err(not_regular_file_error());
    }
    Ok(m)
}

#[cfg(windows)]
fn probe_repo_file(path: &Path) -> io::Result<OwnerCheckSubject> {
    open_file_nofollow(path, FileAccess::SecurityOnly).map(|(file, _)| file)
}

fn check_entry_owner(
    path: &Path,
    allow_missing: bool,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(), CliError> {
    match probe_repo_file(path) {
        Ok(subject) => check_owner(path, &subject),
        // Log readers and writers already distinguish a missing oplog; leave
        // that decision to them.
        Err(e) if allow_missing && e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(path, e)),
    }
}

fn check_oplog_owner(
    path: &Path,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(), CliError> {
    check_entry_owner(path, true, check_owner)
}

#[cfg(unix)]
fn open_file_nofollow(path: &Path, access: FileAccess) -> io::Result<(File, fs::Metadata)> {
    use rustix::fs::{open, Mode, OFlags};
    use rustix::io::Errno;

    let mode_flags = match access {
        FileAccess::Read => OFlags::RDONLY,
        FileAccess::ReadWrite => OFlags::RDWR,
    };
    let fd = open(
        path,
        mode_flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        if err == Errno::LOOP || err == Errno::ISDIR {
            not_regular_file_error()
        } else {
            io::Error::from(err)
        }
    })?;
    let file = File::from(fd);
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(not_regular_file_error());
    }
    Ok((file, metadata))
}

#[cfg(windows)]
fn open_file_nofollow(path: &Path, access: FileAccess) -> io::Result<(File, fs::Metadata)> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, READ_CONTROL,
    };

    let access_mode = match access {
        FileAccess::Read => READ_CONTROL | FILE_GENERIC_READ,
        FileAccess::ReadWrite => READ_CONTROL | FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        FileAccess::SecurityOnly => READ_CONTROL,
    };
    let mut options = OpenOptions::new();
    options.access_mode(access_mode);
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(err)
            if err.kind() == io::ErrorKind::PermissionDenied
                && fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_file()) =>
        {
            return Err(not_regular_file_error());
        }
        Err(err) => return Err(err),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
        return Err(not_regular_file_error());
    }
    Ok((file, metadata))
}

#[cfg(not(any(unix, windows)))]
fn open_file_nofollow(path: &Path, access: FileAccess) -> io::Result<(File, fs::Metadata)> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(not_regular_file_error());
    }
    let file = match access {
        FileAccess::Read => File::open(path)?,
        FileAccess::ReadWrite => OpenOptions::new().read(true).write(true).open(path)?,
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(not_regular_file_error());
    }
    Ok((file, metadata))
}

#[cfg(windows)]
fn open_dir_handle(path: &Path) -> io::Result<(File, fs::Metadata)> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL,
    };

    let mut options = OpenOptions::new();
    options.access_mode(READ_CONTROL);
    options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let handle = options.open(path)?;
    let metadata = handle.metadata()?;
    Ok((handle, metadata))
}

#[cfg(windows)]
fn is_real_dir(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    metadata.is_dir() && (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
}

/// Checks the ownership trust rule for the metadata a repository open relies on.
#[cfg(unix)]
pub(crate) fn validate_repo_owner(dir: &Path) -> Result<(), CliError> {
    let metadata = fs::symlink_metadata(dir).map_err(|e| io_err(dir, e))?;
    if !metadata.is_dir() {
        return Err(not_repo_dir_error(dir));
    }
    let uid = rustix::process::geteuid().as_raw();
    require_owner(dir, &metadata, uid)?;
    for name in ["config", "lock", "oplog"] {
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => require_owner(&path, &m, uid)?,
            Ok(_) => return Err(io_err(&path, not_regular_file_error())),
            // Log readers and writers already distinguish a missing oplog; leave
            // that decision to them.
            Err(e) if name == "oplog" && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&path, e)),
        }
    }
    Ok(())
}

/// Checks the ownership trust rule for the metadata a repository open relies on.
#[cfg(windows)]
pub(crate) fn validate_repo_owner(dir: &Path) -> Result<(), CliError> {
    let (dir_handle, dir_meta) = open_dir_handle(dir).map_err(|e| io_err(dir, e))?;
    if !is_real_dir(&dir_meta) {
        return Err(not_repo_dir_error(dir));
    }
    let user = crate::windows_owner::current_process_sid().map_err(|e| io_err(dir, e))?;
    let mut checker = WindowsOwnerChecker::new(user);
    checker.check_handle(dir, &dir_handle)?;
    for name in ["config", "lock", "oplog"] {
        let path = dir.join(name);
        match open_file_nofollow(&path, FileAccess::SecurityOnly) {
            Ok((file, _)) => checker.check_handle(&path, &file)?,
            // Log readers and writers already distinguish a missing oplog; leave
            // that decision to them.
            Err(e) if name == "oplog" && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&path, e)),
        }
    }
    Ok(())
}

/// Checks the ownership trust rule for the metadata a repository open relies on.
#[cfg(not(any(unix, windows)))]
pub(crate) fn validate_repo_owner(dir: &Path) -> Result<(), CliError> {
    let metadata = fs::symlink_metadata(dir).map_err(|e| io_err(dir, e))?;
    if !metadata.is_dir() {
        return Err(not_repo_dir_error(dir));
    }
    for name in ["config", "lock", "oplog"] {
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return Err(io_err(&path, not_regular_file_error())),
            Err(e) if name == "oplog" && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&path, e)),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn for_each_init_metadata(
    temp: &Path,
    mut check: impl FnMut(&Path) -> Result<(), CliError>,
) -> Result<(), CliError> {
    check(temp)?;
    for name in ["config", "lock", "oplog", "objects", "signers", "runs"] {
        check(&temp.join(name))?;
    }
    Ok(())
}

#[cfg(windows)]
fn set_init_metadata_owner(temp: &Path) -> Result<(), CliError> {
    let user = crate::windows_owner::current_process_sid().map_err(|e| io_err(temp, e))?;
    for_each_init_metadata(temp, |path| set_owner(path, &user))
}

#[cfg(not(windows))]
fn set_init_metadata_owner(_temp: &Path) -> Result<(), CliError> {
    Ok(())
}

#[cfg(unix)]
fn require_owner(path: &Path, metadata: &fs::Metadata, uid: u32) -> Result<(), CliError> {
    use std::os::unix::fs::MetadataExt;

    if metadata.uid() != uid {
        return Err(owner_denied(path));
    }
    Ok(())
}

/// Opens a file or directory for a security operation. Rust's OpenOptions does
/// the same long-path conversion as the rest of the filesystem code.
#[cfg(windows)]
fn security_handle(path: &Path, access: u32) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let mut options = OpenOptions::new();
    options.access_mode(access);
    options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    options.open(path)
}

#[cfg(any(windows, test))]
fn owner_is_trusted(
    owner_is_user: bool,
    owner_is_administrators: bool,
    administrator_member: impl FnOnce() -> io::Result<bool>,
) -> io::Result<bool> {
    if owner_is_user {
        return Ok(true);
    }
    if owner_is_administrators {
        return administrator_member();
    }
    Ok(false)
}

#[cfg(any(windows, test))]
struct LazyAdminCache<S> {
    administrators: Option<S>,
    is_admin_member: Option<bool>,
}

#[cfg(any(windows, test))]
impl<S: PartialEq> LazyAdminCache<S> {
    fn new() -> Self {
        Self {
            administrators: None,
            is_admin_member: None,
        }
    }

    fn is_trusted(
        &mut self,
        owner: &S,
        user: &S,
        get_administrators: impl FnOnce() -> io::Result<S>,
        get_admin_member: impl FnOnce() -> io::Result<bool>,
    ) -> io::Result<bool> {
        if owner == user {
            return Ok(true);
        }
        let administrators = match &self.administrators {
            Some(sid) => sid,
            None => self.administrators.insert(get_administrators()?),
        };
        let is_admin = owner == administrators;
        if let Some(cached) = self.is_admin_member {
            return owner_is_trusted(false, is_admin, || Ok(cached));
        }
        let mut queried = None;
        let trusted = owner_is_trusted(false, is_admin, || {
            let member = get_admin_member()?;
            queried = Some(member);
            Ok(member)
        })?;
        if let Some(member) = queried {
            self.is_admin_member = Some(member);
        }
        Ok(trusted)
    }
}

#[cfg(windows)]
fn builtin_administrators_sid() -> io::Result<crate::windows_owner::Sid> {
    crate::windows_owner::builtin_administrators_sid()
}

#[cfg(windows)]
fn current_token_is_admin_member() -> io::Result<bool> {
    crate::windows_owner::current_token_is_admin_member()
}

#[cfg(windows)]
fn read_owner(path: &Path) -> Result<Option<crate::windows_owner::Sid>, CliError> {
    use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;

    let handle = security_handle(path, READ_CONTROL).map_err(|e| io_err(path, e))?;
    crate::windows_owner::file_owner_sid(&handle).map_err(|e| io_err(path, e))
}

#[cfg(windows)]
fn owner_sid_is(path: &Path, user: &crate::windows_owner::Sid) -> Result<bool, CliError> {
    Ok(read_owner(path)?.is_some_and(|owner| owner == *user))
}

/// The Windows owner check follows Git's narrow rule: the security
/// descriptor's owner SID must be the current process token's user SID, or
/// BUILTIN\Administrators only when CheckTokenMembership says the current
/// process token is a member of that group. There are no broader exceptions.
#[cfg(windows)]
struct WindowsOwnerChecker {
    user: crate::windows_owner::Sid,
    admin_cache: LazyAdminCache<crate::windows_owner::Sid>,
}

#[cfg(windows)]
impl WindowsOwnerChecker {
    fn new(user: crate::windows_owner::Sid) -> Self {
        Self {
            user,
            admin_cache: LazyAdminCache::new(),
        }
    }

    fn check_handle(&mut self, path: &Path, file: &File) -> Result<(), CliError> {
        let Some(owner) =
            crate::windows_owner::file_owner_sid(file).map_err(|e| io_err(path, e))?
        else {
            return Err(owner_denied(path));
        };
        let trusted = self
            .admin_cache
            .is_trusted(
                &owner,
                &self.user,
                builtin_administrators_sid,
                current_token_is_admin_member,
            )
            .map_err(|e| io_err(path, e))?;
        if !trusted {
            return Err(owner_denied(path));
        }
        Ok(())
    }
}

#[cfg(windows)]
fn set_owner(path: &Path, user: &crate::windows_owner::Sid) -> Result<(), CliError> {
    use windows_sys::Win32::Storage::FileSystem::WRITE_OWNER;

    if owner_sid_is(path, user)? {
        return Ok(());
    }
    let handle = security_handle(path, WRITE_OWNER).map_err(|e| io_err(path, e))?;
    crate::windows_owner::set_file_owner_sid(&handle, user).map_err(|e| io_err(path, e))
}

/// Performs the OS directory `sync_all` without recording in `dir_flush_log`.
#[cfg(unix)]
pub(crate) fn flush_dir_raw(dir: &Path) -> Result<(), CliError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err(dir, e))
}

/// See the Unix version: Windows has no portable directory fsync.
#[cfg(not(unix))]
pub(crate) fn flush_dir_raw(dir: &Path) -> Result<(), CliError> {
    let _ = dir;
    Ok(())
}

/// Makes a new file or directory entry in `dir` durable (Requirement 5.9).
///
/// Call it after creating `config`, `oplog`, a file in `signers/` or `runs/`,
/// or a `runs/<id>` directory, with the directory that holds the new entry,
/// after the file itself was flushed with `sync_all`. Does nothing on Windows,
/// which has no portable directory fsync.
pub fn flush_dir(dir: &Path) -> Result<(), CliError> {
    #[cfg(test)]
    dir_flush_log::record(dir);
    flush_dir_raw(dir)
}

/// Test-only record of directory barriers, thread-local because unit tests
/// run in parallel. Production builds do not carry the counter.
#[cfg(test)]
#[path = "repo_test_support.rs"]
pub(crate) mod dir_flush_log;

/// Finds out whether names under `dir` are case-insensitive: creates
/// `case-probe-<lowercase letters>` there, looks up its uppercase form,
/// and removes it (Requirement 6.4).
pub fn case_probe(dir: &Path) -> Result<bool, CliError> {
    let (path, file, letters) =
        temp_name::create_temp_file_alpha(dir, |letters| format!("case-probe-{letters}"))
            .map_err(|(err_path, source)| io_err(&err_path, source))?;
    drop(file);
    let upper = dir.join(format!("case-probe-{letters}").to_uppercase());
    let found = match fs::symlink_metadata(&upper) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(&upper, e)),
    };
    fs::remove_file(&path).map_err(|e| io_err(&path, e))?;
    found
}

/// Finds out how names under `dir` treat canonical equivalents. A composed
/// Latin NFC name looked up by its decomposed spelling detects whether any
/// normalization folding exists. If it does, U+F900 looked up as U+8C48
/// separates APFS-style full canonical equivalence from HFS+, whose TN1150
/// decomposition table excludes the CJK compatibility ideographs. Both probe
/// files are removed (Requirement 6.4).
pub fn normalization_probe(dir: &Path) -> Result<Normalization, CliError> {
    let (path, file, letters) =
        temp_name::create_temp_file_alpha(dir, |letters| format!("norm-probe-{letters}-\u{e9}"))
            .map_err(|(err_path, source)| io_err(&err_path, source))?;
    drop(file);
    let decomposed = dir.join(format!("norm-probe-{letters}-e\u{301}"));
    let latin = match fs::symlink_metadata(&decomposed) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(&decomposed, e)),
    };
    fs::remove_file(&path).map_err(|e| io_err(&path, e))?;
    if !latin? {
        return Ok(Normalization::None);
    }

    let (path, file, letters) =
        temp_name::create_temp_file_alpha(dir, |letters| format!("norm-probe-{letters}-\u{f900}"))
            .map_err(|(err_path, source)| io_err(&err_path, source))?;
    drop(file);
    let unified = dir.join(format!("norm-probe-{letters}-\u{8c48}"));
    let cjk = match fs::symlink_metadata(&unified) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(&unified, e)),
    };
    fs::remove_file(&path).map_err(|e| io_err(&path, e))?;
    Ok(if cjk? {
        Normalization::Canonical
    } else {
        Normalization::Hfs
    })
}

/// Takes the name `.sor` just before the rename (Requirement 6.5, issue #31).
///
/// `rename` replaces an empty directory on Unix, and on Windows too (std's
/// rename uses POSIX semantics there; the Windows run showed it), so a
/// rival's empty `.sor` would be silently replaced. Creating `.sor` with
/// `create_dir` fails if anything is there; the rename then replaces only
/// this empty claim.
// shortcut: on NTFS (checked on Windows 11) std's rename uses POSIX semantics
// and replaces the empty claim. On a Windows volume without POSIX rename (FAT,
// exFAT), std falls back to a rename that can't replace a directory, so init
// there reports an I/O error and removes its claim; a retry without the claim
// could replace a rival's `.sor` on NTFS, so there is none. Upgrade if std
// gains a no-replace rename.
fn claim(target: &Path) -> Result<(), CliError> {
    match fs::create_dir(target) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            Err(CliError::RepositoryExists(target.to_path_buf()))
        }
        Err(e) => Err(io_err(target, e)),
    }
}

/// Removes the claim after a failed rename. `remove_dir` removes only an
/// empty directory, so nothing put in it since is lost.
fn unclaim(target: &Path) {
    let _ = fs::remove_dir(target);
}

/// Creates a new `.sor-init-<suffix>` directory in `root`, never reusing one.
fn make_init_dir(root: &Path) -> Result<PathBuf, CliError> {
    temp_name::create_temp_dir(root, |suffix| format!("{INIT_PREFIX}{suffix}"))
        .map_err(|(path, source)| io_err(&path, source))
}

/// Builds and flushes the empty layout inside `temp`.
fn build_layout(temp: &Path, hash: HashAlgorithm, profile: Profile) -> Result<(), CliError> {
    let config = Config {
        format: FORMAT,
        repository: random16()?,
        hash,
        profile,
        case_insensitive: case_probe(temp)?,
        normalization: normalization_probe(temp)?,
        max_new_file_size: DEFAULT_MAX_NEW_FILE_SIZE,
        pre_save_hook: None,
        git_pre_commit_hook: false,
    };
    create_flushed(&temp.join("config"), config.render().as_bytes())?;
    // An empty file is an empty Operation_Log.
    create_flushed(&temp.join("oplog"), b"")?;
    create_flushed(&temp.join("lock"), b"")?;
    for name in ["objects", "signers", "runs"] {
        let path = temp.join(name);
        fs::create_dir(&path).map_err(|e| io_err(&path, e))?;
    }
    flush_dir(temp)
}

/// Creates `path` (it must not exist), writes `bytes` and flushes the file.
fn create_flushed(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = File::create_new(path).map_err(|e| io_err(path, e))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| io_err(path, e))
}

/// Reads and parses an already-opened config file, refusing one over
/// [`MAX_CONFIG_LEN`].
fn read_config_from_file(path: &Path, file: File) -> Result<Config, CliError> {
    let mut bytes = Vec::with_capacity(CONFIG_READ_CAP);
    file.take(MAX_CONFIG_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| io_err(path, e))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_CONFIG_LEN) {
        return Err(bad("config", "too long"));
    }
    Config::parse(&bytes)
}

#[cfg(test)]
fn read_config(path: &Path) -> Result<Config, CliError> {
    let (file, _) = open_file_nofollow(path, FileAccess::Read).map_err(|e| io_err(path, e))?;
    read_config_from_file(path, file)
}

/// Takes the lock on an already-opened lock file, retrying every 100 ms until
/// `wait` is up.
fn lock_open_file(
    path: &Path,
    file: File,
    mode: LockMode,
    wait: Duration,
) -> Result<File, CliError> {
    let started = Instant::now();
    loop {
        let tried = match mode {
            LockMode::Write => file.try_lock(),
            LockMode::Read => file.try_lock_shared(),
        };
        match tried {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => {
                if started.elapsed() >= wait {
                    return Err(CliError::Locked);
                }
                std::thread::sleep(LOCK_POLL.min(wait.saturating_sub(started.elapsed())));
            }
            Err(TryLockError::Error(e)) => return Err(io_err(path, e)),
        }
    }
}

/// The lock wait: [`LOCK_WAIT_ENV`]'s milliseconds if it is set to a number,
/// else 30 seconds.
fn lock_wait(var: Option<&str>) -> Duration {
    var.and_then(|v| v.parse().ok())
        .map_or(LOCK_WAIT, Duration::from_millis)
}

/// Whether anything, a dangling link included, is at `path`.
fn exists(path: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(path, e)),
    }
}

/// 16 bytes from the kernel's random generator (AWS-LC), via [`ChangeId`]
/// because this crate has no random source of its own.
fn random16() -> Result<[u8; 16], CliError> {
    Ok(ChangeId::random()?.0)
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
#[path = "repo_tests.rs"]
mod tests;
