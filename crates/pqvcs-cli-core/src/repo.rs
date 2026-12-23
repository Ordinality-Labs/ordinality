//! The repository layout, config, lock and discovery (Requirement 6).
//!
//! [`Repo::init`] builds the whole layout in `<root>/.ord-init-<random>` and
//! renames it to `<root>/.ord`, so a crash never leaves a half-made `.ord`.
//! [`Repo::open`] walks up to the nearest `.ord`, parses `.ord/config`
//! strictly and takes the lock on `.ord/lock`.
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

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::store::{FsStore, FsStoreBatch};

use crate::display::escape;
use crate::env;
use crate::error::CliError;
use crate::temp_name;
use crate::wc::portable::{NameFolding, Normalization};

/// The repository directory's name (`Repo_Dir`).
const REPO_DIR: &str = ".ord";
/// Prefix of the temporary directory `init` builds in.
const INIT_PREFIX: &str = ".ord-init-";
/// The only `format` value this build knows.
const FORMAT: u64 = 1;
/// `max_new_file_size` when `ord init` writes the config (Requirement 6.2).
pub const DEFAULT_MAX_NEW_FILE_SIZE: u64 = 1_048_576;
/// `git_provenance_trailers` when `ord init` writes the config (opt-in, off by default).
pub const DEFAULT_GIT_PROVENANCE_TRAILERS: bool = false;
/// A config longer than this is refused unread: the real one is under 200 bytes.
const MAX_CONFIG_LEN: u64 = 4096;
/// Pre-sized buffer capacity for reading `config` (`MAX_CONFIG_LEN + 1`).
const CONFIG_READ_CAP: usize = 4097;
const _: () = assert!(CONFIG_READ_CAP as u64 == MAX_CONFIG_LEN.saturating_add(1));
/// How long a command waits for the lock (Requirement 6.8).
const LOCK_WAIT: Duration = Duration::from_secs(30);
/// How often a waiting command retries the lock.
const LOCK_POLL: Duration = Duration::from_millis(100);
/// Grace period before emitting a delayed wait notice on stderr.
const LOCK_WAIT_NOTICE_DELAY: Duration = Duration::from_secs(1);
/// Sibling metadata file recording best-effort write-lock holder info.
pub const LOCK_OWNER_FILE: &str = "lock.owner";
/// Maximum size of `.ord/lock.owner` accepted on best-effort diagnostic reads.
const MAX_LOCK_OWNER_LEN: u64 = 4096;
/// Pre-sized buffer capacity for reading `lock.owner` (`MAX_LOCK_OWNER_LEN + 1`).
const LOCK_OWNER_READ_CAP: usize = 4097;
const _: () = assert!(LOCK_OWNER_READ_CAP as u64 == MAX_LOCK_OWNER_LEN.saturating_add(1));
/// User-facing environment variable overriding the repository lock timeout.
pub const LOCK_TIMEOUT_ENV: &str = "ORD_LOCK_TIMEOUT";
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

impl LockMode {
    /// Lowercase machine- and human-readable label for this lock mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Read => "read",
        }
    }
}

/// Best-effort diagnostic metadata about the process holding `.ord/lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockHolder {
    /// Process ID of the lock holder.
    pub pid: u32,
    /// Subcommand or process label recorded by the holder.
    pub command: String,
    /// Lock mode recorded by the holder (`"write"` or `"read"`).
    pub mode: String,
    /// UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) when the lock was acquired.
    pub started_at: String,
}

/// Options controlling repository lock acquisition, wait notices, and holder metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockOptions {
    /// Explicit lock wait timeout (e.g. from `--lock-timeout`). When `None`,
    /// resolves `ORD_LOCK_TIMEOUT`, then `ORD_TEST_LOCK_WAIT_MS`, then 30s.
    pub timeout: Option<Duration>,
    /// When `true`, suppresses the delayed stderr wait notice (e.g. `--json` mode).
    pub suppress_wait_notice: bool,
    /// Subcommand name recorded in `.ord/lock.owner` when acquiring `LockMode::Write`.
    pub command_name: Option<String>,
}

/// Parses a user-facing lock timeout duration (`0`, `<N>ms`, `<N>s`, `<N>m`, `<N>h`).
pub fn parse_lock_timeout(raw: &str) -> Result<Duration, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("expected a duration such as 0s, 500ms, 5s, or 2m".to_owned());
    }
    if trimmed == "0" {
        return Ok(Duration::ZERO);
    }
    let (digits, multiplier_ms): (&str, u64) = if let Some(d) = trimmed.strip_suffix("ms") {
        (d, 1)
    } else if let Some(d) = trimmed.strip_suffix('s') {
        (d, 1_000)
    } else if let Some(d) = trimmed.strip_suffix('m') {
        (d, 60_000)
    } else if let Some(d) = trimmed.strip_suffix('h') {
        (d, 3_600_000)
    } else {
        return Err(
            "expected a non-negative integer with unit ms, s, m, or h (e.g. 0s, 500ms, 5s, 2m)"
                .to_owned(),
        );
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(
            "expected a non-negative integer with unit ms, s, m, or h (e.g. 0s, 500ms, 5s, 2m)"
                .to_owned(),
        );
    }
    let count: u64 = digits
        .parse()
        .map_err(|_| "duration value is too large".to_owned())?;
    let total_ms = count
        .checked_mul(multiplier_ms)
        .ok_or_else(|| "duration value is too large".to_owned())?;
    Ok(Duration::from_millis(total_ms))
}

/// Resolves the effective lock wait duration with precedence:
/// explicit `--lock-timeout` > `ORD_LOCK_TIMEOUT` > `ORD_TEST_LOCK_WAIT_MS` > 30s default.
pub fn resolve_lock_wait(explicit: Option<Duration>) -> Result<Duration, CliError> {
    if let Some(timeout) = explicit {
        return Ok(timeout);
    }
    if let Ok(raw) = env::var(LOCK_TIMEOUT_ENV) {
        return parse_lock_timeout(&raw).map_err(|_| CliError::InvalidLockTimeout {
            value: raw,
            reason:
                "expected a non-negative duration such as 0s, 500ms, 5s, or 2m in ORD_LOCK_TIMEOUT",
        });
    }
    Ok(lock_wait(env::var(LOCK_WAIT_ENV).ok().as_deref()))
}

/// Supported built-in merge tool preset names.
pub const MERGETOOL_PRESET_NAMES: &[&str] =
    &["vimdiff", "meld", "kdiff3", "code", "smerge", "opendiff"];

/// Returns `true` when `name` is a supported preset name or `custom`/`env`.
pub fn is_valid_tool_selector(name: &str) -> bool {
    MERGETOOL_PRESET_NAMES.contains(&name) || matches!(name, "custom" | "env")
}

/// The parsed `.ord/config` (Requirement 6.2).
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
    /// Whether newly exported Git commits append advisory `Ord-Signer` and
    /// `Ord-Agent-Run` trailers. Configs written before the key existed lack
    /// it; that reads as `false`.
    pub git_provenance_trailers: bool,
    /// Optional default merge tool preset (`vimdiff`, `meld`, `kdiff3`, `code`,
    /// `smerge`, `opendiff`, `custom`, or `env`).
    pub mergetool: Option<String>,
    /// Optional shell command executed before `ord save` snapshots and records.
    pub pre_save_hook: Option<String>,
    /// Whether native `.ord/hooks/pre-save` executables are allowed to run
    /// before `ord save` (opt-in, default `false`).
    pub allow_tracked_pre_save_hook: bool,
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
            "format = {}\nrepository = {}\nhash = {}\nprofile = {}\ncase_insensitive = {}\nnormalization = {}\nmax_new_file_size = {}\ngit_provenance_trailers = {}\n",
            self.format,
            hex::encode(self.repository),
            self.hash.name(),
            profile,
            self.case_insensitive,
            self.normalization.as_str(),
            self.max_new_file_size,
            self.git_provenance_trailers,
        );
        if let Some(mergetool) = &self.mergetool {
            rendered.push_str("mergetool = ");
            rendered.push_str(mergetool);
            rendered.push('\n');
        }
        if let Some(command) = &self.pre_save_hook {
            rendered.push_str("pre_save_hook = ");
            rendered.push_str(command);
            rendered.push('\n');
        }
        if self.allow_tracked_pre_save_hook {
            rendered.push_str("allow_tracked_pre_save_hook = true\n");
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
        let mut git_provenance_trailers = None;
        let mut mergetool = None;
        let mut pre_save_hook = None;
        let mut allow_tracked_pre_save_hook = None;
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
                "git_provenance_trailers" => git_provenance_trailers
                    .replace(parse_bool_setting(value).ok_or_else(invalid)?)
                    .is_some(),
                "mergetool" => mergetool
                    .replace(
                        is_valid_tool_selector(value)
                            .then(|| value.to_owned())
                            .ok_or_else(invalid)?,
                    )
                    .is_some(),
                "pre_save_hook" => pre_save_hook
                    .replace(parse_hook_command(value).ok_or_else(invalid)?)
                    .is_some(),
                "allow_tracked_pre_save_hook" => allow_tracked_pre_save_hook
                    .replace(parse_bool_setting(value).ok_or_else(invalid)?)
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
            git_provenance_trailers: git_provenance_trailers
                .unwrap_or(DEFAULT_GIT_PROVENANCE_TRAILERS),
            mergetool,
            pre_save_hook,
            allow_tracked_pre_save_hook: allow_tracked_pre_save_hook.unwrap_or(false),
            git_pre_commit_hook: git_pre_commit_hook.unwrap_or(false),
        })
    }
}

/// A [`CliError::Config`] with `key` and `value` cut to a printable length and
/// escaped, since both come from a file that may be hostile.
pub fn bad(key: &str, value: &str) -> CliError {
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
pub fn parse_size(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// Strict lowercase boolean (`"true"` or `"false"`).
pub fn parse_bool_setting(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// A single-line non-empty pre-save hook command without line breaks or NUL bytes.
pub fn parse_hook_command(s: &str) -> Option<String> {
    if s.trim().is_empty() || s.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return None;
    }
    Some(s.to_owned())
}

/// An opened repository: its root, config, object store and lock.
#[derive(Debug)]
pub struct Repo {
    root: PathBuf,
    dir: PathBuf,
    config: Config,
    store: FsStore,
    mode: LockMode,
    /// Whether this handle wrote `.ord/lock.owner` and should best-effort remove it on drop.
    owns_lock_owner: bool,
    /// Holds the lock until the `Repo` is dropped, or the process dies.
    _lock: File,
}

impl Drop for Repo {
    fn drop(&mut self) {
        if self.owns_lock_owner {
            let _ = fs::remove_file(self.dir.join(LOCK_OWNER_FILE));
        }
    }
}

impl Repo {
    /// Creates a repository in `root` with an empty Operation_Log, an empty
    /// Object_Store, `signers/`, `runs/` and the lock file, and returns it
    /// opened for writing (Requirements 6.1, 6.4, 6.5, 5.9).
    ///
    /// Everything is built in `<root>/.ord-init-<random>`, flushed, and then
    /// renamed to `.ord`. If `.ord` exists, or appears before the rename, the
    /// temporary directory is removed and the error is
    /// [`CliError::RepositoryExists`]. Any other failure also removes it.
    pub fn init(root: &Path, hash: HashAlgorithm, profile: Profile) -> Result<Self, CliError> {
        Self::init_with(root, hash, profile, || ())
    }

    /// [`init`](Self::init), calling `before_rename` after the layout is built.
    /// Tests use it to make `.ord` appear in that window.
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
        let init_options = LockOptions {
            timeout: Some(LOCK_WAIT),
            suppress_wait_notice: true,
            command_name: Some("init".to_owned()),
        };
        Self::open_dir(root, &target, LockMode::Write, &init_options)
    }

    /// Discovers the nearest `.ord` repository directory above `cwd` without
    /// opening `.ord/config` or acquiring a lock. Returns `Ok(None)` when not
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
    /// unless overridden by [`LOCK_TIMEOUT_ENV`] or [`LOCK_WAIT_ENV`].
    pub fn open(cwd: &Path, mode: LockMode) -> Result<Self, CliError> {
        Self::open_with_options(cwd, mode, &LockOptions::default())
    }

    /// Opens the repository nearest to `cwd` with explicit [`LockOptions`].
    pub fn open_with_options(
        cwd: &Path,
        mode: LockMode,
        options: &LockOptions,
    ) -> Result<Self, CliError> {
        let wait = resolve_lock_wait(options.timeout)?;
        Self::open_with(cwd, mode, wait, options)
    }

    fn open_with(
        cwd: &Path,
        mode: LockMode,
        wait: Duration,
        options: &LockOptions,
    ) -> Result<Self, CliError> {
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
        Self::open_checked(cwd, mode, wait, options, check_owner)
    }

    fn open_checked(
        cwd: &Path,
        mode: LockMode,
        wait: Duration,
        options: &LockOptions,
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
            // named `.ord` is not a repository, an empty `.ord` is not either,
            // and `.ord-init-*` never matches this name.
            let Some(dir_subject) = probe_repo_dir(&dir) else {
                continue;
            };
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
                OpenedRepoFiles {
                    config_path,
                    config_file,
                    lock_path,
                    lock_file,
                },
                mode,
                wait,
                options,
            );
        }
        Err(CliError::NoRepository)
    }

    fn open_dir(
        root: &Path,
        dir: &Path,
        mode: LockMode,
        options: &LockOptions,
    ) -> Result<Self, CliError> {
        let wait = resolve_lock_wait(options.timeout)?;
        let config_path = dir.join("config");
        let (config_file, _) = open_file_nofollow(&config_path, FileAccess::Read)
            .map_err(|e| io_err(&config_path, e))?;
        let lock_path = dir.join("lock");
        let lock_access = match mode {
            LockMode::Write => FileAccess::ReadWrite,
            LockMode::Read => FileAccess::Read,
        };
        let (lock_file, _) =
            open_file_nofollow(&lock_path, lock_access).map_err(|e| io_err(&lock_path, e))?;
        Self::finish_open(
            root,
            dir,
            OpenedRepoFiles {
                config_path,
                config_file,
                lock_path,
                lock_file,
            },
            mode,
            wait,
            options,
        )
    }

    fn finish_open(
        root: &Path,
        dir: &Path,
        files: OpenedRepoFiles,
        mode: LockMode,
        wait: Duration,
        options: &LockOptions,
    ) -> Result<Self, CliError> {
        // Config first, so a repository that must not run is refused without
        // waiting for its lock.
        let config = read_config_from_file(&files.config_path, files.config_file)?;
        let lock = lock_open_file(
            dir,
            &files.lock_path,
            files.lock_file,
            mode,
            wait,
            options.suppress_wait_notice,
        )?;
        let owns_lock_owner = if mode == LockMode::Write {
            let cmd = options.command_name.as_deref().unwrap_or("ord");
            write_lock_owner(dir, mode, cmd);
            true
        } else {
            false
        };
        Ok(Self {
            root: root.to_path_buf(),
            dir: dir.to_path_buf(),
            store: FsStore::new(dir, config.hash),
            config,
            mode,
            owns_lock_owner,
            _lock: lock,
        })
    }

    /// The directory that holds `.ord`: the Working_Copy root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The `.ord` directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The parsed config.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The Object_Store, `.ord/objects`.
    pub fn store(&self) -> &FsStore {
        &self.store
    }

    /// Runs `f` against a scoped [`FsStoreBatch`] under the repository's write
    /// lock, flushing all staged objects via [`FsStoreBatch::finish`] before
    /// returning `Ok`.
    ///
    /// Returns [`KernelError::InvalidParams`](pqvcs_kernel::KernelError::InvalidParams)
    /// without invoking `f` when `self` was not opened with [`LockMode::Write`].
    /// If `f` returns an error, the batch is dropped without calling `finish()`,
    /// removing uncommitted temporary files.
    pub fn with_store_batch<T>(
        &self,
        f: impl FnOnce(&FsStoreBatch<'_>) -> Result<T, CliError>,
    ) -> Result<T, CliError> {
        if self.mode != LockMode::Write {
            return Err(pqvcs_kernel::KernelError::InvalidParams(
                "batched object store writes require LockMode::Write",
            )
            .into());
        }
        let batch = self.store.batch();
        let value = f(&batch)?;
        batch.finish()?;
        Ok(value)
    }

    /// How this repository handle holds `.ord/lock`.
    pub fn lock_mode(&self) -> LockMode {
        self.mode
    }

    /// Atomically replaces `.ord/config` under the repository's write lock.
    ///
    /// Renders `config` via [`Config::render`], verifies it round-trips through
    /// [`Config::parse`], writes to a sibling temporary file in `.ord`, flushes
    /// with `sync_all`, renames atomically over `.ord/config`, and calls
    /// [`flush_dir`] on `.ord`.
    pub fn write_config(&mut self, config: Config) -> Result<(), CliError> {
        if self.mode != LockMode::Write {
            return Err(pqvcs_kernel::KernelError::InvalidParams(
                "writing .ord/config requires LockMode::Write",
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

/// Creates a unique sibling temporary file in `.ord` for atomic config writes.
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
pub fn validate_repo_owner(dir: &Path) -> Result<(), CliError> {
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
pub fn validate_repo_owner(dir: &Path) -> Result<(), CliError> {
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
pub fn validate_repo_owner(dir: &Path) -> Result<(), CliError> {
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
        get_admin_member: impl FnOnce(&S) -> io::Result<bool>,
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
            let member = get_admin_member(administrators)?;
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

#[cfg(all(windows, test))]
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
                crate::windows_owner::current_token_is_member_of,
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
pub fn flush_dir_raw(dir: &Path) -> Result<(), CliError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err(dir, e))
}

/// See the Unix version: Windows has no portable directory fsync.
#[cfg(not(unix))]
pub fn flush_dir_raw(dir: &Path) -> Result<(), CliError> {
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
    #[cfg(any(test, debug_assertions))]
    dir_flush_log::record(dir);
    flush_dir_raw(dir)
}

/// Test-only record of directory barriers, thread-local because unit tests
/// run in parallel. Production builds do not carry the counter.
#[cfg(any(test, debug_assertions))]
pub mod dir_flush_log;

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

/// Takes the name `.ord` just before the rename (Requirement 6.5, issue #31).
///
/// `rename` replaces an empty directory on Unix, and on Windows too (std's
/// rename uses POSIX semantics there; the Windows run showed it), so a
/// rival's empty `.ord` would be silently replaced. Creating `.ord` with
/// `create_dir` fails if anything is there; the rename then replaces only
/// this empty claim.
// shortcut: on NTFS (checked on Windows 11) std's rename uses POSIX semantics
// and replaces the empty claim. On a Windows volume without POSIX rename (FAT,
// exFAT), std falls back to a rename that can't replace a directory, so init
// there reports an I/O error and removes its claim; a retry without the claim
// could replace a rival's `.ord` on NTFS, so there is none. Upgrade if std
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

/// Creates a new `.ord-init-<suffix>` directory in `root`, never reusing one.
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
        git_provenance_trailers: DEFAULT_GIT_PROVENANCE_TRAILERS,
        mergetool: None,
        pre_save_hook: None,
        allow_tracked_pre_save_hook: false,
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

/// Formats a millisecond Unix timestamp as `YYYY-MM-DDTHH:MM:SSZ` (UTC),
/// or `ms:<n>` past year 9999.
fn format_utc_timestamp(ms: u64) -> String {
    let civil = (|| -> Option<(u64, u64, u64, u64, u64, u64)> {
        let secs = ms.checked_div(1000)?;
        let days = secs.checked_div(86_400)?;
        let in_day = secs.checked_rem(86_400)?;
        let hour = in_day.checked_div(3600)?;
        let minute = in_day.checked_rem(3600)?.checked_div(60)?;
        let second = in_day.checked_rem(60)?;

        let z = days.checked_add(719_468)?;
        let era = z.checked_div(146_097)?;
        let day_of_era = z.checked_rem(146_097)?;
        let year_of_era = day_of_era
            .checked_sub(day_of_era.checked_div(1460)?)?
            .checked_add(day_of_era.checked_div(36_524)?)?
            .checked_sub(day_of_era.checked_div(146_096)?)?
            .checked_div(365)?;
        let day_of_year = day_of_era.checked_sub(
            year_of_era
                .checked_mul(365)?
                .checked_add(year_of_era.checked_div(4)?)?
                .checked_sub(year_of_era.checked_div(100)?)?,
        )?;
        let mp = day_of_year
            .checked_mul(5)?
            .checked_add(2)?
            .checked_div(153)?;
        let day = day_of_year
            .checked_sub(mp.checked_mul(153)?.checked_add(2)?.checked_div(5)?)?
            .checked_add(1)?;
        let month = if mp < 10 {
            mp.checked_add(3)?
        } else {
            mp.checked_sub(9)?
        };
        let mut year = year_of_era.checked_add(era.checked_mul(400)?)?;
        if month <= 2 {
            year = year.checked_add(1)?;
        }
        if year > 9999 {
            return None;
        }
        Some((year, month, day, hour, minute, second))
    })();
    civil.map_or_else(
        || format!("ms:{ms}"),
        |(year, month, day, hour, minute, second)| {
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
        },
    )
}

/// Best-effort atomic write of `.ord/lock.owner` after acquiring `LockMode::Write`.
fn write_lock_owner(dir: &Path, mode: LockMode, command: &str) {
    let pid = std::process::id();
    let single_line_cmd = command.replace(['\r', '\n', '\0'], " ");
    let started_at = format_utc_timestamp(SystemClock.now());
    let payload = format!(
        "pid = {pid}\ncommand = {single_line_cmd}\nmode = {}\nstarted_at = {started_at}\n",
        mode.as_str()
    );
    let Ok((temp, mut file)) =
        temp_name::create_temp_file(dir, |suffix| format!("{LOCK_OWNER_FILE}.tmp-{suffix}"))
    else {
        return;
    };
    if file.write_all(payload.as_bytes()).is_err() {
        drop(file);
        let _ = fs::remove_file(&temp);
        return;
    }
    drop(file);
    let target = dir.join(LOCK_OWNER_FILE);
    if pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target).is_err() {
        let _ = fs::remove_file(&temp);
    }
}

/// Best-effort read of `.ord/lock.owner` for diagnostic context when `.ord/lock` is contended.
pub fn read_lock_owner(dir: &Path) -> Option<LockHolder> {
    let path = dir.join(LOCK_OWNER_FILE);
    let (file, _) = open_file_nofollow(&path, FileAccess::Read).ok()?;
    let mut bytes = Vec::with_capacity(LOCK_OWNER_READ_CAP);
    file.take(MAX_LOCK_OWNER_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_LOCK_OWNER_LEN) {
        return None;
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    parse_lock_owner(text)
}

fn parse_lock_owner(text: &str) -> Option<LockHolder> {
    let mut pid: Option<u32> = None;
    let mut command: Option<String> = None;
    let mut mode: Option<String> = None;
    let mut started_at: Option<String> = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "pid" => pid = value.parse().ok(),
            "command" if !value.is_empty() => command = Some(value.to_owned()),
            "mode" if !value.is_empty() => mode = Some(value.to_owned()),
            "started_at" if !value.is_empty() => started_at = Some(value.to_owned()),
            _ => {}
        }
    }
    Some(LockHolder {
        pid: pid?,
        command: command.unwrap_or_else(|| "ord".to_owned()),
        mode: mode.unwrap_or_else(|| "write".to_owned()),
        started_at: started_at.unwrap_or_else(|| "unknown".to_owned()),
    })
}

fn format_wait_notice(lock_path: &str, mode: LockMode, holder: Option<&LockHolder>) -> String {
    match holder {
        Some(h) => {
            let cmd = escape(h.command.as_bytes());
            format!(
                "ord: waiting for repository {} lock ({lock_path}, held by PID {}, command '{cmd}')...",
                mode.as_str(),
                h.pid
            )
        }
        None => format!(
            "ord: waiting for repository {} lock ({lock_path})...",
            mode.as_str()
        ),
    }
}

/// Takes the lock on an already-opened lock file, retrying every 100 ms until
/// `wait` is up. Emits at most one delayed stderr wait notice after
/// [`LOCK_WAIT_NOTICE_DELAY`] unless suppressed or `wait <= LOCK_WAIT_NOTICE_DELAY`.
fn lock_open_file(
    dir: &Path,
    path: &Path,
    file: File,
    mode: LockMode,
    wait: Duration,
    suppress_wait_notice: bool,
) -> Result<File, CliError> {
    lock_open_file_with_notice(
        dir,
        path,
        file,
        mode,
        wait,
        LOCK_WAIT_NOTICE_DELAY,
        suppress_wait_notice,
        |notice| {
            let _ = writeln!(io::stderr(), "{notice}");
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn lock_open_file_with_notice(
    dir: &Path,
    path: &Path,
    file: File,
    mode: LockMode,
    wait: Duration,
    notice_delay: Duration,
    suppress_wait_notice: bool,
    mut emit_notice: impl FnMut(&str),
) -> Result<File, CliError> {
    let started = Instant::now();
    let mut notice_emitted = false;
    loop {
        let tried = match mode {
            LockMode::Write => file.try_lock(),
            LockMode::Read => file.try_lock_shared(),
        };
        match tried {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => {
                let elapsed = started.elapsed();
                if elapsed >= wait {
                    let holder = read_lock_owner(dir).map(Box::new);
                    return Err(CliError::Locked {
                        lock_path: escape(path.as_os_str().as_encoded_bytes()),
                        requested_mode: mode,
                        waited: elapsed,
                        holder,
                    });
                }
                if !suppress_wait_notice
                    && !notice_emitted
                    && wait > notice_delay
                    && elapsed >= notice_delay
                {
                    let escaped_path = escape(path.as_os_str().as_encoded_bytes());
                    let holder = read_lock_owner(dir);
                    let notice = format_wait_notice(&escaped_path, mode, holder.as_ref());
                    emit_notice(&notice);
                    notice_emitted = true;
                }
                std::thread::sleep(LOCK_POLL.min(wait.saturating_sub(elapsed)));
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
mod tests;
