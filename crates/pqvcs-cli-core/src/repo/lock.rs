//! Repository lock acquisition, delayed wait notices, sibling holder metadata,
//! and timeout configuration.

use std::fs::{self, File, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pqvcs_kernel::clock::{Clock, SystemClock};

use crate::display::escape;
use crate::env;
use crate::error::CliError;
use crate::temp_name;

use super::{io_err, open_file_nofollow, FileAccess};

/// How long a command waits for the lock (Requirement 6.8).
pub(super) const LOCK_WAIT: Duration = Duration::from_secs(30);
/// How often a waiting command retries the lock.
#[cfg(not(test))]
const LOCK_POLL: Duration = Duration::from_millis(100);
/// Shorter retry cadence in unit tests so lock-contention tests stay fast.
#[cfg(test)]
const LOCK_POLL: Duration = Duration::from_millis(5);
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
pub(super) fn write_lock_owner(dir: &Path, mode: LockMode, command: &str) {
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

#[cfg(test)]
pub(super) mod lock_would_block_hook {
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut()>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    pub(in crate::repo) struct Guard(Option<Hook>);

    impl Drop for Guard {
        fn drop(&mut self) {
            HOOK.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }

    pub(in crate::repo) fn install(hook: impl FnMut() + 'static) -> Guard {
        let prev = HOOK.with(|slot| slot.borrow_mut().replace(Box::new(hook)));
        Guard(prev)
    }

    pub(super) fn notify() {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook();
            }
        });
    }
}

/// Holds the `.ord/lock` file handle and best-effort removes `.ord/lock.owner`
/// on drop while the OS lock is still held.
#[derive(Debug)]
pub(super) struct RepoLock {
    dir: PathBuf,
    owns_lock_owner: bool,
    _file: File,
}

impl RepoLock {
    pub(super) fn acquire(
        dir: &Path,
        path: &Path,
        file: File,
        mode: LockMode,
        wait: Duration,
        options: &LockOptions,
    ) -> Result<Self, CliError> {
        let locked = lock_open_file(dir, path, file, mode, wait, options.suppress_wait_notice)?;
        let owns_lock_owner = if mode == LockMode::Write {
            let cmd = options.command_name.as_deref().unwrap_or("ord");
            write_lock_owner(dir, mode, cmd);
            true
        } else {
            false
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            owns_lock_owner,
            _file: locked,
        })
    }
}

impl Drop for RepoLock {
    fn drop(&mut self) {
        if self.owns_lock_owner {
            let _ = fs::remove_file(self.dir.join(LOCK_OWNER_FILE));
        }
    }
}

/// Takes the lock on an already-opened lock file, retrying every 100 ms until
/// `wait` is up. Emits at most one delayed stderr wait notice after
/// [`LOCK_WAIT_NOTICE_DELAY`] unless suppressed or `wait <= LOCK_WAIT_NOTICE_DELAY`.
pub(super) fn lock_open_file(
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
pub(super) fn lock_open_file_with_notice(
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
                #[cfg(test)]
                lock_would_block_hook::notify();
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
pub(super) fn lock_wait(var: Option<&str>) -> Duration {
    var.and_then(|v| v.parse().ok())
        .map_or(LOCK_WAIT, Duration::from_millis)
}
