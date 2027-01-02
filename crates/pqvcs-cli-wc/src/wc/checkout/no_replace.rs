//! Atomic no-replace rename helper for checkout Step 4 absent write targets.

use std::io;
use std::path::Path;

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
use rustix::fs::{renameat_with, RenameFlags};
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
use rustix::io::Errno;

use pqvcs_cli_core::error::CliError;

use crate::wc::state::{self, Entry};

use super::dir_cache::probe::{note_no_replace_rename_fallback, note_no_replace_rename_hit};
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
use super::dir_cache::DirLookup;
use super::fault::{self, Point};
use super::path_helpers::is_busy;
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
use super::path_helpers::{os_name, split_last};
#[cfg(windows)]
use super::staging::WindowsRecordMetadata;
use super::staging::{Staged, StagedGuard};
use super::{wait_for_retry, Ctx};

pub(super) enum NoReplaceResult {
    /// Target did not qualify for the no-replace fast path (`BeforeReplace` not fired).
    Skipped,
    /// Target was atomically committed or transitioned to `Pending`; caller returns `Ok(())`.
    Done,
    /// `BeforeReplace` fired and target fell back to the normal recheck/rename loop.
    Fallback { retrying: bool },
}

impl Ctx<'_> {
    /// Attempts the Step 4 atomic no-replace rename fast path for a write target
    /// observed as absent in Step 3.
    pub(super) fn try_commit_no_replace(
        &mut self,
        path: &[u8],
        e: &Entry,
        abs: &Path,
        staged_guard: &mut StagedGuard,
        waits: &mut std::slice::Iter<'_, u64>,
        #[cfg(windows)] captured_metadata: Option<WindowsRecordMetadata>,
    ) -> Result<NoReplaceResult, CliError> {
        let Some(Staged::Temp { temp, .. }) = staged_guard.0.as_ref() else {
            return Ok(NoReplaceResult::Skipped);
        };
        if !self.prepass_absent.remove(path) {
            return Ok(NoReplaceResult::Skipped);
        }
        let temp = temp.clone();
        fault::hit(Point::BeforeReplace(path.to_vec()))?;
        match self.rename_staged_no_replace(path, &temp, abs) {
            Ok(()) => {
                note_no_replace_rename_hit();
                self.finish_committed_write(
                    path,
                    abs,
                    staged_guard,
                    #[cfg(windows)]
                    captured_metadata,
                );
                Ok(NoReplaceResult::Done)
            }
            Err(err)
                if err.kind() == io::ErrorKind::AlreadyExists
                    || unsupported_no_replace_error(&err) =>
            {
                note_no_replace_rename_fallback();
                Ok(NoReplaceResult::Fallback { retrying: false })
            }
            Err(err) if is_busy(&err) => {
                if self.retry
                    && let Some(&ms) = waits.next()
                {
                    fault::hit(Point::RetryWait(path.to_vec()))?;
                    wait_for_retry(ms);
                    Ok(NoReplaceResult::Fallback { retrying: true })
                } else {
                    staged_guard.cleanup();
                    self.pending(path, Some(e), state::reason::IN_USE);
                    Ok(NoReplaceResult::Done)
                }
            }
            Err(err) => {
                staged_guard.cleanup();
                Err(CliError::io(abs, err))
            }
        }
    }

    /// Atomically renames a staged temporary file into `path` only if `path`
    /// does not already exist. Returns `ErrorKind::AlreadyExists` if an entry
    /// appeared concurrently, or `ErrorKind::Unsupported` / kernel unsupported
    /// errno when no-replace rename is unavailable on this platform or mount.
    pub(super) fn rename_staged_no_replace(
        &mut self,
        path: &[u8],
        temp: &Path,
        abs: &Path,
    ) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            let _ = abs;
            let (parent, name) = split_last(path);
            let name_os = os_name(name)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unnameable path"))?;
            let temp_name = temp
                .file_name()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing temp name"))?;
            let root = self.repo.root();
            match self.dir_cache.resolve(root, parent) {
                Ok(DirLookup::Dir(parent_fd)) => renameat_with(
                    parent_fd,
                    temp_name,
                    parent_fd,
                    name_os,
                    RenameFlags::NOREPLACE,
                )
                .map_err(io::Error::from),
                Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                    Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
                }
                #[cfg(not(target_os = "linux"))]
                Ok(DirLookup::SearchOnly) => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "no parent fd for no-replace rename",
                )),
                Err(CliError::Io { source, .. }) => Err(source),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "dir cache resolve failed for no-replace rename",
                )),
            }
        }
        #[cfg(windows)]
        {
            let _ = path;
            pqvcs_cli_core::windows_file_info::rename_no_replace(temp, abs)
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            windows
        )))]
        {
            let _ = (path, temp, abs);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no-replace rename unsupported on this platform",
            ))
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(super) fn unsupported_no_replace_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Unsupported
        || error.raw_os_error().is_some_and(|raw| {
            [Errno::INVAL, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS]
                .iter()
                .any(|errno| errno.raw_os_error() == raw)
        })
}

#[cfg(windows)]
pub(super) fn unsupported_no_replace_error(error: &io::Error) -> bool {
    // Win32 `ERROR_INVALID_FUNCTION` (1) and `ERROR_NOT_SUPPORTED` (50).
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SUPPORTED: i32 = 50;

    error.kind() == io::ErrorKind::Unsupported
        || matches!(
            error.raw_os_error(),
            Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED)
        )
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
pub(super) fn unsupported_no_replace_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Unsupported
}
