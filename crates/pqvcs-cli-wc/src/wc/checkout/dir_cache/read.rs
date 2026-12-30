//! FD-anchored Unix directory listing helpers for [`DirFdCache`].

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use rustix::fs::{openat, Dir, Mode as FsMode, OFlags};
use rustix::io::Errno;

use super::{abs_path, is_non_dir_errno, DirFdCache, DirLookup};

pub(crate) fn abs_path_or_root(root: &Path, rel: &[u8]) -> PathBuf {
    if rel.is_empty() {
        root.to_path_buf()
    } else {
        abs_path(root, rel).unwrap_or_else(|| root.to_path_buf())
    }
}

/// Outcome of opening a verified working-copy directory for FD-anchored entry
/// iteration via [`DirFdCache::read_dir`].
pub(crate) enum DirRead {
    /// Opened readable directory handle (`openat` on `"."` with
    /// `O_RDONLY | O_DIRECTORY | O_CLOEXEC`) and its `rustix::fs::Dir` stream.
    Open { fd: OwnedFd, dir: Dir },
    /// A component cannot be named on this platform.
    Unnameable,
    /// The directory or one of its ancestors does not exist.
    Absent,
    /// An ancestor or the directory itself is not a real directory.
    Blocked(Vec<u8>),
    /// The directory exists as a real directory, but cannot be listed
    /// (`EACCES` on Linux `O_PATH` descriptors or `DirLookup::SearchOnly` on
    /// non-Linux Unix).
    Unreadable,
}

impl DirFdCache {
    fn open_self_for_read(&self, rel: &[u8]) -> Option<Result<OwnedFd, Errno>> {
        let dir_fd = if rel.is_empty() {
            self.root_fd.as_fd()
        } else {
            let &idx = self.index.get(rel)?;
            self.slots.get(idx).and_then(Option::as_ref)?.fd.as_fd()
        };
        Some(openat(
            dir_fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            FsMode::empty(),
        ))
    }

    /// Resolves `dir` (`b""` for the working-copy root) through this cache,
    /// re-opens `"."` with `O_RDONLY | O_DIRECTORY | O_CLOEXEC`, and returns
    /// an FD-anchored [`rustix::fs::Dir`] stream.
    pub(crate) fn read_dir(&mut self, root: &Path, dir: &[u8]) -> Result<DirRead, CliError> {
        match self.resolve(root, dir)? {
            DirLookup::Dir(_) => {}
            DirLookup::Unnameable => return Ok(DirRead::Unnameable),
            DirLookup::Absent => return Ok(DirRead::Absent),
            DirLookup::Blocked(blocker) => return Ok(DirRead::Blocked(blocker)),
            #[cfg(not(target_os = "linux"))]
            DirLookup::SearchOnly => return Ok(DirRead::Unreadable),
        }
        let opened = match self.open_self_for_read(dir) {
            Some(Err(e @ (Errno::MFILE | Errno::NFILE))) => {
                if self.shrink_for_fd_pressure(dir) {
                    self.open_self_for_read(dir)
                } else {
                    Some(Err(e))
                }
            }
            res => res,
        };
        let fd = match opened {
            Some(Ok(fd)) => fd,
            Some(Err(Errno::ACCESS)) => return Ok(DirRead::Unreadable),
            Some(Err(Errno::NOENT)) | None => return Ok(DirRead::Absent),
            Some(Err(e)) if is_non_dir_errno(e) => return Ok(DirRead::Blocked(dir.to_vec())),
            Some(Err(e)) => {
                return Err(CliError::io(
                    abs_path_or_root(root, dir),
                    io::Error::from(e),
                ));
            }
        };
        match Dir::read_from(&fd) {
            Ok(entries) => Ok(DirRead::Open { fd, dir: entries }),
            Err(Errno::ACCESS) => Ok(DirRead::Unreadable),
            Err(Errno::NOENT) => Ok(DirRead::Absent),
            Err(e) if is_non_dir_errno(e) => Ok(DirRead::Blocked(dir.to_vec())),
            Err(e) => Err(CliError::io(
                abs_path_or_root(root, dir),
                io::Error::from(e),
            )),
        }
    }
}
