//! Platform-specific creation and permission checks for private key files.
//!
//! Unix uses mode `0600`; Windows uses an explicit protected DACL through
//! [`crate::windows_acl`]. Other platforms have no ACL model to enforce.

#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io;
use std::path::Path;

use crate::error::KeyStoreError;

/// Opens a new file that must not exist, mode 0600 on Unix and protected
/// current-user-only DACL (inheritance disabled) on Windows.
pub fn create_private(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        crate::windows_acl::create_private_file(path)
    }
    #[cfg(not(windows))]
    {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)
    }
}

/// On Unix, refuses a key file or key directory that grants group or others
/// any access (as OpenSSH does), or whose owner differs from the process
/// effective UID (`geteuid()`). On Windows, verifies that key files are owned
/// by the current process identity and that no ACE written on the file itself
/// grants access to another principal.
#[cfg(unix)]
pub fn check_private(path: &Path, meta: &fs::Metadata) -> Result<(), KeyStoreError> {
    super::check_private_unix(path, meta, rustix::process::geteuid().as_raw())
}

/// On Windows, verifies that key files are owned by the current process
/// identity, accepting both the user SID and the token default owner SID that
/// Windows stores for an elevated token, and that no ACE written on the file
/// itself grants access to another principal. ACEs inherited from the
/// containing directory are accepted: `%LOCALAPPDATA%` and `%TEMP%` carry
/// `SYSTEM` and `Administrators` ACEs that every file created there inherits,
/// and a file's own ACL cannot narrow the directory's policy. Directories are
/// not checked here; they inherit the standard user-profile ACLs.
#[cfg(windows)]
pub fn check_private(path: &Path, meta: &fs::Metadata) -> Result<(), KeyStoreError> {
    if meta.is_dir() {
        return Ok(());
    }
    crate::windows_acl::check_private_file(path)
}

/// On other non-Unix, non-Windows platforms there is no ACL model to check.
#[cfg(not(any(unix, windows)))]
pub fn check_private(_path: &Path, _meta: &fs::Metadata) -> Result<(), KeyStoreError> {
    Ok(())
}

/// Checks privacy on an already-open file handle.
///
/// On Windows this verifies the security descriptor directly from `file`
/// instead of reopening `path`, avoiding a redundant `CreateFileW` /
/// `CloseHandle` pair and eliminating a path-reopen TOCTOU window. On other
/// platforms this delegates to [`check_private`] using `meta`.
pub(super) fn check_private_file_handle(
    path: &Path,
    file: &File,
    meta: &fs::Metadata,
) -> Result<(), KeyStoreError> {
    #[cfg(windows)]
    {
        if meta.is_dir() {
            return Ok(());
        }
        crate::windows_acl::check_private_handle(path, file)
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        check_private(path, meta)
    }
}
