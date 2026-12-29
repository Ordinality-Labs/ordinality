//! Repository metadata ownership checks and Windows owner normalization.

#[cfg(unix)]
use std::fs;
#[cfg(windows)]
use std::fs::{File, OpenOptions};
#[cfg(any(windows, test))]
use std::io;
use std::path::Path;

use crate::error::CliError;

#[cfg(windows)]
pub(crate) fn set_metadata_entry_owner(path: &Path) -> Result<(), CliError> {
    let user = crate::windows_owner::current_process_sid().map_err(|e| CliError::io(path, e))?;
    set_owner(path, user)
}

#[cfg(not(windows))]
pub(crate) fn set_metadata_entry_owner(_path: &Path) -> Result<(), CliError> {
    Ok(())
}

#[cfg(windows)]
pub(crate) fn set_metadata_entries_owner(temp: &Path, entries: &[&str]) -> Result<(), CliError> {
    let user = crate::windows_owner::current_process_sid().map_err(|e| CliError::io(temp, e))?;
    set_owner(temp, user)?;
    for name in entries {
        set_owner(&temp.join(name), user)?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn set_metadata_entries_owner(_temp: &Path, _entries: &[&str]) -> Result<(), CliError> {
    Ok(())
}

pub(super) fn set_init_metadata_owner(temp: &Path) -> Result<(), CliError> {
    set_metadata_entries_owner(
        temp,
        &["config", "lock", "oplog", "objects", "signers", "runs"],
    )
}

#[cfg(unix)]
pub(crate) fn require_owner(path: &Path, meta: &fs::Metadata, uid: u32) -> Result<(), CliError> {
    use std::os::unix::fs::MetadataExt;

    if meta.uid() != uid {
        return Err(super::owner_denied(path));
    }
    Ok(())
}

/// Opens a file or directory for a security operation. Rust's OpenOptions does
/// the same long-path conversion as the rest of the filesystem code.
#[cfg(windows)]
pub(super) fn security_handle(path: &Path, access: u32) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    #[cfg(test)]
    super::owner_tests::security_handle_log::record();
    let mut options = OpenOptions::new();
    options.access_mode(access);
    options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    options.open(path)
}

#[cfg(any(windows, test))]
pub(super) fn owner_is_trusted(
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

#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum ExpectedUserSid {
    CurrentProcess,
    #[cfg(test)]
    Fixed(crate::windows_owner::Sid),
}

#[cfg(windows)]
impl ExpectedUserSid {
    fn resolve(&self) -> io::Result<&crate::windows_owner::Sid> {
        match self {
            Self::CurrentProcess => crate::windows_owner::current_process_sid(),
            #[cfg(test)]
            Self::Fixed(sid) => Ok(sid),
        }
    }
}

/// The Windows owner check follows Git's narrow rule: the security
/// descriptor's owner SID must be the current process token's user SID, or
/// BUILTIN\Administrators only when CheckTokenMembership says the current
/// process token is a member of that group. There are no broader exceptions.
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WindowsOwnerChecker {
    user: ExpectedUserSid,
}

#[cfg(windows)]
impl WindowsOwnerChecker {
    pub(crate) fn current_process() -> Self {
        Self {
            user: ExpectedUserSid::CurrentProcess,
        }
    }

    #[cfg(test)]
    pub(crate) fn new(user: crate::windows_owner::Sid) -> Self {
        Self {
            user: ExpectedUserSid::Fixed(user),
        }
    }

    /// Returns whether `file` is owned by the expected user or Administrators.
    pub(crate) fn is_handle_owned(&self, file: &File) -> io::Result<bool> {
        let Some(owner) = crate::windows_owner::file_owner_sid(file)? else {
            return Ok(false);
        };
        let user = self.user.resolve()?;
        let owner_is_user = owner == *user;
        let owner_is_administrators = if owner_is_user {
            false
        } else {
            owner == *crate::windows_owner::builtin_administrators_sid()?
        };
        owner_is_trusted(
            owner_is_user,
            owner_is_administrators,
            crate::windows_owner::current_token_is_admin_member,
        )
    }

    pub(crate) fn check_handle(&self, path: &Path, file: &File) -> Result<(), CliError> {
        match self.is_handle_owned(file) {
            Ok(true) => Ok(()),
            Ok(false) => Err(super::owner_denied(path)),
            Err(e) => Err(CliError::io(path, e)),
        }
    }
}

#[cfg(any(windows, test))]
pub(super) fn set_owner_with<H, S: PartialEq>(
    path: &Path,
    user: &S,
    mut open_rw: impl FnMut(&Path) -> io::Result<H>,
    mut open_read: impl FnMut(&Path) -> io::Result<H>,
    mut get_owner: impl FnMut(&H) -> io::Result<Option<S>>,
    mut write_owner: impl FnMut(&H, &S) -> io::Result<()>,
) -> Result<(), CliError> {
    let handle = match open_rw(path) {
        Ok(handle) => handle,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let matched = open_read(path)
                .and_then(|ro_handle| get_owner(&ro_handle))
                .is_ok_and(|owner| owner.is_some_and(|sid| sid == *user));
            if matched {
                return Ok(());
            }
            return Err(CliError::io(path, err));
        }
        Err(err) => return Err(CliError::io(path, err)),
    };
    if get_owner(&handle)
        .map_err(|e| CliError::io(path, e))?
        .is_some_and(|owner| owner == *user)
    {
        return Ok(());
    }
    write_owner(&handle, user).map_err(|e| CliError::io(path, e))
}

#[cfg(windows)]
pub(super) fn set_owner(path: &Path, user: &crate::windows_owner::Sid) -> Result<(), CliError> {
    use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_OWNER};

    set_owner_with(
        path,
        user,
        |p| security_handle(p, READ_CONTROL | WRITE_OWNER),
        |p| security_handle(p, READ_CONTROL),
        crate::windows_owner::file_owner_sid,
        crate::windows_owner::set_file_owner_sid,
    )
}
