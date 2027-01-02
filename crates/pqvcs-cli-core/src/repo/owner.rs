//! Repository metadata ownership checks and Windows owner normalization.

#[cfg(any(unix, windows))]
use std::fs;
use std::fs::File;
#[cfg(windows)]
use std::fs::OpenOptions;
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

#[cfg(all(windows, test))]
pub(crate) fn set_metadata_entries_owner(temp: &Path, entries: &[&str]) -> Result<(), CliError> {
    let user = crate::windows_owner::current_process_sid().map_err(|e| CliError::io(temp, e))?;
    set_owner(temp, user)?;
    for name in entries {
        set_owner(&temp.join(name), user)?;
    }
    Ok(())
}

#[cfg(windows)]
fn security_handle_real_dir(path: &Path, access: u32) -> io::Result<File> {
    let handle = security_handle(path, access)?;
    let meta = handle.metadata()?;
    if !super::is_real_dir(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a repository directory",
        ));
    }
    Ok(handle)
}

#[cfg(windows)]
fn normalize_and_validate_dir(
    path: &Path,
    user: &crate::windows_owner::Sid,
) -> Result<(), CliError> {
    use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_OWNER};

    set_owner_with(
        path,
        user,
        |p| security_handle_real_dir(p, READ_CONTROL | WRITE_OWNER),
        |p| security_handle_real_dir(p, READ_CONTROL),
        crate::windows_owner::file_owner_sid,
        crate::windows_owner::set_file_owner_sid,
    )
}

/// Normalizes ownership and validates entry types and reparse-point safety for
/// staged `Repo::init` directories in a single pass before publication.
/// Staged regular files (`config`, `oplog`, `lock`) normalize ownership on
/// their creation handles in `init_layout::build_layout`.
#[cfg(windows)]
pub(super) fn normalize_and_validate_init_dir(temp: &Path) -> Result<(), CliError> {
    let user = crate::windows_owner::current_process_sid().map_err(|e| CliError::io(temp, e))?;
    normalize_and_validate_dir(temp, user)?;
    for name in ["objects", "signers", "runs"] {
        normalize_and_validate_dir(&temp.join(name), user)?;
    }
    Ok(())
}

/// Normalizes ownership and validates entry types and symlink safety for all
/// staged `Repo::init` entries in a single pass before publication.
#[cfg(not(windows))]
pub(super) fn normalize_and_validate_init_dir(temp: &Path) -> Result<(), CliError> {
    super::validate_repo_owner(temp)
}

/// Checks the ownership trust rule for a primary repository directory and reads
/// its `.ord/config` in a single pass so secondary workspace initialization can
/// hand off the parsed [`super::Config`] directly to
/// [`super::Repo::finish_open_with_config`].
pub(crate) fn validate_repo_owner_and_read_config(dir: &Path) -> Result<super::Config, CliError> {
    #[cfg(unix)]
    let uid = rustix::process::geteuid().as_raw();
    #[cfg(unix)]
    let mut check_owner = |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
    #[cfg(windows)]
    let checker = WindowsOwnerChecker::current_process();
    #[cfg(windows)]
    let mut check_owner = |path: &Path, file: &File| checker.check_handle(path, file);
    #[cfg(not(any(unix, windows)))]
    let mut check_owner = |_: &Path, _: &std::fs::Metadata| Ok(());

    #[cfg(not(windows))]
    {
        let metadata = std::fs::symlink_metadata(dir).map_err(|e| CliError::io(dir, e))?;
        if !metadata.is_dir() {
            return Err(super::not_repo_dir_error(dir));
        }
        check_owner(dir, &metadata)?;
    }
    #[cfg(windows)]
    {
        let (dir_handle, dir_meta) =
            super::open_dir_handle(dir).map_err(|e| CliError::io(dir, e))?;
        if !super::is_real_dir(&dir_meta) {
            return Err(super::not_repo_dir_error(dir));
        }
        check_owner(dir, &dir_handle)?;
    }

    let config_path = dir.join("config");
    let (config_file, config_meta) =
        super::open_file_nofollow(&config_path, super::FileAccess::Read)
            .map_err(|e| CliError::io(config_path.as_path(), e))?;
    super::check_file_owner(&config_path, &config_file, &config_meta, &mut check_owner)?;
    let config = super::read_config_from_file(&config_path, config_file)?;
    super::check_entry_owner(&dir.join("lock"), false, &mut check_owner)?;
    super::check_oplog_owner(&dir.join("oplog"), &mut check_owner)?;
    Ok(config)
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
fn set_handle_owner_with_io<H, S: PartialEq>(
    handle: &H,
    user: &S,
    mut get_owner: impl FnMut(&H) -> io::Result<Option<S>>,
    mut write_owner: impl FnMut(&H, &S) -> io::Result<()>,
) -> io::Result<()> {
    if get_owner(handle)?.is_some_and(|owner| owner == *user) {
        return Ok(());
    }
    write_owner(handle, user)
}

#[cfg(test)]
pub(super) fn set_handle_owner_with<H, S: PartialEq>(
    path: &Path,
    handle: &H,
    user: &S,
    get_owner: impl FnMut(&H) -> io::Result<Option<S>>,
    write_owner: impl FnMut(&H, &S) -> io::Result<()>,
) -> Result<(), CliError> {
    set_handle_owner_with_io(handle, user, get_owner, write_owner)
        .map_err(|e| CliError::io(path, e))
}

#[cfg(any(windows, test))]
fn open_and_set_owner_with_io<H, S: PartialEq>(
    path: &Path,
    user: &S,
    mut open_rw: impl FnMut(&Path) -> io::Result<H>,
    mut open_read: impl FnMut(&Path) -> io::Result<H>,
    mut get_owner: impl FnMut(&H) -> io::Result<Option<S>>,
    write_owner: impl FnMut(&H, &S) -> io::Result<()>,
) -> io::Result<H> {
    let handle = match open_rw(path) {
        Ok(handle) => handle,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let ro_handle = match open_read(path) {
                Ok(handle) => handle,
                Err(ro_err) if ro_err.kind() == io::ErrorKind::AlreadyExists => {
                    return Err(ro_err);
                }
                Err(_) => return Err(err),
            };
            let matched =
                get_owner(&ro_handle).is_ok_and(|owner| owner.is_some_and(|sid| sid == *user));
            if matched {
                return Ok(ro_handle);
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    set_handle_owner_with_io(&handle, user, get_owner, write_owner)?;
    Ok(handle)
}

#[cfg(windows)]
pub(crate) fn create_and_set_owner_with_io<H, S: PartialEq>(
    path: &Path,
    user: &S,
    mut create_rw: impl FnMut(&Path) -> io::Result<H>,
    mut create_read: impl FnMut(&Path) -> io::Result<H>,
    get_owner: impl FnMut(&H) -> io::Result<Option<S>>,
    write_owner: impl FnMut(&H, &S) -> io::Result<()>,
    remove_created: impl FnOnce(&Path),
) -> io::Result<H> {
    let created = std::cell::Cell::new(false);
    let result = open_and_set_owner_with_io(
        path,
        user,
        |p| {
            let handle = create_rw(p)?;
            created.set(true);
            Ok(handle)
        },
        |p| {
            let handle = create_read(p)?;
            created.set(true);
            Ok(handle)
        },
        get_owner,
        write_owner,
    );
    if result.is_err() && created.get() {
        // The created handle was already dropped inside `open_and_set_owner_with_io`,
        // so removing `path` succeeds even on Windows without FILE_SHARE_DELETE.
        remove_created(path);
    }
    result
}

#[cfg(any(windows, test))]
pub(super) fn open_and_set_owner_with<H, S: PartialEq>(
    path: &Path,
    user: &S,
    open_rw: impl FnMut(&Path) -> io::Result<H>,
    open_read: impl FnMut(&Path) -> io::Result<H>,
    get_owner: impl FnMut(&H) -> io::Result<Option<S>>,
    write_owner: impl FnMut(&H, &S) -> io::Result<()>,
) -> Result<H, CliError> {
    open_and_set_owner_with_io(path, user, open_rw, open_read, get_owner, write_owner)
        .map_err(|e| CliError::io(path, e))
}

#[cfg(any(windows, test))]
pub(super) fn set_owner_with<H, S: PartialEq>(
    path: &Path,
    user: &S,
    open_rw: impl FnMut(&Path) -> io::Result<H>,
    open_read: impl FnMut(&Path) -> io::Result<H>,
    get_owner: impl FnMut(&H) -> io::Result<Option<S>>,
    write_owner: impl FnMut(&H, &S) -> io::Result<()>,
) -> Result<(), CliError> {
    open_and_set_owner_with(path, user, open_rw, open_read, get_owner, write_owner).map(|_| ())
}

#[cfg(windows)]
fn create_new_handle(path: &Path, access: u32) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    options.access_mode(access);
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    options.open(path)
}

/// Creates a new regular file at `path` (failing with `AlreadyExists` if it
/// already exists) and normalizes its Windows owner SID on the newly created
/// handle without reopening `path` or its parent directory. If owner
/// normalization fails after file creation, closes the handle and removes
/// `path`.
#[cfg(windows)]
pub(crate) fn create_new_file_with_owner_io(path: &Path) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, READ_CONTROL, WRITE_OWNER,
    };

    let user = crate::windows_owner::current_process_sid()?;
    let base_access = FILE_GENERIC_READ | FILE_GENERIC_WRITE | READ_CONTROL;
    create_and_set_owner_with_io(
        path,
        user,
        |p| create_new_handle(p, base_access | WRITE_OWNER),
        |p| create_new_handle(p, base_access),
        crate::windows_owner::file_owner_sid,
        crate::windows_owner::set_file_owner_sid,
        |p| {
            let _ = fs::remove_file(p);
        },
    )
}

#[cfg(not(windows))]
pub(crate) fn create_new_file_with_owner_io(path: &Path) -> io::Result<File> {
    File::create_new(path)
}

/// Creates a new regular file at `path` (failing with `AlreadyExists` if it
/// already exists) and normalizes its Windows owner SID on the newly created
/// handle without reopening `path` or its parent directory.
pub(crate) fn create_new_file_with_owner(path: &Path) -> Result<File, CliError> {
    create_new_file_with_owner_io(path).map_err(|e| CliError::io(path, e))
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
