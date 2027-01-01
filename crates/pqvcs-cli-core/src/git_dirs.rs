//! Validated `.git` directory and linked Git worktree gitfile resolution.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::regular_file::read_bounded_from_file;

#[cfg(windows)]
use crate::helpers::is_reparse_point;
use crate::helpers::{is_real_dir_metadata, strip_windows_verbatim_prefix};
use crate::repo::{open_file_nofollow, FileAccess};
use crate::CliError;

/// Maximum bytes read from a `.git` gitfile or linked-worktree metadata file.
const MAX_GITFILE_BYTES: u64 = 4096;

/// Resolved Git directories for a primary repository or a validated linked Git
/// worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGitDirs {
    /// Per-worktree Git directory (`.git` for primary, `<common>/worktrees/<name>`
    /// for a linked worktree).
    pub git_dir: PathBuf,
    /// Shared common Git directory (`.git` for both primary and linked worktrees).
    pub common_dir: PathBuf,
    /// Whether `<root>/.git` is a linked Git worktree gitfile.
    pub is_linked_worktree: bool,
}

impl ResolvedGitDirs {
    /// Returns the shared `common_dir/info/exclude` path.
    pub fn info_exclude_path(&self) -> PathBuf {
        self.common_dir.join("info").join("exclude")
    }

    /// Returns the shared `common_dir/config` path.
    pub fn config_path(&self) -> PathBuf {
        self.common_dir.join("config")
    }

    /// Returns the per-worktree `git_dir/config.worktree` path.
    pub fn worktree_config_path(&self) -> PathBuf {
        self.git_dir.join("config.worktree")
    }

    /// Returns the shared `common_dir/hooks` directory path.
    pub fn hooks_dir(&self) -> PathBuf {
        self.common_dir.join("hooks")
    }

    /// Returns the per-worktree `git_dir/info/sparse-checkout` path.
    pub fn sparse_checkout_path(&self) -> PathBuf {
        self.git_dir.join("info").join("sparse-checkout")
    }

    /// Returns the per-worktree `git_dir/index` path.
    pub fn index_path(&self) -> PathBuf {
        self.git_dir.join("index")
    }

    /// Returns the per-worktree `git_dir/HEAD` path.
    pub fn head_path(&self) -> PathBuf {
        self.git_dir.join("HEAD")
    }

    /// Returns the per-worktree `git_dir/index.lock` path.
    pub fn index_lock_path(&self) -> PathBuf {
        self.git_dir.join("index.lock")
    }

    /// Returns the per-worktree `git_dir/HEAD.lock` path.
    pub fn head_lock_path(&self) -> PathBuf {
        self.git_dir.join("HEAD.lock")
    }

    /// Returns the shared `common_dir/packed-refs.lock` path.
    pub fn packed_refs_lock_path(&self) -> PathBuf {
        self.common_dir.join("packed-refs.lock")
    }

    /// Returns the known Git lock files as `(lock_name, lock_path, parent_dir)`
    /// tuples: per-worktree `index.lock` and `HEAD.lock` under `git_dir`, and
    /// shared `packed-refs.lock` under `common_dir`.
    pub fn lock_paths(&self) -> [(&'static str, PathBuf, &Path); 3] {
        [
            ("index.lock", self.index_lock_path(), self.git_dir.as_path()),
            ("HEAD.lock", self.head_lock_path(), self.git_dir.as_path()),
            (
                "packed-refs.lock",
                self.packed_refs_lock_path(),
                self.common_dir.as_path(),
            ),
        ]
    }
}

/// Checks that an opened Git metadata file or directory handle is owned by the
/// current user (via `uid == geteuid()` on Unix, or `GetSecurityInfo` on the
/// open handle on Windows).
#[cfg(unix)]
fn check_git_handle_owner(
    _path: &Path,
    _file: &fs::File,
    meta: &fs::Metadata,
) -> Result<(), CliError> {
    use std::os::unix::fs::MetadataExt;
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(CliError::NotColocatable(
            ".git worktree target is not owned by the current user",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn check_windows_git_owner(
    path: &Path,
    file: &fs::File,
    checker: &crate::repo::WindowsOwnerChecker,
) -> Result<(), CliError> {
    match checker.is_handle_owned(file) {
        Ok(true) => Ok(()),
        Ok(false) => Err(CliError::NotColocatable(
            ".git worktree target is not owned by the current user",
        )),
        Err(source) => Err(CliError::io(path, source)),
    }
}

#[cfg(windows)]
fn check_git_handle_owner(
    path: &Path,
    file: &fs::File,
    _meta: &fs::Metadata,
) -> Result<(), CliError> {
    check_windows_git_owner(
        path,
        file,
        &crate::repo::WindowsOwnerChecker::current_process(),
    )
}

/// Verifies that an already-opened Windows file or directory handle (opened
/// with `READ_CONTROL`) is owned by the current process user, or
/// `BUILTIN\Administrators` when the current process token is an administrator
/// member.
#[cfg(windows)]
pub fn check_windows_handle_owner(path: &Path, file: &fs::File) -> Result<(), CliError> {
    crate::repo::WindowsOwnerChecker::current_process().check_handle(path, file)
}

/// Validates that `dir` is a real local directory (not a symlink or reparse
/// point) and is owned by the current process user using a single
/// `READ_CONTROL` directory handle.
#[cfg(windows)]
pub fn validate_owned_windows_dir(dir: &Path) -> Result<(), CliError> {
    let (handle, metadata) = crate::repo::open_dir_handle(dir).map_err(|e| CliError::io(dir, e))?;
    if !is_real_dir_metadata(&metadata) {
        return Err(CliError::io(
            dir,
            io::Error::new(io::ErrorKind::InvalidData, "expected a directory"),
        ));
    }
    check_windows_handle_owner(dir, &handle)
}

#[cfg(not(any(unix, windows)))]
fn check_git_handle_owner(
    _path: &Path,
    _file: &fs::File,
    _meta: &fs::Metadata,
) -> Result<(), CliError> {
    Ok(())
}

/// Opens a regular file once without following symlinks or Windows reparse
/// points, verifies ownership on the opened handle/descriptor, and reads up to
/// [`MAX_GITFILE_BYTES`] from that same handle.
fn read_validated_git_meta_file(
    path: &Path,
    check_owner: impl FnOnce(&Path, &fs::File, &fs::Metadata) -> Result<(), CliError>,
) -> Result<String, CliError> {
    let (file, meta) = match open_file_nofollow(path, FileAccess::Read) {
        Ok(opened) => opened,
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Err(CliError::NotColocatable(
                ".git is a file (submodule or unsupported gitfile)",
            ));
        }
        Err(source) if source.kind() == io::ErrorKind::InvalidData => {
            return Err(CliError::NotColocatable(
                ".git worktree metadata file is not a regular file",
            ));
        }
        Err(source) => return Err(CliError::io(path, source)),
    };
    check_owner(path, &file, &meta)?;
    match read_bounded_from_file(file, Some(meta.len()), MAX_GITFILE_BYTES) {
        Ok(Some(bytes)) => {
            let text = std::str::from_utf8(&bytes).map_err(|_| {
                CliError::NotColocatable(".git worktree metadata file is not valid UTF-8")
            })?;
            Ok(text.to_owned())
        }
        Ok(None) => Err(CliError::NotColocatable(
            ".git worktree metadata file exceeds size limit",
        )),
        Err(source) => Err(CliError::io(path, source)),
    }
}

/// Validates that `dir` is a real, owned local directory (not a symlink or
/// Windows reparse point) using an opened directory descriptor or handle.
#[cfg(unix)]
fn validate_owned_real_dir(
    dir: &Path,
    check_owner: impl FnOnce(&Path, &fs::File, &fs::Metadata) -> Result<(), CliError>,
) -> Result<(), CliError> {
    use rustix::fs::{open, Mode, OFlags};
    use rustix::io::Errno;

    let fd = open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| match err {
        Errno::NOENT => CliError::NotColocatable(".git worktree target directory is missing"),
        Errno::LOOP => CliError::NotColocatable(
            ".git worktree target is a symlink; expected a local directory",
        ),
        Errno::NOTDIR => CliError::NotColocatable(".git worktree target is not a directory"),
        other => CliError::io(dir, io::Error::from(other)),
    })?;
    let file = fs::File::from(fd);
    let meta = file
        .metadata()
        .map_err(|source| CliError::io(dir, source))?;
    if !meta.is_dir() {
        return Err(CliError::NotColocatable(
            ".git worktree target is not a directory",
        ));
    }
    check_owner(dir, &file, &meta)
}

/// Validates that `dir` is a real, owned local directory (not a symlink or
/// Windows reparse point) using an opened directory descriptor or handle.
#[cfg(windows)]
fn validate_owned_real_dir(
    dir: &Path,
    check_owner: impl FnOnce(&Path, &fs::File, &fs::Metadata) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let (handle, meta) = match crate::repo::open_dir_handle(dir) {
        Ok(opened) => opened,
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Err(CliError::NotColocatable(
                ".git worktree target directory is missing",
            ));
        }
        Err(source) => return Err(CliError::io(dir, source)),
    };
    if meta.file_type().is_symlink() {
        return Err(CliError::NotColocatable(
            ".git worktree target is a symlink; expected a local directory",
        ));
    }
    if is_reparse_point(&meta) {
        return Err(CliError::NotColocatable(
            ".git worktree target is a reparse point or junction; expected a local directory",
        ));
    }
    if !is_real_dir_metadata(&meta) {
        return Err(CliError::NotColocatable(
            ".git worktree target is not a directory",
        ));
    }
    check_owner(dir, &handle, &meta)
}

/// Validates that `dir` is a real, owned local directory (not a symlink or
/// Windows reparse point) using an opened directory descriptor or handle.
#[cfg(not(any(unix, windows)))]
fn validate_owned_real_dir(
    dir: &Path,
    _check_owner: impl FnOnce(&Path, &fs::File, &fs::Metadata) -> Result<(), CliError>,
) -> Result<(), CliError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(CliError::NotColocatable(
            ".git worktree target is a symlink; expected a local directory",
        )),
        Ok(meta) if is_real_dir_metadata(&meta) => Ok(()),
        Ok(_) => Err(CliError::NotColocatable(
            ".git worktree target is not a directory",
        )),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Err(CliError::NotColocatable(
            ".git worktree target directory is missing",
        )),
        Err(source) => Err(CliError::io(dir, source)),
    }
}

/// Validates a linked Git worktree `.git` gitfile at `dot_git` under `root` and
/// returns its per-worktree `git_dir` and shared `common_dir`.
///
/// Rejects symlinks, Windows reparse points, submodules (which lack a
/// `commondir` under `<common>/worktrees/<name>`), arbitrary gitfiles, and
/// cross-owner targets.
pub fn resolve_linked_worktree_gitfile(
    root: &Path,
    dot_git: &Path,
) -> Result<ResolvedGitDirs, CliError> {
    resolve_linked_worktree_gitfile_with(root, dot_git, check_git_handle_owner)
}

fn resolve_linked_worktree_gitfile_with(
    root: &Path,
    dot_git: &Path,
    mut check_owner: impl FnMut(&Path, &fs::File, &fs::Metadata) -> Result<(), CliError>,
) -> Result<ResolvedGitDirs, CliError> {
    let raw = read_validated_git_meta_file(dot_git, &mut check_owner)?;
    let line = raw
        .strip_suffix('\n')
        .unwrap_or(&raw)
        .strip_suffix('\r')
        .unwrap_or(raw.strip_suffix('\n').unwrap_or(&raw));
    if line.contains('\n') || line.contains('\r') || line.contains('\0') {
        return Err(CliError::NotColocatable(
            ".git file has invalid multi-line or NUL content",
        ));
    }
    let Some(target_str) = line.strip_prefix("gitdir: ") else {
        return Err(CliError::NotColocatable(
            ".git file does not contain a valid gitdir pointer",
        ));
    };
    if target_str.is_empty() {
        return Err(CliError::NotColocatable(
            ".git file has an empty gitdir pointer",
        ));
    }
    let target_path = Path::new(target_str);
    let resolved_git_dir = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        root.join(target_path)
    };
    let git_dir =
        std::path::absolute(&resolved_git_dir).map_err(|s| CliError::io(&resolved_git_dir, s))?;
    validate_owned_real_dir(&git_dir, &mut check_owner)?;

    // Standard linked Git worktrees have a `commondir` file pointing to the
    // shared `.git` directory; submodules do not.
    let commondir_raw = read_validated_git_meta_file(&git_dir.join("commondir"), &mut check_owner)?;
    let commondir_str = commondir_raw.trim_end_matches(['\r', '\n']);
    if commondir_str.is_empty() || commondir_str.contains('\n') || commondir_str.contains('\0') {
        return Err(CliError::NotColocatable(
            ".git worktree commondir file is invalid",
        ));
    }
    let common_candidate = if Path::new(commondir_str).is_absolute() {
        PathBuf::from(commondir_str)
    } else {
        git_dir.join(commondir_str)
    };
    let common_dir = fs::canonicalize(&common_candidate).map_err(|_| {
        CliError::NotColocatable(".git worktree common directory cannot be resolved")
    })?;
    validate_owned_real_dir(&common_dir, &mut check_owner)?;

    // Verify `git_dir` is a direct child of `<common_dir>/worktrees`.
    let canonical_git_dir = fs::canonicalize(&git_dir)
        .map_err(|_| CliError::NotColocatable(".git worktree directory cannot be canonicalized"))?;
    let expected_worktrees_parent = common_dir.join("worktrees");
    if canonical_git_dir.parent() != Some(expected_worktrees_parent.as_path()) {
        return Err(CliError::NotColocatable(
            ".git is a file (submodule or non-standard worktree layout)",
        ));
    }

    // Verify `<git_dir>/gitdir` back-pointer matches `<root>/.git`.
    let back_raw = read_validated_git_meta_file(&git_dir.join("gitdir"), &mut check_owner)?;
    let back_str = back_raw.trim_end_matches(['\r', '\n']);
    let back_path = if Path::new(back_str).is_absolute() {
        PathBuf::from(back_str)
    } else {
        git_dir.join(back_str)
    };
    let canonical_back = fs::canonicalize(&back_path)
        .map_err(|_| CliError::NotColocatable(".git worktree back-pointer is invalid"))?;
    let canonical_dot_git = fs::canonicalize(dot_git)
        .map_err(|_| CliError::NotColocatable(".git file cannot be canonicalized"))?;
    if canonical_back != canonical_dot_git {
        return Err(CliError::NotColocatable(
            ".git worktree back-pointer does not match this checkout",
        ));
    }

    Ok(ResolvedGitDirs {
        git_dir: strip_windows_verbatim_prefix(&canonical_git_dir).into_owned(),
        common_dir: strip_windows_verbatim_prefix(&common_dir).into_owned(),
        is_linked_worktree: true,
    })
}

/// Validates `<root>/.git` and resolves its per-worktree `git_dir` and shared
/// `common_dir`. Accepts both standard `.git` directories and validated linked
/// Git worktree `.git` gitfiles.
pub fn resolve_git_dirs(root: &Path) -> Result<ResolvedGitDirs, CliError> {
    let dot_git = root.join(".git");
    match fs::symlink_metadata(&dot_git) {
        Ok(meta) if is_real_dir_metadata(&meta) => {
            let dot_git = strip_windows_verbatim_prefix(&dot_git).into_owned();
            Ok(ResolvedGitDirs {
                git_dir: dot_git.clone(),
                common_dir: dot_git,
                is_linked_worktree: false,
            })
        }
        Ok(meta) if meta.file_type().is_symlink() => Err(CliError::NotColocatable(
            ".git is a symlink; expected a local .git directory",
        )),
        #[cfg(windows)]
        Ok(meta) if is_reparse_point(&meta) => Err(CliError::NotColocatable(
            ".git is a reparse point or junction; expected a local .git directory",
        )),
        Ok(meta) if meta.is_file() => resolve_linked_worktree_gitfile(root, &dot_git),
        Ok(_) => Err(CliError::NotColocatable(".git is not a directory")),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Err(CliError::NotColocatable(
            ".git directory is missing in colocated repository",
        )),
        Err(source) => Err(CliError::io(&dot_git, source)),
    }
}

#[cfg(test)]
mod tests;
