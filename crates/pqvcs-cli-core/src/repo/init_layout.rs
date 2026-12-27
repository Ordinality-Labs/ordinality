//! Repository initialization layout and filesystem capability probes.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

use crate::error::CliError;
use crate::temp_name;
use crate::wc::portable::Normalization;

use super::{
    exists, flush_dir, random16, set_init_metadata_owner, validate_repo_owner, Config, LockMode,
    Repo, DEFAULT_AUTO_PACK_LOOSE_BYTES, DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
    DEFAULT_GIT_PROVENANCE_TRAILERS, DEFAULT_HOOK_TIMEOUT_SECONDS, DEFAULT_MAX_NEW_FILE_SIZE,
    FORMAT, REPO_DIR,
};

/// Finds out whether names under `dir` are case-insensitive: creates
/// `case-probe-<lowercase letters>` there, looks up its uppercase form,
/// and removes it (Requirement 6.4).
pub fn case_probe(dir: &Path) -> Result<bool, CliError> {
    let (path, file, letters) =
        temp_name::create_temp_file_alpha(dir, |letters| format!("case-probe-{letters}"))
            .map_err(|(err_path, source)| CliError::io(err_path, source))?;
    drop(file);
    let upper = dir.join(format!("case-probe-{letters}").to_uppercase());
    let found = match fs::symlink_metadata(&upper) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CliError::io(upper.as_path(), e)),
    };
    fs::remove_file(&path).map_err(|e| CliError::io(path.as_path(), e))?;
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
            .map_err(|(err_path, source)| CliError::io(err_path, source))?;
    drop(file);
    let decomposed = dir.join(format!("norm-probe-{letters}-e\u{301}"));
    let latin = match fs::symlink_metadata(&decomposed) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CliError::io(decomposed.as_path(), e)),
    };
    fs::remove_file(&path).map_err(|e| CliError::io(path.as_path(), e))?;
    if !latin? {
        return Ok(Normalization::None);
    }

    let (path, file, letters) =
        temp_name::create_temp_file_alpha(dir, |letters| format!("norm-probe-{letters}-\u{f900}"))
            .map_err(|(err_path, source)| CliError::io(err_path, source))?;
    drop(file);
    let unified = dir.join(format!("norm-probe-{letters}-\u{8c48}"));
    let cjk = match fs::symlink_metadata(&unified) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CliError::io(unified.as_path(), e)),
    };
    fs::remove_file(&path).map_err(|e| CliError::io(path.as_path(), e))?;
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
pub(crate) fn claim(target: &Path) -> Result<(), CliError> {
    match fs::create_dir(target) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            Err(CliError::RepositoryExists(target.to_path_buf()))
        }
        Err(e) => Err(CliError::io(target, e)),
    }
}

/// Removes the claim after a failed rename. `remove_dir` removes only an
/// empty directory, so nothing put in it since is lost.
pub(crate) fn unclaim(target: &Path) {
    let _ = fs::remove_dir(target);
}

/// Creates a new `.ord-init-<suffix>` directory in `root`, never reusing one.
pub(crate) fn make_init_dir(root: &Path) -> Result<PathBuf, CliError> {
    temp_name::create_prefixed_temp_dir(root, temp_name::INIT_DIR_PREFIX)
        .map_err(|(path, source)| CliError::io(path, source))
}

/// Builds and flushes the empty layout inside `temp`.
pub(super) fn build_layout(
    temp: &Path,
    hash: HashAlgorithm,
    profile: Profile,
) -> Result<(), CliError> {
    build_layout_inner(temp, hash, profile, true)?;
    flush_dir(temp)
}

/// Builds the empty layout inside `temp` without per-file or directory syncs,
/// for callers that populate `temp` further and execute a single staging flush
/// pass via [`flush_staging_layout`] before atomic rename to `.ord`.
pub(super) fn build_layout_unflushed(
    temp: &Path,
    hash: HashAlgorithm,
    profile: Profile,
) -> Result<(), CliError> {
    build_layout_inner(temp, hash, profile, false)
}

/// Flushes the staged `.ord-init` directory in a single pass before atomic
/// rename to `.ord`.
pub(super) fn flush_staging_layout(temp: &Path) -> Result<(), CliError> {
    #[cfg(target_os = "linux")]
    {
        let dir = File::open(temp).map_err(|e| CliError::io(temp, e))?;
        match rustix::fs::syncfs(&dir) {
            Ok(()) => Ok(()),
            Err(errno) if errno == rustix::io::Errno::NOSYS || errno == rustix::io::Errno::PERM => {
                flush_tree_targeted(temp)
            }
            Err(errno) => Err(CliError::io(temp, io::Error::from(errno))),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let config_path = temp.join("config");
        let lock_path = temp.join("lock");
        for path in [&config_path, &lock_path] {
            let file = File::open(path).map_err(|e| CliError::io(path.as_path(), e))?;
            file.sync_all()
                .map_err(|e| CliError::io(path.as_path(), e))?;
        }
        flush_dir(temp)
    }
}

#[cfg(target_os = "linux")]
fn flush_tree_targeted(root: &Path) -> Result<(), CliError> {
    let mut dirs = vec![root.to_path_buf()];
    let mut idx = 0;
    while let Some(dir) = dirs.get(idx).cloned() {
        idx = idx.saturating_add(1);
        for entry in fs::read_dir(&dir).map_err(|e| CliError::io(dir.as_path(), e))? {
            let entry = entry.map_err(|e| CliError::io(dir.as_path(), e))?;
            let path = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| CliError::io(path.as_path(), e))?;
            if ft.is_dir() {
                dirs.push(path);
            } else if ft.is_file() {
                let file = File::open(&path).map_err(|e| CliError::io(path.as_path(), e))?;
                file.sync_all()
                    .map_err(|e| CliError::io(path.as_path(), e))?;
            }
        }
    }
    for dir in dirs.into_iter().rev() {
        flush_dir(&dir)?;
    }
    Ok(())
}

fn build_layout_inner(
    temp: &Path,
    hash: HashAlgorithm,
    profile: Profile,
    flush_files: bool,
) -> Result<(), CliError> {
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
        commit_msg_hook: None,
        post_save_hook: None,
        pre_push_hook: None,
        allow_tracked_pre_save_hook: false,
        allow_tracked_hooks: false,
        git_pre_commit_hook: false,
        git_hooks: false,
        git_pre_push_hook: false,
        hook_timeout_seconds: DEFAULT_HOOK_TIMEOUT_SECONDS,
        lock_timeout_ms: None,
        auto_pack_loose_objects: DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
        auto_pack_loose_bytes: DEFAULT_AUTO_PACK_LOOSE_BYTES,
    };
    create_layout_file(
        &temp.join("config"),
        config.render().as_bytes(),
        flush_files,
    )?;
    // An empty file is an empty Operation_Log.
    create_layout_file(&temp.join("oplog"), b"", flush_files)?;
    create_layout_file(&temp.join("lock"), b"", flush_files)?;
    for name in ["objects", "signers", "runs"] {
        let path = temp.join(name);
        fs::create_dir(&path).map_err(|e| CliError::io(path.as_path(), e))?;
    }
    Ok(())
}

fn create_layout_file(path: &Path, bytes: &[u8], flush: bool) -> Result<(), CliError> {
    if flush {
        create_flushed(path, bytes)
    } else {
        let mut file = File::create_new(path).map_err(|e| CliError::io(path, e))?;
        file.write_all(bytes).map_err(|e| CliError::io(path, e))
    }
}

/// Creates `path` (it must not exist), writes `bytes` and flushes the file.
pub(crate) fn create_flushed(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = File::create_new(path).map_err(|e| CliError::io(path, e))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| CliError::io(path, e))
}

/// Builds a repository in `<root>/.ord-init-<random>`, invokes `before_rename`,
/// atomically renames it to `<root>/.ord`, and opens it for writing.
pub(super) fn init_with(
    root: &Path,
    hash: HashAlgorithm,
    profile: Profile,
    before_rename: impl FnOnce(),
) -> Result<Repo, CliError> {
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
        match rename_with_retry(&temp, &target) {
            Ok(()) => flush_dir(root),
            Err(source) => {
                unclaim(&target);
                if exists(&target)? {
                    Err(CliError::RepositoryExists(target.clone()))
                } else {
                    Err(CliError::io(target.as_path(), source))
                }
            }
        }
    });
    if let Err(e) = built {
        // Best effort: the temporary directory is ours and useless now.
        let _ = fs::remove_dir_all(&temp);
        return Err(e);
    }
    Repo::open_dir(root, &target, LockMode::Write, None, Some("init"))
}

/// Builds a repository in `<root>/.ord-init-<random>`, runs `setup` against
/// the staged repository, performs a single staging flush pass, atomically
/// renames it to `<root>/.ord`, and returns the opened [`Repo`] and result.
pub(super) fn init_with_setup<T>(
    root: &Path,
    hash: HashAlgorithm,
    profile: Profile,
    setup: impl FnOnce(&Repo) -> Result<T, CliError>,
) -> Result<(Repo, T), CliError> {
    let target = root.join(REPO_DIR);
    if exists(&target)? {
        return Err(CliError::RepositoryExists(target));
    }
    let temp = make_init_dir(root)?;
    let built = (|| -> Result<T, CliError> {
        build_layout_unflushed(&temp, hash, profile)?;
        set_init_metadata_owner(&temp)?;
        let value = {
            #[cfg(target_os = "linux")]
            let mut staged = Repo::open_dir(root, &temp, LockMode::Write, None, Some("init"))?;
            #[cfg(target_os = "linux")]
            {
                staged.defer_staging_sync = true;
            }
            #[cfg(not(target_os = "linux"))]
            let staged = Repo::open_dir(root, &temp, LockMode::Write, None, Some("init"))?;
            setup(&staged)?
        };
        flush_staging_layout(&temp)?;
        validate_repo_owner(&temp)?;
        claim(&target)?;
        match rename_with_retry(&temp, &target) {
            Ok(()) => {
                flush_dir(root)?;
                Ok(value)
            }
            Err(source) => {
                unclaim(&target);
                if exists(&target)? {
                    Err(CliError::RepositoryExists(target.clone()))
                } else {
                    Err(CliError::io(target.as_path(), source))
                }
            }
        }
    })();
    let value = match built {
        Ok(value) => value,
        Err(e) => {
            let _ = fs::remove_dir_all(&temp);
            return Err(e);
        }
    };
    let repo = Repo::open_dir(root, &target, LockMode::Write, None, Some("init"))?;
    Ok((repo, value))
}
