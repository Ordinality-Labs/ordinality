//! Repository initialization layout and filesystem capability probes.

#[cfg(windows)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

use crate::error::CliError;
use crate::repo_workspace::OPLOG_LOCK_FILE;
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

/// Error returned by [`Repo::init_and_populate`], distinguishing failures
/// before `.ord` is published from failures after the atomic rename.
#[derive(Debug)]
pub enum PublishedInitError<T> {
    /// Initialization failed before `.ord` was renamed into place; the staging
    /// directory was cleaned up.
    BeforePublish(CliError),
    /// `.ord` was atomically renamed into place after `populate` returned
    /// `output`, then a post-publish step failed.
    AfterPublish {
        /// Value returned by the pre-publish populate callback.
        output: T,
        /// The post-publish error.
        source: CliError,
    },
}

/// Builds the empty layout inside `temp` without issuing per-file sync barriers
/// on empty placeholder files or intermediate directory flushes. Callers must
/// invoke [`flush_staged_layout`] before renaming `temp` into `<root>/.ord`.
pub(super) fn build_layout(
    temp: &Path,
    hash: HashAlgorithm,
    profile: Profile,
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
    create_unflushed(&temp.join("config"), config.render().as_bytes())?;
    // An empty file is an empty Operation_Log.
    create_unflushed(&temp.join("oplog"), b"")?;
    create_unflushed(&temp.join("lock"), b"")?;
    create_unflushed(&temp.join(OPLOG_LOCK_FILE), b"")?;
    for name in ["objects", "signers", "runs"] {
        let path = temp.join(name);
        fs::create_dir(&path).map_err(|e| CliError::io(path.as_path(), e))?;
    }
    Ok(())
}

/// Issues one durability barrier for all staged `.ord` files and directories
/// inside `temp` immediately before renaming `temp` into `<root>/.ord`.
pub(super) fn flush_staged_layout(temp: &Path) -> Result<(), CliError> {
    #[cfg(target_os = "linux")]
    {
        let dir = File::open(temp).map_err(|e| CliError::io(temp, e))?;
        match rustix::fs::syncfs(&dir) {
            Ok(()) => {
                #[cfg(any(test, debug_assertions))]
                super::dir_flush_log::record(temp);
                Ok(())
            }
            Err(errno) if errno == rustix::io::Errno::NOSYS || errno == rustix::io::Errno::PERM => {
                sync_config_and_staged_dir(temp)
            }
            Err(errno) => Err(CliError::io(temp, io::Error::from(errno))),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        sync_config_and_staged_dir(temp)
    }
}

fn sync_config_and_staged_dir(temp: &Path) -> Result<(), CliError> {
    let config_path = temp.join("config");
    #[cfg(windows)]
    let config_file = OpenOptions::new()
        .write(true)
        .open(&config_path)
        .map_err(|e| CliError::io(config_path.as_path(), e))?;
    #[cfg(not(windows))]
    let config_file =
        File::open(&config_path).map_err(|e| CliError::io(config_path.as_path(), e))?;
    config_file
        .sync_all()
        .map_err(|e| CliError::io(config_path.as_path(), e))?;
    flush_dir(temp)
}

/// Builds a repository inside a single staging directory `<root>/.ord-init-*`,
/// optionally runs `populate` against the staged repository before publication,
/// issues a single pre-rename durability barrier, atomically claims and renames
/// into `<root>/.ord`, flushes `root`, and returns the opened repository.
pub(super) fn init_staged_with<T>(
    root: &Path,
    hash: HashAlgorithm,
    profile: Profile,
    populate: Option<impl FnOnce(&Repo) -> Result<T, CliError>>,
    default_output: impl FnOnce() -> T,
    before_rename: impl FnOnce(),
) -> Result<(Repo, T), PublishedInitError<T>> {
    let target = root.join(REPO_DIR);
    match exists(&target) {
        Ok(true) => {
            return Err(PublishedInitError::BeforePublish(
                CliError::RepositoryExists(target),
            ))
        }
        Ok(false) => {}
        Err(err) => return Err(PublishedInitError::BeforePublish(err)),
    }
    let temp = make_init_dir(root).map_err(PublishedInitError::BeforePublish)?;
    let built = build_layout(&temp, hash, profile).and_then(|()| {
        set_init_metadata_owner(&temp)?;
        let output = if let Some(populate) = populate {
            let staged = Repo::open_dir(root, &temp, LockMode::Write, None, Some("init"))?;
            let out = populate(&staged)?;
            drop(staged);
            out
        } else {
            default_output()
        };
        before_rename();
        validate_repo_owner(&temp)?;
        flush_staged_layout(&temp)?;
        claim(&target)?;
        match rename_with_retry(&temp, &target) {
            Ok(()) => Ok(output),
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
    let output = match built {
        Ok(output) => output,
        Err(err) => {
            // Best effort: the temporary directory is ours and useless now.
            let _ = fs::remove_dir_all(&temp);
            return Err(PublishedInitError::BeforePublish(err));
        }
    };
    if let Err(source) = flush_dir(root) {
        return Err(PublishedInitError::AfterPublish { output, source });
    }
    match Repo::open_dir(root, &target, LockMode::Write, None, Some("init")) {
        Ok(repo) => Ok((repo, output)),
        Err(source) => Err(PublishedInitError::AfterPublish { output, source }),
    }
}

/// Builds an empty repository layout inside a single staging directory,
/// calling `before_rename` before owner validation and atomic publication.
pub(super) fn init_empty_with(
    root: &Path,
    hash: HashAlgorithm,
    profile: Profile,
    before_rename: impl FnOnce(),
) -> Result<Repo, CliError> {
    type NoPopulate = fn(&Repo) -> Result<(), CliError>;
    match init_staged_with::<()>(
        root,
        hash,
        profile,
        None::<NoPopulate>,
        || (),
        before_rename,
    ) {
        Ok((repo, ())) => Ok(repo),
        Err(PublishedInitError::BeforePublish(err))
        | Err(PublishedInitError::AfterPublish { source: err, .. }) => Err(err),
    }
}

/// Creates `path` (it must not exist) and writes `bytes` without syncing.
fn create_unflushed(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = File::create_new(path).map_err(|e| CliError::io(path, e))?;
    file.write_all(bytes).map_err(|e| CliError::io(path, e))
}

/// Creates `path` (it must not exist), writes `bytes` and flushes the file.
pub(crate) fn create_flushed(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = File::create_new(path).map_err(|e| CliError::io(path, e))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| CliError::io(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::dir_flush_log;

    #[test]
    fn init_and_populate_coalesces_staging_barriers_and_cleans_up_on_error() {
        let base = crate::test_tmp::temp_root()
            .join(format!("pqvcs-init-layout-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root_ok = base.join("ok");
        let root_err = base.join("err");
        fs::create_dir_all(&root_ok).unwrap();
        fs::create_dir_all(&root_err).unwrap();

        let _ = dir_flush_log::take();
        let (repo, marker) = Repo::init_and_populate(
            &root_ok,
            HashAlgorithm::Sha384,
            Profile::Default,
            |staged| {
                assert!(staged.dir().starts_with(&root_ok));
                assert!(staged
                    .dir()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(temp_name::INIT_DIR_PREFIX));
                Ok(42usize)
            },
        )
        .unwrap();
        assert_eq!(marker, 42);
        let flushed = dir_flush_log::take();
        assert_eq!(
            flushed.len(),
            2,
            "expected exactly one pre-rename staged barrier and one root flush, got {flushed:?}"
        );
        assert!(
            flushed[0]
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(temp_name::INIT_DIR_PREFIX),
            "first flush should be the single staging dir: {flushed:?}"
        );
        assert_eq!(flushed[1], root_ok, "second flush should be root");
        assert_eq!(repo.dir(), root_ok.join(".ord"));
        drop(repo);

        let leftovers: Vec<_> = fs::read_dir(&root_ok)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(temp_name::INIT_DIR_PREFIX))
            .collect();
        assert!(leftovers.is_empty(), "leftover staging dirs: {leftovers:?}");

        let err = Repo::init_and_populate::<()>(
            &root_err,
            HashAlgorithm::Sha384,
            Profile::Default,
            |_staged| {
                Err(CliError::io(
                    &root_err,
                    io::Error::other("injected failure"),
                ))
            },
        );
        assert!(matches!(err, Err(PublishedInitError::BeforePublish(_))));
        assert_eq!(
            fs::read_dir(&root_err).unwrap().count(),
            0,
            "failed staged init must leave neither .ord nor staging directories"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
