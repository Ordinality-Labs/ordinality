use std::fs;
use std::io;
use std::path::Path;

use pqvcs_cli_core::test_tmp::TestDir;
use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::atomic_write::{
    atomic_write_with_retry, atomic_write_with_retry_with_rename, file_sync_log, WriteDurability,
};
use pqvcs_kernel::atomic_rename::{rename_with_retry_for_platform, BUSY_BACKOFF_MS};

fn list_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn replaces_existing_target_atomically_and_leaves_no_temp_files() {
    let dir = TestDir::new("ord-git-atomic-test");
    let target = dir.path().join("state");
    fs::write(&target, b"old-bytes").unwrap();

    atomic_write_with_retry(&target, b"new-bytes", WriteDurability::FULL).unwrap();

    assert_eq!(fs::read(&target).unwrap(), b"new-bytes");
    assert_eq!(list_entries(dir.path()), vec!["state"]);
}

#[test]
fn creates_missing_parent_directories() {
    let dir = TestDir::new("ord-git-atomic-test");
    let target = dir.path().join("nested").join("git").join("config");

    atomic_write_with_retry(&target, b"format = 1\n", WriteDurability::SYNC_FILE).unwrap();

    assert_eq!(fs::read(&target).unwrap(), b"format = 1\n");
    assert_eq!(list_entries(target.parent().unwrap()), vec!["config"]);
}

#[test]
fn durability_controls_file_sync_and_parent_dir_flush() {
    let dir = TestDir::new("ord-git-atomic-test");
    let target = dir.path().join("cache");

    file_sync_log::take();
    pqvcs_cli_core::repo::dir_flush_log::take();
    atomic_write_with_retry(&target, b"v1", WriteDurability::NONE).unwrap();
    assert!(file_sync_log::take().is_empty());
    assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());

    atomic_write_with_retry(&target, b"v2", WriteDurability::SYNC_FILE).unwrap();
    assert_eq!(file_sync_log::take(), vec![target.clone()]);
    assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());

    atomic_write_with_retry(&target, b"v3", WriteDurability::FULL).unwrap();
    assert_eq!(file_sync_log::take(), vec![target.clone()]);
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    assert_eq!(flushed, vec![dir.path().to_path_buf()]);
    assert_eq!(fs::read(&target).unwrap(), b"v3");
}

#[test]
#[allow(clippy::disallowed_methods)]
fn retries_transient_busy_errors_and_replaces_target() {
    let dir = TestDir::new("ord-git-atomic-test");
    let target = dir.path().join("mapping-cache");
    fs::write(&target, b"before").unwrap();

    let mut attempts = 0usize;
    let mut waits = Vec::new();
    atomic_write_with_retry_with_rename(&target, b"after", WriteDurability::FULL, |src, dst| {
        rename_with_retry_for_platform(
            src,
            dst,
            true,
            |from, to| {
                attempts += 1;
                // Verify the temp file was written and is readable before rename.
                assert_eq!(fs::read(from).unwrap(), b"after");
                if attempts <= 2 {
                    Err(io::Error::from(io::ErrorKind::PermissionDenied))
                } else {
                    fs::rename(from, to)
                }
            },
            |ms| waits.push(ms),
        )
    })
    .unwrap();

    assert_eq!(attempts, 3);
    assert_eq!(waits, vec![50, 100]);
    assert_eq!(fs::read(&target).unwrap(), b"after");
    assert_eq!(list_entries(dir.path()), vec!["mapping-cache"]);
}

#[test]
fn cleans_up_temp_file_on_persistent_busy_error_and_preserves_target() {
    let dir = TestDir::new("ord-git-atomic-test");
    let target = dir.path().join("config-cache");
    fs::write(&target, b"original").unwrap();

    let mut attempts = 0usize;
    let mut waits = Vec::new();
    let err = atomic_write_with_retry_with_rename(
        &target,
        b"updated",
        WriteDurability::SYNC_FILE,
        |src, dst| {
            rename_with_retry_for_platform(
                src,
                dst,
                true,
                |_, _| {
                    attempts += 1;
                    Err(io::Error::from(io::ErrorKind::PermissionDenied))
                },
                |ms| waits.push(ms),
            )
        },
    )
    .unwrap_err();

    match err {
        CliError::Io { path, source } => {
            assert_eq!(path, target);
            assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
        }
        other => panic!("expected CliError::Io, got {other:?}"),
    }
    assert_eq!(attempts, BUSY_BACKOFF_MS.len() + 1);
    assert_eq!(waits, BUSY_BACKOFF_MS.to_vec());
    assert_eq!(fs::read(&target).unwrap(), b"original");
    assert_eq!(list_entries(dir.path()), vec!["config-cache"]);
}

#[test]
fn cleans_up_temp_file_immediately_on_non_busy_rename_error() {
    let dir = TestDir::new("ord-git-atomic-test");
    let target = dir.path().join("skip-worktree");
    fs::write(&target, b"keep").unwrap();

    let mut attempts = 0usize;
    let mut waits = Vec::new();
    let err = atomic_write_with_retry_with_rename(
        &target,
        b"discard",
        WriteDurability::FULL,
        |src, dst| {
            rename_with_retry_for_platform(
                src,
                dst,
                true,
                |_, _| {
                    attempts += 1;
                    Err(io::Error::from(io::ErrorKind::NotFound))
                },
                |ms| waits.push(ms),
            )
        },
    )
    .unwrap_err();

    match err {
        CliError::Io { path, source } => {
            assert_eq!(path, target);
            assert_eq!(source.kind(), io::ErrorKind::NotFound);
        }
        other => panic!("expected CliError::Io, got {other:?}"),
    }
    assert_eq!(attempts, 1);
    assert!(waits.is_empty());
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    assert_eq!(list_entries(dir.path()), vec!["skip-worktree"]);
}

#[test]
fn rejects_target_without_parent_directory() {
    let err =
        atomic_write_with_retry(Path::new("bare-name"), b"x", WriteDurability::NONE).unwrap_err();
    match err {
        CliError::Io { source, .. } => {
            assert_eq!(source.kind(), io::ErrorKind::InvalidInput);
        }
        other => panic!("expected CliError::Io, got {other:?}"),
    }
}
