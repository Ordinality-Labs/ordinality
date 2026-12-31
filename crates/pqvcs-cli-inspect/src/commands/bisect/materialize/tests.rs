use std::fs;
use std::io;

use super::{IsolatedDir, MAX_CREATE_ATTEMPTS};
use crate::error::CliError;

#[test]
fn isolated_dir_create_sets_private_permissions_and_cleans_up_on_drop() {
    let path = {
        let dir = IsolatedDir::create().expect("create isolated dir");
        assert!(dir.path().is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o700,
                "expected isolated dir mode 0o700, got {mode:o}"
            );
        }

        dir.path().to_path_buf()
    };

    assert!(!path.exists(), "isolated dir should be removed on drop");
}

#[test]
fn isolated_dir_create_retries_on_already_exists_collision() {
    let parent = IsolatedDir::create().expect("create parent dir");
    let colliding_bytes = [0xAA; 8];
    let colliding_path = parent.path().join(format!(
        "ord-bisect-{}-{}",
        std::process::id(),
        hex::encode(colliding_bytes)
    ));
    fs::create_dir(&colliding_path).expect("pre-create colliding dir");

    let mut attempts = 0u8;
    let created = IsolatedDir::create_in(parent.path(), |buf| {
        attempts += 1;
        if attempts == 1 {
            buf.copy_from_slice(&colliding_bytes);
        } else {
            buf.copy_from_slice(&[0xBB; 8]);
        }
        Ok(())
    })
    .expect("should retry past collision");

    assert_eq!(attempts, 2);
    assert_ne!(created.path(), colliding_path);
    assert!(created.path().is_dir());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(created.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}

#[test]
fn isolated_dir_create_returns_io_error_when_retries_exhausted() {
    let parent = IsolatedDir::create().expect("create parent dir");
    let colliding_bytes = [0xCC; 8];
    let colliding_path = parent.path().join(format!(
        "ord-bisect-{}-{}",
        std::process::id(),
        hex::encode(colliding_bytes)
    ));
    fs::create_dir(&colliding_path).expect("pre-create colliding dir");

    let mut attempts = 0u8;
    let err = IsolatedDir::create_in(parent.path(), |buf| {
        attempts += 1;
        buf.copy_from_slice(&colliding_bytes);
        Ok(())
    })
    .expect_err("all attempts collide");

    assert_eq!(attempts, MAX_CREATE_ATTEMPTS);
    match err {
        CliError::Io { path, source } => {
            assert_eq!(path, colliding_path);
            assert_eq!(source.kind(), io::ErrorKind::AlreadyExists);
        }
        other => panic!("expected CliError::Io, got {other:?}"),
    }
}

#[test]
fn isolated_dir_create_surfaces_non_collision_error_immediately() {
    let parent = IsolatedDir::create().expect("create parent dir");
    let missing_base = parent.path().join("does-not-exist");

    let mut attempts = 0u8;
    let err = IsolatedDir::create_in(&missing_base, |buf| {
        attempts += 1;
        buf.copy_from_slice(&[0xDD; 8]);
        Ok(())
    })
    .expect_err("missing base dir should fail");

    assert_eq!(attempts, 1);
    match err {
        CliError::Io { source, .. } => {
            assert_eq!(source.kind(), io::ErrorKind::NotFound);
        }
        other => panic!("expected CliError::Io, got {other:?}"),
    }
}
