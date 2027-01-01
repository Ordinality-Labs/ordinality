use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::{create_dir, write_file, write_file_atomic};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_root(label: &str) -> PathBuf {
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "pqvcs-appliance-private-fs-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("create test temp root");
    root
}

#[test]
fn create_dir_creates_private_dirs_at_0700_and_tightens_existing_dirs() {
    let root = unique_temp_root("create-dir");
    let nested = root.join("nested").join("secrets");
    create_dir(&nested, true).expect("create private nested dir");
    assert!(nested.is_dir());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(root.join("nested"))
                .expect("stat parent")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&nested)
                .expect("stat nested")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let existing = root.join("existing-loose");
        fs::create_dir(&existing).expect("create loose dir");
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).expect("set loose mode");
        create_dir(&existing, true).expect("tighten existing private dir");
        assert_eq!(
            fs::metadata(&existing)
                .expect("stat tightened")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn write_file_private_uses_atomic_0600_and_private_missing_parents() {
    let root = unique_temp_root("write-file");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("set root mode 0755");
    }

    // 1. Writing a private file into a missing nested directory creates the
    //    parent directory at 0700 and the file at 0600.
    let nested_secret = root.join("secrets").join("users").join("user.secret");
    write_file(&nested_secret, b"first-secret", true).expect("write nested secret");
    assert_eq!(
        fs::read(&nested_secret).expect("read nested secret"),
        b"first-secret"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(root.join("secrets"))
                .expect("stat secrets")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(root.join("secrets").join("users"))
                .expect("stat secrets/users")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&nested_secret)
                .expect("stat secret")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // 2. Overwriting an existing private file replaces contents atomically and
    //    enforces mode 0600 even if the prior file had wider permissions.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&nested_secret, fs::Permissions::from_mode(0o644))
            .expect("loosen prior secret");
    }
    write_file(&nested_secret, b"rotated-secret", true).expect("overwrite secret");
    assert_eq!(
        fs::read(&nested_secret).expect("read rotated secret"),
        b"rotated-secret"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&nested_secret)
                .expect("stat rotated secret")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // 3. Writing a private file directly inside an existing non-private root
    //    preserves the existing root's permissions while keeping the file 0600.
    let direct_secret = root.join("client-credentials.conf");
    write_file_atomic(&direct_secret, b"creds-body", true).expect("write direct secret");
    assert_eq!(
        fs::read(&direct_secret).expect("read direct secret"),
        b"creds-body"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&root).expect("stat root").permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(&direct_secret)
                .expect("stat direct secret")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let _ = fs::remove_dir_all(&root);
}
