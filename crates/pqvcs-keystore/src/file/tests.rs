use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

/// A private file of this user's under a fresh mode-0700 directory.
fn own_private_file(name: &str) -> (PathBuf, fs::Metadata) {
    let dir = std::env::temp_dir().join(format!("pqks-owner-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("k");
    drop(create_private(&path).unwrap());
    let meta = fs::metadata(&path).unwrap();
    (dir, meta)
}

#[test]
fn owner_check_uses_effective_uid() {
    let (dir, meta) = own_private_file("euid");
    let path = dir.join("k");
    let euid = rustix::process::geteuid().as_raw();
    assert_eq!(meta.uid(), euid);
    check_private(&path, &meta).unwrap();
    check_private_unix(&path, &meta, euid).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn owner_check_refuses_a_file_owned_by_another_user() {
    let (dir, meta) = own_private_file("wrong");
    let path = dir.join("k");
    let other_uid = meta.uid().wrapping_add(1);
    let r = check_private_unix(&path, &meta, other_uid);
    assert!(
        matches!(&r, Err(KeyStoreError::WrongOwner { path: p }) if *p == path),
        "{r:?}"
    );
    let msg = r.unwrap_err().to_string();
    assert!(!msg.contains("HOME"), "{msg}");
    assert!(!msg.contains("home directory"), "{msg}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn symlinked_key_file_is_refused() {
    let (dir, _) = own_private_file("symlink-file");
    let real = dir.join("k");
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let err = read_private_key_file(&link).unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Io { path: p, .. } if *p == link),
        "{err:?}"
    );
    assert!(read_key_file(&link).is_err());

    let store = KeyStore::file(&dir);
    let load_err = store.load("link").unwrap_err();
    assert!(
        matches!(&load_err, KeyStoreError::Unreadable { entry, .. } if entry == "link"),
        "{load_err:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dangling_symlink_key_file_is_refused() {
    let (dir, _) = own_private_file("dangling-symlink");
    let link = dir.join("dangling");
    std::os::unix::fs::symlink(dir.join("missing"), &link).unwrap();

    let store = KeyStore::file(&dir);
    let load_err = store.load("dangling").unwrap_err();
    assert!(
        matches!(&load_err, KeyStoreError::Unreadable { entry, .. } if entry == "dangling"),
        "{load_err:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn symlinked_key_directory_is_refused() {
    let base = std::env::temp_dir().join(format!("pqks-symlink-dir-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let real_dir = base.join("real");
    let link_dir = base.join("link");
    let real_store = KeyStore::file(&real_dir);
    real_store.load_or_create("k", Profile::Strict).unwrap();
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

    let symlink_store = KeyStore::file(&link_dir);
    let load_err = symlink_store.load("k").unwrap_err();
    assert!(
        matches!(&load_err, KeyStoreError::Io { path: p, .. } if *p == link_dir),
        "{load_err:?}"
    );
    let create_err = symlink_store
        .load_or_create("new-key", Profile::Strict)
        .unwrap_err();
    assert!(
        matches!(&create_err, KeyStoreError::Io { path: p, .. } if *p == link_dir),
        "{create_err:?}"
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn non_regular_key_files_are_refused() {
    let (dir, _) = own_private_file("non-regular");
    let subdir = dir.join("subdir");
    fs::create_dir(&subdir).unwrap();
    fs::set_permissions(&subdir, fs::Permissions::from_mode(0o700)).unwrap();

    let dir_err = read_private_key_file(&subdir).unwrap_err();
    assert!(
        matches!(&dir_err, KeyStoreError::Io { path: p, source } if *p == subdir && source.kind() == io::ErrorKind::InvalidData),
        "{dir_err:?}"
    );

    let store = KeyStore::file(&dir);
    let store_dir_err = store.load("subdir").unwrap_err();
    assert!(
        matches!(&store_dir_err, KeyStoreError::Unreadable { entry, source } if entry == "subdir" && source.kind() == io::ErrorKind::InvalidData),
        "{store_dir_err:?}"
    );

    let fifo = dir.join("pipe");
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(&fifo)
        .status();
    if status.is_ok_and(|s| s.success()) {
        let fifo_err = read_private_key_file(&fifo).unwrap_err();
        assert!(
            matches!(&fifo_err, KeyStoreError::Io { path: p, source } if *p == fifo && source.kind() == io::ErrorKind::InvalidData),
            "{fifo_err:?}"
        );
        let store_fifo_err = store.load("pipe").unwrap_err();
        assert!(
            matches!(&store_fifo_err, KeyStoreError::Unreadable { entry, source } if entry == "pipe" && source.kind() == io::ErrorKind::InvalidData),
            "{store_fifo_err:?}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn load_metadata_refuses_symlinks_and_non_regular_files() {
    let base = std::env::temp_dir().join(format!("pqks-meta-unix-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let real_dir = base.join("real");
    let link_dir = base.join("link");
    let store = KeyStore::file(&real_dir);
    let (created_key, _) = store.load_or_create("k", Profile::Strict).unwrap();
    assert_eq!(
        store.load_metadata("k").unwrap(),
        Some((created_key.key_id(), created_key.alg()))
    );

    // Symlinked key file
    let link_file = real_dir.join("link");
    std::os::unix::fs::symlink(real_dir.join("k"), &link_file).unwrap();
    let err = store.load_metadata("link").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Unreadable { entry, .. } if entry == "link"),
        "{err:?}"
    );

    // Dangling symlink
    let dangling = real_dir.join("dangling");
    std::os::unix::fs::symlink(real_dir.join("missing"), &dangling).unwrap();
    let err = store.load_metadata("dangling").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Unreadable { entry, .. } if entry == "dangling"),
        "{err:?}"
    );

    // Symlinked key directory
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
    let symlink_store = KeyStore::file(&link_dir);
    let err = symlink_store.load_metadata("k").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Io { path: p, .. } if *p == link_dir),
        "{err:?}"
    );

    // Directory in place of key file
    let subdir = real_dir.join("subdir");
    fs::create_dir(&subdir).unwrap();
    fs::set_permissions(&subdir, fs::Permissions::from_mode(0o700)).unwrap();
    let err = store.load_metadata("subdir").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Unreadable { entry, source } if entry == "subdir" && source.kind() == io::ErrorKind::InvalidData),
        "{err:?}"
    );

    // FIFO in place of key file
    let fifo = real_dir.join("pipe");
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(&fifo)
        .status();
    if status.is_ok_and(|s| s.success()) {
        let err = store.load_metadata("pipe").unwrap_err();
        assert!(
            matches!(&err, KeyStoreError::Unreadable { entry, source } if entry == "pipe" && source.kind() == io::ErrorKind::InvalidData),
            "{err:?}"
        );
    }

    let _ = fs::remove_dir_all(&base);
}
