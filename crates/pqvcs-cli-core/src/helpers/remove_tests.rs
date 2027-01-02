use std::fs;
use std::io;

#[cfg(unix)]
use super::remove_dir_tree_no_follow;
use super::{remove_empty_dir_no_follow_with_metadata, remove_non_dir_no_follow_with_metadata};

#[test]
fn remove_non_dir_no_follow_with_metadata_handles_file_dir_refusal_and_not_found_race() {
    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();

    // Regular file unlinked using pre-fetched metadata.
    let regular = base.join("regular.txt");
    fs::write(&regular, b"hello world").unwrap();
    let regular_meta = fs::symlink_metadata(&regular).unwrap();
    assert_eq!(
        remove_non_dir_no_follow_with_metadata(&regular, &regular_meta).unwrap(),
        11
    );
    assert!(!regular.exists());

    // NotFound race: file disappears after metadata was fetched -> Ok(0).
    let vanished = base.join("vanished.txt");
    fs::write(&vanished, b"gone").unwrap();
    let vanished_meta = fs::symlink_metadata(&vanished).unwrap();
    fs::remove_file(&vanished).unwrap();
    assert_eq!(
        remove_non_dir_no_follow_with_metadata(&vanished, &vanished_meta).unwrap(),
        0
    );

    // Real directory is refused with IsADirectory without deleting contents.
    let real_dir = base.join("real-dir");
    fs::create_dir_all(&real_dir).unwrap();
    let keep = real_dir.join("keep.txt");
    fs::write(&keep, b"keep").unwrap();
    let dir_meta = fs::symlink_metadata(&real_dir).unwrap();
    let err = remove_non_dir_no_follow_with_metadata(&real_dir, &dir_meta).unwrap_err();
    assert!(
        err.to_string()
            .contains("refusing to unlink real directory"),
        "unexpected error: {err}"
    );
    assert!(keep.exists());
}

#[test]
fn remove_empty_dir_no_follow_with_metadata_handles_empty_non_empty_file_and_not_found_race() {
    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();

    // Empty real directory removed using pre-fetched metadata.
    let empty = base.join("empty-dir");
    fs::create_dir_all(&empty).unwrap();
    let empty_meta = fs::symlink_metadata(&empty).unwrap();
    remove_empty_dir_no_follow_with_metadata(&empty, &empty_meta).unwrap();
    assert!(!empty.exists());

    // NotFound race: directory disappears after metadata was fetched -> NotFound.
    let vanished = base.join("vanished-dir");
    fs::create_dir_all(&vanished).unwrap();
    let vanished_meta = fs::symlink_metadata(&vanished).unwrap();
    fs::remove_dir(&vanished).unwrap();
    assert_eq!(
        remove_empty_dir_no_follow_with_metadata(&vanished, &vanished_meta)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );

    // Non-empty real directory fails without deleting children.
    let non_empty = base.join("non-empty-dir");
    fs::create_dir_all(&non_empty).unwrap();
    let keep = non_empty.join("keep.txt");
    fs::write(&keep, b"keep").unwrap();
    let non_empty_meta = fs::symlink_metadata(&non_empty).unwrap();
    assert!(remove_empty_dir_no_follow_with_metadata(&non_empty, &non_empty_meta).is_err());
    assert!(keep.exists());

    // Regular file is refused with NotADirectory.
    let regular = base.join("not-a-dir.txt");
    fs::write(&regular, b"file").unwrap();
    let regular_meta = fs::symlink_metadata(&regular).unwrap();
    assert_eq!(
        remove_empty_dir_no_follow_with_metadata(&regular, &regular_meta)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotADirectory
    );
    assert!(regular.exists());
}

#[cfg(unix)]
#[test]
fn with_metadata_helpers_do_not_follow_symlinks() {
    use std::os::unix::fs::symlink;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let external = base.join("external-target");
    fs::create_dir_all(&external).unwrap();
    let secret = external.join("secret.txt");
    fs::write(&secret, b"keep").unwrap();

    let link = base.join("dir-link");
    symlink(&external, &link).unwrap();
    let link_meta = fs::symlink_metadata(&link).unwrap();

    // remove_empty_dir_no_follow_with_metadata refuses symlinks.
    assert_eq!(
        remove_empty_dir_no_follow_with_metadata(&link, &link_meta)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotADirectory
    );
    assert!(fs::symlink_metadata(&link).is_ok());
    assert!(secret.exists());

    // remove_non_dir_no_follow_with_metadata unlinks the symlink without touching target.
    assert_eq!(
        remove_non_dir_no_follow_with_metadata(&link, &link_meta).unwrap(),
        0
    );
    assert!(fs::symlink_metadata(&link).is_err());
    assert!(secret.exists());
}

#[cfg(unix)]
#[test]
fn remove_dir_tree_no_follow_reuses_entry_metadata_without_following_symlinks() {
    use std::os::unix::fs::symlink;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let external = base.join("external-tree");
    fs::create_dir_all(&external).unwrap();
    let external_file = external.join("stay.txt");
    fs::write(&external_file, b"untouched").unwrap();

    let tree = base.join("tree-to-remove");
    fs::create_dir_all(tree.join("a/b")).unwrap();
    fs::write(tree.join("top.txt"), b"1234").unwrap();
    fs::write(tree.join("a/b/deep.txt"), b"56789").unwrap();
    symlink(&external, tree.join("a/ext-link")).unwrap();

    let removed = remove_dir_tree_no_follow(&tree).unwrap();
    assert_eq!(removed, 9);
    assert!(!tree.exists());
    assert_eq!(fs::read(&external_file).unwrap(), b"untouched");
}

#[cfg(windows)]
#[test]
fn with_metadata_helpers_handle_windows_readonly_and_junctions() {
    use std::path::Path;
    use std::process::Command;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();

    let set_readonly = |path: &Path| {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).unwrap();
    };

    // Read-only regular file unlinked via cached metadata.
    let ro_file = base.join("ro-file.txt");
    fs::write(&ro_file, b"abc").unwrap();
    set_readonly(&ro_file);
    let ro_file_meta = fs::symlink_metadata(&ro_file).unwrap();
    assert_eq!(
        remove_non_dir_no_follow_with_metadata(&ro_file, &ro_file_meta).unwrap(),
        3
    );
    assert!(!ro_file.exists());

    // Read-only empty directory removed via cached metadata.
    let ro_dir = base.join("ro-empty");
    fs::create_dir_all(&ro_dir).unwrap();
    set_readonly(&ro_dir);
    let ro_dir_meta = fs::symlink_metadata(&ro_dir).unwrap();
    remove_empty_dir_no_follow_with_metadata(&ro_dir, &ro_dir_meta).unwrap();
    assert!(!ro_dir.exists());

    // NTFS directory junction refused as empty dir and unlinked as non-dir without touching target.
    let external = base.join("external-junc-target");
    fs::create_dir_all(&external).unwrap();
    let secret = external.join("secret.txt");
    fs::write(&secret, b"keep").unwrap();
    let junction = base.join("junc");
    let output = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&external)
        .output()
        .unwrap();
    if output.status.success() {
        let junc_meta = fs::symlink_metadata(&junction).unwrap();
        assert_eq!(
            remove_empty_dir_no_follow_with_metadata(&junction, &junc_meta)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotADirectory
        );
        assert!(fs::symlink_metadata(&junction).is_ok());
        assert_eq!(
            remove_non_dir_no_follow_with_metadata(&junction, &junc_meta).unwrap(),
            0
        );
        assert!(fs::symlink_metadata(&junction).is_err());
        assert_eq!(fs::read(&secret).unwrap(), b"keep");
    }
}
