//! Integration tests for [`pqvcs_cli_test_support::fixture::copy_dir_linking_objects`].

use std::fs;
use std::path::Path;

use pqvcs_cli_test_support::fixture::copy_dir_linking_objects;
use pqvcs_cli_test_support::TestDir;

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

#[cfg(unix)]
fn same_inode(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let ma = fs::metadata(a).unwrap();
    let mb = fs::metadata(b).unwrap();
    ma.dev() == mb.dev() && ma.ino() == mb.ino()
}

#[test]
fn copy_dir_linking_objects_hardlinks_immutable_subtrees_and_copies_mutable_files() {
    let root = TestDir::new("copy-dir-linking-objects");
    let src = root.path().join("src");
    let dst = root.path().join("dst");

    let immutable_files = [
        ".ord/objects/aa/blob1",
        ".git/objects/bb/blob2",
        ".ord/signers/key1",
        ".ord/device-keys/dev1",
        ".ord/.git/HEAD",
        ".ord/.git/config",
        ".ord/.git/objects/cc/obj3",
    ];
    let mutable_files = [
        ".git/HEAD",
        ".git/config",
        ".git/index",
        ".git/refs/heads/main",
        ".ord/oplog",
        ".ord/git/config",
        ".ord/git/config-cache",
        "workfile.txt",
    ];

    for rel in immutable_files {
        write_file(&src, rel, format!("immutable:{rel}\n").as_bytes());
    }
    for rel in mutable_files {
        write_file(&src, rel, format!("mutable:{rel}\n").as_bytes());
    }

    copy_dir_linking_objects(&src, &dst);

    for rel in immutable_files {
        let src_path = src.join(rel);
        let dst_path = dst.join(rel);
        assert_eq!(fs::read(&dst_path).unwrap(), fs::read(&src_path).unwrap());
        #[cfg(unix)]
        assert!(
            same_inode(&src_path, &dst_path),
            "expected {rel} to be hardlinked"
        );
    }

    for rel in mutable_files {
        let src_path = src.join(rel);
        let dst_path = dst.join(rel);
        assert_eq!(fs::read(&dst_path).unwrap(), fs::read(&src_path).unwrap());
        #[cfg(unix)]
        assert!(
            !same_inode(&src_path, &dst_path),
            "expected mutable file {rel} to be copied, not hardlinked"
        );
        // Mutating the copied file must not affect the source template.
        fs::write(&dst_path, b"modified\n").unwrap();
        assert_eq!(
            fs::read(&src_path).unwrap(),
            format!("mutable:{rel}\n").as_bytes()
        );
    }
}

#[test]
fn copy_dir_linking_objects_skips_unconditional_make_writable_on_copied_files() {
    let root = TestDir::new("copy-dir-readonly-preserved");
    let src = root.path().join("src");
    let dst = root.path().join("dst");

    let rel = "readonly.txt";
    write_file(&src, rel, b"ro\n");
    let src_file = src.join(rel);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&src_file, fs::Permissions::from_mode(0o444)).unwrap();
    }
    #[cfg(windows)]
    {
        let mut perms = fs::metadata(&src_file).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&src_file, perms).unwrap();
    }

    copy_dir_linking_objects(&src, &dst);

    let dst_file = dst.join(rel);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&dst_file).unwrap().permissions().mode() & 0o222;
        assert_eq!(
            mode, 0,
            "copy_dir_linking_objects should not unconditionally make copied non-object files writable"
        );
        fs::set_permissions(&src_file, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&dst_file, fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(windows)]
    {
        assert!(
            fs::metadata(&dst_file).unwrap().permissions().readonly(),
            "copy_dir_linking_objects should not unconditionally clear readonly on copied non-object files"
        );
        for p in [&src_file, &dst_file] {
            let mut perms = fs::metadata(p).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(p, perms).unwrap();
        }
    }
}
