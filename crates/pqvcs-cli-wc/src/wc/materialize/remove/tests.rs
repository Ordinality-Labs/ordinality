use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::error::CliError;

use super::remove_dir_tree_non_unix;

struct TempDir(PathBuf);

impl TempDir {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = pqvcs_cli_core::helpers::remove_dir_tree_no_follow(&self.0);
    }
}

fn make_temp_dir(label: &str) -> TempDir {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "ord-remove-non-unix-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = pqvcs_cli_core::helpers::remove_dir_tree_no_follow(&path);
    fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

#[test]
fn remove_dir_tree_non_unix_removes_nested_tree_and_tolerates_missing_root() {
    let root = make_temp_dir("nested");
    let target = root.path().join("tree");
    fs::create_dir_all(target.join("a/b/c")).unwrap();
    fs::create_dir_all(target.join("empty")).unwrap();
    fs::write(target.join("root.txt"), b"root").unwrap();
    fs::write(target.join("a/mid.txt"), b"mid").unwrap();
    fs::write(target.join("a/b/c/leaf.txt"), b"leaf").unwrap();

    remove_dir_tree_non_unix(&target).unwrap();
    assert!(!target.exists());

    // Missing root returns Ok(()).
    remove_dir_tree_non_unix(&target).unwrap();

    // Non-directory root is unlinked cleanly.
    let single = root.path().join("single.txt");
    fs::write(&single, b"one").unwrap();
    remove_dir_tree_non_unix(&single).unwrap();
    assert!(!single.exists());
}

#[test]
fn remove_dir_tree_non_unix_refuses_repo_markers_without_deleting_any_siblings() {
    let cases: &[(&str, &str, bool)] = &[
        ("root-git-dir", ".git", true),
        ("root-ord-dir", ".ord", true),
        ("nested-git-file", "nested/sub/.git", false),
        ("nested-ord-dir", "nested/sub/.ord", true),
    ];

    for &(label, marker_rel, is_dir) in cases {
        let root = make_temp_dir(label);
        let target = root.path().join("target");
        fs::create_dir_all(target.join("aaa_sibling")).unwrap();
        fs::create_dir_all(target.join("zzz_sibling")).unwrap();
        fs::write(target.join("aaa_sibling/before.txt"), b"keep-before").unwrap();
        fs::write(target.join("zzz_sibling/after.txt"), b"keep-after").unwrap();
        fs::write(target.join("top.txt"), b"keep-top").unwrap();

        let marker_path = target.join(marker_rel);
        if is_dir {
            fs::create_dir_all(&marker_path).unwrap();
            fs::write(marker_path.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        } else {
            if let Some(parent) = marker_path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&marker_path, b"gitdir: ../somewhere\n").unwrap();
        }

        let err = remove_dir_tree_non_unix(&target).unwrap_err();
        assert!(
            matches!(err, CliError::Bisect(_)),
            "{label}: expected CliError::Bisect, got {err:?}"
        );

        // Every sibling file and directory must remain completely untouched.
        assert_eq!(
            fs::read(target.join("aaa_sibling/before.txt")).unwrap(),
            b"keep-before",
            "{label}: aaa_sibling must remain intact"
        );
        assert_eq!(
            fs::read(target.join("zzz_sibling/after.txt")).unwrap(),
            b"keep-after",
            "{label}: zzz_sibling must remain intact"
        );
        assert_eq!(
            fs::read(target.join("top.txt")).unwrap(),
            b"keep-top",
            "{label}: top.txt must remain intact"
        );
        assert!(marker_path.exists(), "{label}: marker must remain intact");
    }
}

#[cfg(unix)]
#[test]
fn remove_dir_tree_non_unix_unlinks_symlinks_without_traversing_targets() {
    use std::os::unix::fs::symlink;

    let outside = make_temp_dir("outside-with-git");
    fs::create_dir_all(outside.path().join(".git")).unwrap();
    fs::write(outside.path().join("secret.txt"), b"keep-outside").unwrap();

    let root = make_temp_dir("with-symlinks");
    let target = root.path().join("tree");
    fs::create_dir_all(target.join("sub")).unwrap();
    fs::write(target.join("sub/local.txt"), b"remove-me").unwrap();
    symlink(outside.path(), target.join("sub/dir_link")).unwrap();
    symlink(outside.path().join("secret.txt"), target.join("file_link")).unwrap();

    // Must NOT follow `dir_link` into `outside/.git`, and must NOT delete `outside`.
    remove_dir_tree_non_unix(&target).unwrap();
    assert!(!target.exists());
    assert_eq!(
        fs::read(outside.path().join("secret.txt")).unwrap(),
        b"keep-outside"
    );
    assert!(outside.path().join(".git").is_dir());
}

#[cfg(windows)]
#[test]
fn remove_dir_tree_non_unix_removes_readonly_entries_and_unlinks_junctions_safely() {
    use std::process::Command;

    let set_readonly = |path: &Path| {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).unwrap();
    };

    let outside = make_temp_dir("win-outside-with-git");
    fs::create_dir_all(outside.path().join(".git")).unwrap();
    let outside_secret = outside.path().join("secret.txt");
    fs::write(&outside_secret, b"keep-outside").unwrap();
    set_readonly(&outside_secret);
    set_readonly(outside.path());

    let root = make_temp_dir("win-readonly-tree");
    let target = root.path().join("tree");
    let sub = target.join("ro-sub");
    fs::create_dir_all(&sub).unwrap();
    let ro_file = sub.join("ro.txt");
    fs::write(&ro_file, b"readonly-data").unwrap();

    let junction = target.join("ext-junc");
    let output = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(outside.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    set_readonly(&ro_file);
    set_readonly(&sub);
    set_readonly(&target);

    remove_dir_tree_non_unix(&target).unwrap();
    assert!(!target.exists());
    assert_eq!(fs::read(&outside_secret).unwrap(), b"keep-outside");
    assert!(outside.path().join(".git").is_dir());
    assert!(
        fs::metadata(&outside_secret)
            .unwrap()
            .permissions()
            .readonly(),
        "junction target file must retain FILE_ATTRIBUTE_READONLY"
    );
    assert!(
        fs::metadata(outside.path())
            .unwrap()
            .permissions()
            .readonly(),
        "junction target directory must retain FILE_ATTRIBUTE_READONLY"
    );
}
