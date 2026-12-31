use std::fs;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::MemoryStore;

use crate::wc::materialize::remove::{dir_tree_contains_repo_marker_path, is_repo_marker_name};
use crate::wc::portable::{NameFolding, Normalization};
use crate::wc::state::Entry;

use super::{
    canonical_folding, case_folding, file_entry, make_temp_dir, materialize_tree_diff,
    materialize_tree_full, store_blob, tree_from_entries, Materializer,
};

#[test]
fn is_repo_marker_name_detects_all_repository_aliases() {
    for alias in [
        ".ord",
        ".git",
        ".ORD",
        ".GIT",
        ".g\u{200C}it",
        ".o\u{FEFF}rd",
        ".g\u{0131}t",
        "G\u{0131}T~9",
        ".git.",
        ".ord ",
        ".git:$DATA",
        ".ord.:stream",
        "ORD~1",
        "GIT~1",
    ] {
        assert!(
            is_repo_marker_name(alias.as_bytes()),
            "expected is_repo_marker_name to detect {alias:?}"
        );
    }

    for ordinary in [
        b"README.md".as_slice(),
        b".gitignore",
        b".ordignore",
        b"git",
        b"ord",
        b"ORD~",
        b"GIT~a",
    ] {
        assert!(
            !is_repo_marker_name(ordinary),
            "expected is_repo_marker_name to allow {:?}",
            String::from_utf8_lossy(ordinary)
        );
    }
}

#[test]
fn guarded_removal_refuses_aliased_repository_markers() {
    #[cfg(unix)]
    let markers: &[&str] = &[
        ".g\u{200C}it",
        ".g\u{0131}t",
        ".git.",
        ".git:$DATA",
        "GIT~1",
        "ORD~1",
    ];
    #[cfg(not(unix))]
    let markers: &[&str] = &[".g\u{200C}it", ".g\u{0131}t", "GIT~1", "ORD~1"];

    for (idx, marker) in markers.iter().enumerate() {
        let root = make_temp_dir(&format!("guarded-remove-alias-{idx}"));
        let dir = root.path().join("victim");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("keep.txt"), b"important").unwrap();
        fs::write(dir.join(marker), b"marker").unwrap();

        assert!(
            dir_tree_contains_repo_marker_path(&dir).unwrap(),
            "dir_tree_contains_repo_marker_path must detect {marker:?}"
        );

        let mut mat = Materializer::new(root.path(), NameFolding::default()).unwrap();
        let err = mat.remove_path_if_exists(b"victim").unwrap_err();
        assert!(
            matches!(err, CliError::Bisect(_)),
            "expected CliError::Bisect for {marker:?}, got {err:?}"
        );
        assert_eq!(
            fs::read(dir.join("keep.txt")).unwrap(),
            b"important",
            "directory contents must remain untouched when removal is refused for {marker:?}"
        );
    }
}

#[test]
fn case_sensitive_preflight_fails_closed_without_deleting_foo_when_capital_foo_is_file() {
    let root = make_temp_dir("cs-preflight-file");
    fs::write(root.path().join("foo"), b"keep-foo").unwrap();
    fs::write(root.path().join("Foo"), b"blocker-file").unwrap();

    // Skip on case-insensitive host filesystems where `foo` and `Foo` are the same file.
    if fs::read(root.path().join("foo")).unwrap() == b"blocker-file" {
        return;
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let from_tree = tree_from_entries(&store, &[(b"foo", file_entry(&store, b"keep-foo"))]);
    let to_tree = tree_from_entries(&store, &[(b"Foo/bar", file_entry(&store, b"new-bar"))]);

    let err = materialize_tree_diff(
        &store,
        root.path(),
        &from_tree,
        &to_tree,
        NameFolding {
            case: false,
            normalization: Normalization::None,
        },
    )
    .unwrap_err();

    assert!(
        err.to_string()
            .contains("non-directory or symlink ancestor"),
        "expected ancestor-blocked error, got: {err}"
    );
    assert_eq!(
        fs::read(root.path().join("foo")).unwrap(),
        b"keep-foo",
        "preflight failure must not delete foo before failing"
    );
    assert_eq!(fs::read(root.path().join("Foo")).unwrap(), b"blocker-file");
}

#[cfg(unix)]
#[test]
fn case_sensitive_preflight_fails_closed_without_deleting_foo_when_capital_foo_is_symlink() {
    use std::os::unix::fs::symlink;

    let outside = make_temp_dir("cs-preflight-symlink-outside");
    let root = make_temp_dir("cs-preflight-symlink");
    fs::write(root.path().join("foo"), b"keep-foo").unwrap();
    if symlink(outside.path(), root.path().join("Foo")).is_err() {
        // Case-insensitive host filesystem where `Foo` collides with `foo`.
        return;
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let from_tree = tree_from_entries(&store, &[(b"foo", file_entry(&store, b"keep-foo"))]);
    let to_tree = tree_from_entries(&store, &[(b"Foo/bar", file_entry(&store, b"new-bar"))]);

    let err = materialize_tree_diff(
        &store,
        root.path(),
        &from_tree,
        &to_tree,
        NameFolding {
            case: false,
            normalization: Normalization::None,
        },
    )
    .unwrap_err();

    assert!(
        err.to_string()
            .contains("non-directory or symlink ancestor"),
        "expected ancestor-blocked error, got: {err}"
    );
    assert_eq!(
        fs::read(root.path().join("foo")).unwrap(),
        b"keep-foo",
        "preflight failure must not delete foo before failing"
    );
    assert!(
        !outside.path().join("bar").exists(),
        "must not write through symlink ancestor"
    );
}

#[test]
fn folding_preflight_allows_writes_whose_ancestors_are_removed_under_active_folding() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let dummy_entry = file_entry(&store, b"data");

    // 1. Case-insensitive folding: removing `foo` allows writing `Foo/bar` even
    //    when `Foo` currently exists as a regular file.
    let ci_root = make_temp_dir("ci-preflight-removed");
    fs::write(ci_root.path().join("Foo"), b"old-file").unwrap();
    let mut ci_mat = Materializer::new(ci_root.path(), case_folding()).unwrap();
    ci_mat
        .preflight_check_ancestors(
            &[b"foo".to_vec()],
            &[(b"Foo/bar".to_vec(), dummy_entry.clone())],
        )
        .unwrap();

    // 2. Unicode Canonical and HFS normalization folding: removing NFD
    //    `cafe\u{301}` allows writing NFC `caf\u{e9}/bar` when `caf\u{e9}` is
    //    currently a regular file, whereas Normalization::None rejects it.
    let nfd = "cafe\u{301}".as_bytes().to_vec();
    let nfc_child = "caf\u{e9}/bar".as_bytes().to_vec();
    let norm_root = make_temp_dir("norm-preflight-removed");
    fs::write(norm_root.path().join("caf\u{e9}"), b"old-nfc-file").unwrap();

    let mut canonical_mat = Materializer::new(norm_root.path(), canonical_folding()).unwrap();
    canonical_mat
        .preflight_check_ancestors(
            std::slice::from_ref(&nfd),
            &[(nfc_child.clone(), dummy_entry.clone())],
        )
        .unwrap();

    let mut hfs_mat = Materializer::new(
        norm_root.path(),
        NameFolding {
            case: true,
            normalization: Normalization::Hfs,
        },
    )
    .unwrap();
    hfs_mat
        .preflight_check_ancestors(
            std::slice::from_ref(&nfd),
            &[(nfc_child.clone(), dummy_entry.clone())],
        )
        .unwrap();

    let mut cs_mat = Materializer::new(norm_root.path(), NameFolding::default()).unwrap();
    let err = cs_mat
        .preflight_check_ancestors(&[nfd], &[(nfc_child, dummy_entry)])
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("non-directory or symlink ancestor"),
        "expected ancestor-blocked error under Normalization::None, got: {err}"
    );
}

#[test]
fn case_colliding_symlink_ancestors_stay_unconditionally_rejected_on_case_sensitive_volume() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let root = make_temp_dir("cs-symlink-collision");
    let target = store_blob(&store, b"outside");
    let tree = tree_from_entries(
        &store,
        &[
            (
                b"Ext",
                Entry {
                    kind: EntryKind::Symlink,
                    target,
                },
            ),
            (b"ext/canary.sh", file_entry(&store, b"#!/bin/sh\n")),
        ],
    );

    let err =
        materialize_tree_full(&store, root.path(), &tree, NameFolding::default()).unwrap_err();
    assert!(
        err.to_string().contains("case-colliding symlink ancestor"),
        "expected case-colliding symlink ancestor error, got: {err}"
    );
}

#[cfg(unix)]
#[test]
fn unix_recursive_removal_removes_nested_files_and_symlinks_without_following_dir_symlinks() {
    use std::os::unix::fs::symlink;

    let outside = make_temp_dir("unix-remove-outside");
    fs::write(outside.path().join("canary.txt"), b"must-survive").unwrap();
    // Place a repository marker inside the symlink target to verify the marker
    // scan also never follows directory symlinks.
    fs::create_dir_all(outside.path().join(".git")).unwrap();

    let root = make_temp_dir("unix-remove-nested");
    let victim = root.path().join("victim");
    fs::create_dir_all(victim.join("a/b")).unwrap();
    fs::write(victim.join("top.txt"), b"top").unwrap();
    fs::write(victim.join("a/mid.txt"), b"mid").unwrap();
    fs::write(victim.join("a/b/leaf.txt"), b"leaf").unwrap();
    symlink(outside.path(), victim.join("link_to_outside")).unwrap();
    symlink(outside.path(), victim.join("a/nested_link_to_outside")).unwrap();
    symlink(victim.join("top.txt"), victim.join("a/link_to_file")).unwrap();
    symlink(victim.join("does_not_exist"), victim.join("a/broken_link")).unwrap();

    let mut mat = Materializer::new(root.path(), NameFolding::default()).unwrap();
    mat.remove_path_if_exists(b"victim").unwrap();

    assert!(
        !victim.exists() && victim.symlink_metadata().is_err(),
        "victim directory tree should be completely removed"
    );
    assert_eq!(
        fs::read(outside.path().join("canary.txt")).unwrap(),
        b"must-survive",
        "symlinked directory contents outside victim must remain untouched"
    );
    assert!(
        outside.path().join(".git").is_dir(),
        "symlinked directory marker outside victim must remain untouched"
    );
}

#[cfg(unix)]
#[test]
fn unix_recursive_removal_refuses_deep_git_and_ord_markers_without_partial_deletion() {
    use std::os::unix::fs::symlink;

    let outside = make_temp_dir("unix-remove-deep-marker-outside");
    fs::write(outside.path().join("outside.txt"), b"outside").unwrap();

    for (idx, (marker, as_dir)) in [
        (".git", true),
        (".git", false),
        (".ord", true),
        (".ord", false),
    ]
    .into_iter()
    .enumerate()
    {
        let root = make_temp_dir(&format!("unix-remove-deep-marker-{idx}"));
        let victim = root.path().join("victim");
        let deep = victim.join("level1/level2/level3");
        fs::create_dir_all(&deep).unwrap();
        fs::write(victim.join("keep.txt"), b"keep-root").unwrap();
        fs::write(victim.join("level1/sibling.txt"), b"keep-sibling").unwrap();
        symlink(outside.path(), victim.join("level1/dir_link")).unwrap();

        let marker_path = deep.join(marker);
        if as_dir {
            fs::create_dir_all(&marker_path).unwrap();
            fs::write(marker_path.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        } else {
            fs::write(&marker_path, b"gitdir: ../elsewhere\n").unwrap();
        }

        let mut mat = Materializer::new(root.path(), NameFolding::default()).unwrap();
        let err = mat.remove_path_if_exists(b"victim").unwrap_err();
        assert!(
            matches!(err, CliError::Bisect(_)),
            "expected CliError::Bisect for deep marker {marker:?} (as_dir={as_dir}), got {err:?}"
        );
        assert_eq!(
            fs::read(victim.join("keep.txt")).unwrap(),
            b"keep-root",
            "top-level sibling must remain untouched when deep marker {marker:?} blocks removal"
        );
        assert_eq!(
            fs::read(victim.join("level1/sibling.txt")).unwrap(),
            b"keep-sibling",
            "nested sibling must remain untouched when deep marker {marker:?} blocks removal"
        );
        assert!(
            victim.join("level1/dir_link").symlink_metadata().is_ok(),
            "nested symlink must remain untouched when deep marker {marker:?} blocks removal"
        );
        assert!(
            marker_path.symlink_metadata().is_ok(),
            "deep marker {marker:?} must remain untouched"
        );
    }
}
