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
        "expected case-colliding symlink ancestor error, got {err}"
    );
}

#[cfg(unix)]
#[test]
fn deferred_sibling_removals_keep_parent_dir_cached_until_empty_prune() {
    let root = make_temp_dir("deferred-prune-cache");
    fs::create_dir_all(root.path().join("pkg/sub")).unwrap();
    fs::write(root.path().join("pkg/sub/a.txt"), b"a").unwrap();
    fs::write(root.path().join("pkg/sub/b.txt"), b"b").unwrap();
    fs::write(root.path().join("pkg/sub/c.txt"), b"c").unwrap();

    let mut mat = Materializer::new(root.path(), NameFolding::default()).unwrap();
    let _ = mat.dir_cache.resolve(root.path(), b"pkg/sub").unwrap();
    assert!(mat.dir_cache.contains(b"pkg"));
    assert!(mat.dir_cache.contains(b"pkg/sub"));

    // Removing sibling files without pruning keeps `pkg/sub` cached.
    assert!(mat
        .remove_removed_path_without_pruning(b"pkg/sub/a.txt")
        .unwrap());
    assert!(mat.dir_cache.contains(b"pkg/sub"));
    assert!(mat
        .remove_removed_path_without_pruning(b"pkg/sub/b.txt")
        .unwrap());
    assert!(mat.dir_cache.contains(b"pkg/sub"));

    // Attempting to prune while `c.txt` remains must NOT evict `pkg/sub` from DirFdCache.
    mat.prune_candidate_dirs(&[b"pkg/sub", b"pkg"]).unwrap();
    assert!(root.path().join("pkg/sub").is_dir());
    assert!(mat.dir_cache.contains(b"pkg/sub"));
    assert!(mat.dir_cache.contains(b"pkg"));

    // Removing the last sibling and running batch prune removes both empty dirs and evicts them.
    assert!(mat
        .remove_removed_path_without_pruning(b"pkg/sub/c.txt")
        .unwrap());
    assert!(mat.dir_cache.contains(b"pkg/sub"));
    mat.prune_candidate_dirs(&[b"pkg/sub", b"pkg"]).unwrap();
    assert!(!root.path().join("pkg/sub").exists());
    assert!(!root.path().join("pkg").exists());
    assert!(!mat.dir_cache.contains(b"pkg/sub"));
    assert!(!mat.dir_cache.contains(b"pkg"));
}

#[test]
fn materialize_tree_diff_prunes_empty_dirs_and_preserves_write_ancestors() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let root = make_temp_dir("diff-deferred-prune");

    let from_tree = tree_from_entries(
        &store,
        &[
            (b"drop/deep/a.txt", file_entry(&store, b"a")),
            (b"drop/deep/b.txt", file_entry(&store, b"b")),
            (b"shared/old/x.txt", file_entry(&store, b"x")),
            (b"shared/old/y.txt", file_entry(&store, b"y")),
            (b"reuse/f1.txt", file_entry(&store, b"1")),
            (b"reuse/f2.txt", file_entry(&store, b"2")),
        ],
    );
    let to_tree = tree_from_entries(
        &store,
        &[
            (b"shared/new/z.txt", file_entry(&store, b"z")),
            (b"reuse/f3.txt", file_entry(&store, b"3")),
        ],
    );

    materialize_tree_full(&store, root.path(), &from_tree, NameFolding::default()).unwrap();
    materialize_tree_diff(
        &store,
        root.path(),
        &from_tree,
        &to_tree,
        NameFolding::default(),
    )
    .unwrap();

    assert!(!root.path().join("drop").exists());
    assert!(!root.path().join("shared/old").exists());
    assert_eq!(
        fs::read(root.path().join("shared/new/z.txt")).unwrap(),
        b"z"
    );
    assert!(!root.path().join("reuse/f1.txt").exists());
    assert!(!root.path().join("reuse/f2.txt").exists());
    assert_eq!(fs::read(root.path().join("reuse/f3.txt")).unwrap(), b"3");
}

#[cfg(unix)]
#[test]
fn remove_path_if_exists_handles_files_symlinks_missing_and_guarded_dirs() {
    use std::os::unix::fs::symlink;

    let outside = make_temp_dir("remove-symlink-outside");
    let outside_target = outside.path().join("keep.txt");
    fs::write(&outside_target, b"do-not-touch").unwrap();

    let root = make_temp_dir("remove-unlinkat-first");
    fs::write(root.path().join("regular.txt"), b"hello").unwrap();
    symlink(&outside_target, root.path().join("sym_file")).unwrap();
    symlink(outside.path(), root.path().join("sym_dir")).unwrap();
    fs::create_dir_all(root.path().join("plain_dir/nested")).unwrap();
    fs::write(root.path().join("plain_dir/nested/f.txt"), b"bye").unwrap();
    fs::create_dir_all(root.path().join("git_dir/.git")).unwrap();
    fs::write(root.path().join("git_dir/keep.txt"), b"safe").unwrap();
    fs::create_dir_all(root.path().join("ord_dir/.ord")).unwrap();
    fs::write(root.path().join("ord_dir/keep.txt"), b"safe").unwrap();

    let mut mat = Materializer::new(root.path(), NameFolding::default()).unwrap();

    // Missing path is a no-op.
    mat.remove_path_if_exists(b"does_not_exist.txt").unwrap();

    // Regular file removal.
    mat.remove_path_if_exists(b"regular.txt").unwrap();
    assert!(!root.path().join("regular.txt").exists());

    // Symlink to file and symlink to dir remove only the symlinks, never targets.
    mat.remove_path_if_exists(b"sym_file").unwrap();
    mat.remove_path_if_exists(b"sym_dir").unwrap();
    assert!(fs::symlink_metadata(root.path().join("sym_file")).is_err());
    assert!(fs::symlink_metadata(root.path().join("sym_dir")).is_err());
    assert_eq!(fs::read(&outside_target).unwrap(), b"do-not-touch");

    // Plain directory is recursively removed.
    mat.remove_path_if_exists(b"plain_dir").unwrap();
    assert!(!root.path().join("plain_dir").exists());

    // Directories containing `.git` or `.ord` markers are refused intact.
    for guarded in [b"git_dir".as_slice(), b"ord_dir".as_slice()] {
        let err = mat.remove_path_if_exists(guarded).unwrap_err();
        assert!(
            matches!(err, CliError::Bisect(_)),
            "expected CliError::Bisect for {:?}, got {err:?}",
            String::from_utf8_lossy(guarded)
        );
        assert_eq!(
            fs::read(
                root.path()
                    .join(String::from_utf8_lossy(guarded).as_ref())
                    .join("keep.txt")
            )
            .unwrap(),
            b"safe"
        );
    }
}

#[test]
fn write_entry_creates_directly_and_overwrites_on_already_exists() {
    use std::collections::HashMap;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_prefetch = HashMap::new();
    let root = make_temp_dir("write-entry-direct");

    let file_v1 = file_entry(&store, b"v1");
    let file_v2 = file_entry(&store, b"v2");
    let sym_v1 = Entry {
        kind: EntryKind::Symlink,
        target: store_blob(&store, b"target_one"),
    };
    let sym_v2 = Entry {
        kind: EntryKind::Symlink,
        target: store_blob(&store, b"target_two"),
    };

    let mut mat = Materializer::new(root.path(), NameFolding::default()).unwrap();

    // Direct creation of new regular file and symlink.
    mat.write_entry(&store, b"sub/file.txt", &file_v1, &empty_prefetch)
        .unwrap();
    assert_eq!(fs::read(root.path().join("sub/file.txt")).unwrap(), b"v1");

    mat.write_entry(&store, b"sub/link", &sym_v1, &empty_prefetch)
        .unwrap();

    // Overwrite existing file -> file and symlink -> symlink via AlreadyExists fallback.
    mat.write_entry(&store, b"sub/file.txt", &file_v2, &empty_prefetch)
        .unwrap();
    assert_eq!(fs::read(root.path().join("sub/file.txt")).unwrap(), b"v2");

    mat.write_entry(&store, b"sub/link", &sym_v2, &empty_prefetch)
        .unwrap();
    #[cfg(unix)]
    assert_eq!(
        fs::read_link(root.path().join("sub/link")).unwrap(),
        std::path::Path::new("target_two")
    );

    // Overwrite existing symlink with a regular file, and existing directory with a file/symlink.
    mat.write_entry(&store, b"sub/link", &file_v1, &empty_prefetch)
        .unwrap();
    assert_eq!(fs::read(root.path().join("sub/link")).unwrap(), b"v1");

    fs::create_dir_all(root.path().join("dir_to_file/nested")).unwrap();
    fs::write(root.path().join("dir_to_file/nested/a.txt"), b"old").unwrap();
    mat.write_entry(&store, b"dir_to_file", &file_v2, &empty_prefetch)
        .unwrap();
    assert_eq!(fs::read(root.path().join("dir_to_file")).unwrap(), b"v2");

    fs::create_dir_all(root.path().join("dir_to_sym/nested")).unwrap();
    mat.write_entry(&store, b"dir_to_sym", &sym_v2, &empty_prefetch)
        .unwrap();
    #[cfg(unix)]
    assert_eq!(
        fs::read_link(root.path().join("dir_to_sym")).unwrap(),
        std::path::Path::new("target_two")
    );
}

#[test]
fn preflight_deduplicates_shared_absent_and_removed_ancestors() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let dummy = file_entry(&store, b"data");
    let root = make_temp_dir("preflight-dedup");
    fs::create_dir_all(root.path().join("shared/dir")).unwrap();
    fs::write(root.path().join("replaced_file"), b"old").unwrap();

    let mut mat = Materializer::new(root.path(), NameFolding::default()).unwrap();

    // Multiple removals and writes sharing existing, absent, and removed ancestors succeed.
    mat.preflight_check_ancestors(
        &[b"replaced_file".to_vec(), b"shared/dir/old.txt".to_vec()],
        &[
            (b"shared/dir/a.txt".to_vec(), dummy.clone()),
            (b"shared/dir/b.txt".to_vec(), dummy.clone()),
            (b"missing/deep/a.txt".to_vec(), dummy.clone()),
            (b"missing/deep/b.txt".to_vec(), dummy.clone()),
            (b"replaced_file/child1.txt".to_vec(), dummy.clone()),
            (b"replaced_file/child2.txt".to_vec(), dummy.clone()),
        ],
    )
    .unwrap();

    // Empty removals path (used by materialize_tree_full) still fails closed on file blocker.
    let err = mat
        .preflight_check_ancestors(&[], &[(b"replaced_file/child.txt".to_vec(), dummy)])
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("non-directory or symlink ancestor"),
        "expected ancestor-blocked error, got: {err}"
    );
}

#[test]
fn existing_target_create_error_matches_already_exists_and_windows_dir_permission_denied() {
    use crate::wc::materialize::is_existing_target_create_error;
    use std::io;

    let root = make_temp_dir("existing-target-err");
    let existing_dir = root.path().join("dir");
    fs::create_dir(&existing_dir).unwrap();
    let missing = root.path().join("missing");

    assert!(is_existing_target_create_error(&CliError::io(
        &existing_dir,
        io::Error::new(io::ErrorKind::AlreadyExists, "exists"),
    )));
    assert!(!is_existing_target_create_error(&CliError::io(
        &missing,
        io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
    )));
    assert!(!is_existing_target_create_error(&CliError::Bisect(
        "marker".to_owned()
    )));

    let existing_perm = CliError::io(
        &existing_dir,
        io::Error::new(io::ErrorKind::PermissionDenied, "access denied"),
    );
    assert_eq!(
        is_existing_target_create_error(&existing_perm),
        cfg!(windows)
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
