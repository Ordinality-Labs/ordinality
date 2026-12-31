use std::collections::HashSet;
use std::fs;
use std::path::Path;

use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::store::MemoryStore;

use super::{
    case_folding, empty_tree, file_entry, make_temp_dir, materialize_tree_diff, tree_from_entries,
    Materializer,
};
use crate::wc::materialize::plan::path_key_components;
use crate::wc::portable::NameFolding;

#[cfg(windows)]
fn create_dir_junction(link: &Path, target: &Path) -> std::io::Result<()> {
    let status = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(link)
        .arg(target)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "mklink /J exited with {status}"
        )))
    }
}

#[test]
fn non_unix_preflight_and_ensure_listing_populate_dir_cache() {
    let root = make_temp_dir("non-unix-cache-populate");
    fs::create_dir_all(root.path().join("a/b")).unwrap();
    fs::write(root.path().join("a/b/file.txt"), b"hello").unwrap();
    fs::create_dir_all(root.path().join("c/d")).unwrap();
    fs::write(root.path().join("c/d/item.txt"), b"world").unwrap();

    let mut mat = Materializer::new(root.path(), case_folding()).unwrap();
    assert!(!mat.dir_cache.is_verified(b"a"));
    assert!(!mat.dir_cache.is_verified(b"a/b"));

    // preflight_check_path_ancestors populates dir_cache for verified real dirs.
    mat.preflight_check_path_ancestors(b"a/b/file.txt", None)
        .unwrap();
    assert!(mat.dir_cache.is_verified(b"a"));
    assert!(mat.dir_cache.is_verified(b"a/b"));

    // ensure_listing populates dir_cache for parent and its ancestors.
    assert!(!mat.dir_cache.is_verified(b"c"));
    assert!(!mat.dir_cache.is_verified(b"c/d"));
    let names = mat.ensure_listing(b"c/d").unwrap().unwrap();
    assert!(names.contains_exact(case_folding(), b"item.txt"));
    assert!(mat.dir_cache.is_verified(b"c"));
    assert!(mat.dir_cache.is_verified(b"c/d"));

    // Absent directory returns an empty listing without marking it verified.
    let missing = mat.ensure_listing(b"c/missing/deep").unwrap().unwrap();
    assert!(missing.is_empty());
    assert!(!mat.dir_cache.is_verified(b"c/missing"));
    assert!(!mat.dir_cache.is_verified(b"c/missing/deep"));
}

#[test]
fn non_unix_remove_and_prune_reuse_and_invalidate_dir_cache_with_folded_aliases() {
    let root = make_temp_dir("non-unix-cache-invalidate");
    fs::create_dir_all(root.path().join("Dir/Sub")).unwrap();
    fs::write(root.path().join("Dir/Sub/keep.txt"), b"v1").unwrap();
    fs::write(root.path().join("Dir/Sub/drop.txt"), b"v2").unwrap();

    let mut mat = Materializer::new(root.path(), case_folding()).unwrap();
    mat.preflight_check_path_ancestors(b"Dir/Sub/drop.txt", None)
        .unwrap();
    assert!(mat.dir_cache.is_verified(b"Dir"));
    assert!(mat.dir_cache.is_verified(b"Dir/Sub"));

    // Removing a regular file reuses dir_cache and keeps cached parent dirs intact.
    mat.remove_path_if_exists(b"Dir/Sub/drop.txt").unwrap();
    assert!(!root.path().join("Dir/Sub/drop.txt").exists());
    assert!(mat.dir_cache.is_verified(b"Dir"));
    assert!(mat.dir_cache.is_verified(b"Dir/Sub"));

    // Record a folded alias as verified, then remove the directory and verify
    // both exact and folded entries (plus descendants) are invalidated.
    mat.dir_cache.mark_verified(b"dir");
    mat.dir_cache.mark_verified(b"dir/sub");
    mat.remove_path_if_exists(b"Dir").unwrap();
    assert!(!root.path().join("Dir").exists());
    assert!(!mat.dir_cache.is_verified(b"Dir"));
    assert!(!mat.dir_cache.is_verified(b"Dir/Sub"));
    assert!(!mat.dir_cache.is_verified(b"dir"));
    assert!(!mat.dir_cache.is_verified(b"dir/sub"));

    // prune_empty_parents reuses cached dirs and invalidates pruned dirs + folded aliases.
    fs::create_dir_all(root.path().join("Prune/Inner")).unwrap();
    mat.preflight_check_path_ancestors(b"Prune/Inner/leaf.txt", None)
        .unwrap();
    mat.dir_cache.mark_verified(b"prune");
    mat.dir_cache.mark_verified(b"prune/inner");
    assert!(mat.dir_cache.is_verified(b"Prune"));
    assert!(mat.dir_cache.is_verified(b"Prune/Inner"));

    mat.prune_empty_parents(b"Prune/Inner/leaf.txt").unwrap();
    assert!(!root.path().join("Prune").exists());
    assert!(!mat.dir_cache.is_verified(b"Prune"));
    assert!(!mat.dir_cache.is_verified(b"Prune/Inner"));
    assert!(!mat.dir_cache.is_verified(b"prune"));
    assert!(!mat.dir_cache.is_verified(b"prune/inner"));
}

#[test]
fn non_unix_skip_removed_and_non_directory_ancestors_preserve_error_semantics() {
    let root = make_temp_dir("non-unix-skip-removed");
    fs::write(root.path().join("blocker"), b"file-in-the-way").unwrap();

    let mut mat = Materializer::new(root.path(), NameFolding::default()).unwrap();

    // Without skip_removed, a regular file ancestor returns ancestor_blocked_error.
    let err = mat
        .preflight_check_path_ancestors(b"blocker/child.txt", None)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("non-directory or symlink ancestor"),
        "unexpected preflight error: {err}"
    );
    assert!(!mat.dir_cache.is_verified(b"blocker"));

    // With skip_removed containing `blocker`, preflight succeeds without caching it.
    let mut removed = HashSet::new();
    removed.insert(path_key_components(b"blocker", NameFolding::default()));
    mat.preflight_check_path_ancestors(b"blocker/child.txt", Some(&removed))
        .unwrap();
    assert!(!mat.dir_cache.is_verified(b"blocker"));

    // ensure_listing and remove_path_if_exists reject non-directory ancestors.
    assert!(mat
        .ensure_listing(b"blocker")
        .unwrap_err()
        .to_string()
        .contains("non-directory or symlink ancestor"));
    assert!(mat
        .remove_path_if_exists(b"blocker/child.txt")
        .unwrap_err()
        .to_string()
        .contains("non-directory or symlink ancestor"));

    // prune_empty_parents: non-directory proper ancestor returns ancestor_blocked_error,
    // non-directory leaf dir stops with Ok(()), and missing proper ancestor returns Ok(()).
    assert!(mat
        .prune_empty_parents(b"blocker/sub/leaf.txt")
        .unwrap_err()
        .to_string()
        .contains("non-directory or symlink ancestor"));
    mat.prune_empty_parents(b"blocker/leaf.txt").unwrap();
    assert!(root.path().join("blocker").exists());
    mat.prune_empty_parents(b"missing/sub/leaf.txt").unwrap();

    // End-to-end diff replacing a removed file with a directory still succeeds.
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let from_tree = tree_from_entries(&store, &[(b"blocker", file_entry(&store, b"old"))]);
    let to_tree = tree_from_entries(
        &store,
        &[(b"blocker/child.txt", file_entry(&store, b"new"))],
    );
    materialize_tree_diff(
        &store,
        root.path(),
        &from_tree,
        &to_tree,
        NameFolding::default(),
    )
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("blocker/child.txt")).unwrap(),
        b"new"
    );
}

#[cfg(windows)]
#[test]
fn windows_junction_ancestors_return_ancestor_blocked_error() {
    let outside = make_temp_dir("win-junction-outside");
    fs::write(outside.path().join("target.txt"), b"keep").unwrap();

    let root = make_temp_dir("win-junction-root");
    let link_path = root.path().join("junc");
    create_dir_junction(&link_path, outside.path()).unwrap();

    let mut mat = Materializer::new(root.path(), case_folding()).unwrap();

    for err in [
        mat.preflight_check_path_ancestors(b"junc/target.txt", None)
            .unwrap_err(),
        mat.ensure_listing(b"junc").unwrap_err(),
        mat.remove_path_if_exists(b"junc/target.txt").unwrap_err(),
        mat.prune_empty_parents(b"junc/sub/target.txt").unwrap_err(),
    ] {
        assert!(
            err.to_string()
                .contains("non-directory or symlink ancestor"),
            "unexpected junction error: {err}"
        );
    }
    assert!(!mat.dir_cache.is_verified(b"junc"));
    assert_eq!(
        fs::read(outside.path().join("target.txt")).unwrap(),
        b"keep"
    );

    // Replacing a removed junction ancestor via skip_removed is still permitted
    // by preflight, and materialize_tree_diff removes the junction without
    // touching the target directory's contents.
    let mut removed = HashSet::new();
    removed.insert(path_key_components(b"junc", case_folding()));
    mat.preflight_check_path_ancestors(b"junc/child.txt", Some(&removed))
        .unwrap();
    assert!(!mat.dir_cache.is_verified(b"junc"));

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty = empty_tree(&store);
    let tree = tree_from_entries(&store, &[(b"junc/target.txt", file_entry(&store, b"x"))]);
    assert!(
        materialize_tree_diff(&store, root.path(), &tree, &empty, case_folding()).is_err(),
        "diff removal through junction ancestor must fail closed"
    );
    assert_eq!(
        fs::read(outside.path().join("target.txt")).unwrap(),
        b"keep"
    );

    // Removing the junction itself removes only the reparse point, not outside.
    mat.remove_path_if_exists(b"junc").unwrap();
    assert!(!link_path.exists());
    assert_eq!(
        fs::read(outside.path().join("target.txt")).unwrap(),
        b"keep"
    );
}

#[cfg(windows)]
#[test]
fn windows_materialize_handles_readonly_files_parents_and_junction_targets() {
    use super::materialize_tree_full;

    let set_readonly = |path: &Path| {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).unwrap();
    };

    let root = make_temp_dir("win-readonly-materialize");
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    // 1. Overwrite a read-only file via materialize_tree_diff and materialize_tree_full.
    let tree_v1 = tree_from_entries(
        &store,
        &[
            (b"dir/sub/drop.txt", file_entry(&store, b"drop-v1")),
            (b"keep-dir/keep.txt", file_entry(&store, b"keep-v1")),
            (b"keep-dir/drop2.txt", file_entry(&store, b"drop-v2")),
            (b"update.txt", file_entry(&store, b"old")),
        ],
    );
    materialize_tree_full(&store, root.path(), &tree_v1, case_folding()).unwrap();

    let drop_path = root.path().join("dir/sub/drop.txt");
    let drop_sub = root.path().join("dir/sub");
    let drop_parent = root.path().join("dir");
    let keep_dir = root.path().join("keep-dir");
    let drop2_path = root.path().join("keep-dir/drop2.txt");
    let update_path = root.path().join("update.txt");

    set_readonly(&drop_path);
    set_readonly(&drop_sub);
    set_readonly(&drop_parent);
    set_readonly(&drop2_path);
    set_readonly(&keep_dir);
    set_readonly(&update_path);

    // 2. Diff deletes read-only files, prunes read-only empty parents, preserves
    // non-empty read-only parent (with FILE_ATTRIBUTE_READONLY intact), and
    // overwrites a read-only file.
    let tree_v2 = tree_from_entries(
        &store,
        &[
            (b"keep-dir/keep.txt", file_entry(&store, b"keep-v1")),
            (b"update.txt", file_entry(&store, b"new")),
        ],
    );
    materialize_tree_diff(&store, root.path(), &tree_v1, &tree_v2, case_folding()).unwrap();

    assert!(!drop_path.exists());
    assert!(!drop_sub.exists());
    assert!(!drop_parent.exists());
    assert!(!drop2_path.exists());
    assert!(keep_dir.exists());
    assert!(
        fs::metadata(&keep_dir).unwrap().permissions().readonly(),
        "non-empty read-only parent directory must retain FILE_ATTRIBUTE_READONLY"
    );
    assert_eq!(fs::read(&update_path).unwrap(), b"new");

    // 3. materialize_tree_full also overwrites an existing read-only file.
    set_readonly(&update_path);
    let tree_v3 = tree_from_entries(
        &store,
        &[
            (b"keep-dir/keep.txt", file_entry(&store, b"keep-v1")),
            (b"update.txt", file_entry(&store, b"full-v3")),
        ],
    );
    materialize_tree_full(&store, root.path(), &tree_v3, case_folding()).unwrap();
    assert_eq!(fs::read(&update_path).unwrap(), b"full-v3");

    // 4. Removing a junction with a read-only target preserves target contents and attributes.
    let outside = make_temp_dir("win-ro-junc-outside");
    let outside_file = outside.path().join("secret.txt");
    fs::write(&outside_file, b"keep").unwrap();
    set_readonly(&outside_file);
    set_readonly(outside.path());

    let junc = root.path().join("ro-junc");
    create_dir_junction(&junc, outside.path()).unwrap();

    let mut mat = Materializer::new(root.path(), case_folding()).unwrap();
    mat.remove_path_if_exists(b"ro-junc").unwrap();
    assert!(!junc.exists());
    assert_eq!(fs::read(&outside_file).unwrap(), b"keep");
    assert!(
        fs::metadata(&outside_file)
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

    // Clean up read-only fixtures so TestDir::drop succeeds on Windows.
    pqvcs_cli_core::helpers::remove_dir_tree_no_follow(&keep_dir).unwrap();
    pqvcs_cli_core::helpers::remove_dir_tree_no_follow(outside.path()).unwrap();
}
