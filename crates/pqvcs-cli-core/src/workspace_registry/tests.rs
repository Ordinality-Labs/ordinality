use std::fs;

use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

use super::*;
use crate::ops::test_support::TestDir;

#[test]
fn write_read_rename_list_and_remove_round_trip() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let ws_root = dir.0.join("ws-a");
    fs::create_dir_all(&ws_root).unwrap();

    assert_eq!(
        read_workspace_root(repo.dir(), Repo::DEFAULT_WORKSPACE_NAME).unwrap(),
        Some(repo.root().to_path_buf())
    );
    assert_eq!(read_workspace_root(repo.dir(), "ws-a").unwrap(), None);

    write_workspace_root(repo.dir(), "ws-a", &ws_root).unwrap();
    let expected = normalize_workspace_root(&ws_root).unwrap();
    assert_eq!(
        read_workspace_root(repo.dir(), "ws-a").unwrap(),
        Some(expected.clone())
    );
    assert_eq!(
        list_workspace_roots(repo.dir()).unwrap(),
        vec![("ws-a".to_owned(), expected.clone())]
    );

    let moved = rename_workspace_root(repo.dir(), "ws-a", "ws-b", None).unwrap();
    assert_eq!(moved, Some(expected.clone()));
    assert_eq!(read_workspace_root(repo.dir(), "ws-a").unwrap(), None);
    assert_eq!(
        read_workspace_root(repo.dir(), "ws-b").unwrap(),
        Some(expected)
    );

    remove_workspace_root(repo.dir(), "ws-b").unwrap();
    assert_eq!(read_workspace_root(repo.dir(), "ws-b").unwrap(), None);
    assert!(list_workspace_roots(repo.dir()).unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn write_workspace_root_canonicalizes_symlinked_parent() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let real_parent = dir.0.join("real-parent");
    let real_ws = real_parent.join("ws-sym");
    fs::create_dir_all(&real_ws).unwrap();

    let link_parent = dir.0.join("link-parent");
    symlink(&real_parent, &link_parent).unwrap();
    let symlinked_ws = link_parent.join("ws-sym");

    write_workspace_root(repo.dir(), "ws-sym", &symlinked_ws).unwrap();
    let expected =
        crate::helpers::strip_windows_verbatim_prefix(&fs::canonicalize(&real_ws).unwrap())
            .into_owned();
    assert_eq!(
        read_workspace_root(repo.dir(), "ws-sym").unwrap(),
        Some(expected.clone())
    );
    assert_eq!(normalize_workspace_root(&symlinked_ws).unwrap(), expected);
}

#[test]
fn normalize_workspace_root_falls_back_to_absolute_for_missing_path() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let missing_ws = dir.0.join("does-not-exist").join("ws-stale");
    let expected = std::path::absolute(&missing_ws).unwrap();

    write_workspace_root(repo.dir(), "ws-stale", &missing_ws).unwrap();
    assert_eq!(
        read_workspace_root(repo.dir(), "ws-stale").unwrap(),
        Some(expected.clone())
    );
    assert_eq!(normalize_workspace_root(&missing_ws).unwrap(), expected);
}
