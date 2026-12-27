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
    let expected = std::path::absolute(&ws_root).unwrap();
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
