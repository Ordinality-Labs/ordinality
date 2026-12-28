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

#[test]
fn inspect_workspace_roots_reports_valid_and_corrupt_entries() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let ws_ok = dir.0.join("ws-ok");
    fs::create_dir_all(&ws_ok).unwrap();
    write_workspace_root(repo.dir(), "ws-ok", &ws_ok).unwrap();

    let ws_utf8_dir = repo.dir().join("workspaces").join("ws-utf8");
    fs::create_dir_all(&ws_utf8_dir).unwrap();
    fs::write(ws_utf8_dir.join("root"), [0xff, 0xfe, 0x00]).unwrap();

    let ws_big_dir = repo.dir().join("workspaces").join("ws-big");
    fs::create_dir_all(&ws_big_dir).unwrap();
    fs::write(ws_big_dir.join("root"), vec![b'a'; 5000]).unwrap();

    let ws_nonreg_dir = repo.dir().join("workspaces").join("ws-nonreg");
    fs::create_dir_all(ws_nonreg_dir.join("root")).unwrap();

    #[cfg(unix)]
    {
        let ws_symlink_dir = repo.dir().join("workspaces").join("ws-link");
        fs::create_dir_all(&ws_symlink_dir).unwrap();
        std::os::unix::fs::symlink(&ws_ok, ws_symlink_dir.join("root")).unwrap();
    }

    let scan = inspect_workspace_roots(repo.dir()).unwrap();
    let expected_ok = std::path::absolute(&ws_ok).unwrap();
    assert_eq!(scan.valid, vec![("ws-ok".to_owned(), expected_ok.clone())]);

    let corrupt_names: Vec<&str> = scan.corrupt.iter().map(|c| c.name.as_str()).collect();
    #[cfg(unix)]
    assert_eq!(
        corrupt_names,
        vec!["ws-big", "ws-link", "ws-nonreg", "ws-utf8"]
    );
    #[cfg(not(unix))]
    assert_eq!(corrupt_names, vec!["ws-big", "ws-nonreg", "ws-utf8"]);

    assert!(scan
        .corrupt
        .iter()
        .find(|c| c.name == "ws-utf8")
        .unwrap()
        .reason
        .contains("UTF-8"));
    assert!(scan
        .corrupt
        .iter()
        .find(|c| c.name == "ws-big")
        .unwrap()
        .reason
        .contains("maximum size"));
    assert!(scan
        .corrupt
        .iter()
        .find(|c| c.name == "ws-nonreg")
        .unwrap()
        .reason
        .contains("regular file"));

    assert_eq!(
        list_workspace_roots(repo.dir()).unwrap(),
        vec![("ws-ok".to_owned(), expected_ok)]
    );
}
