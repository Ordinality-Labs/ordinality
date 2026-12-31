use std::fs;
use std::process::Command;

use super::same_entry;
use crate::wc::test_support::{root, setup, write};

#[test]
fn same_entry_windows_distinguishes_siblings_and_matches_case_aliases() {
    let f = setup();
    write(&f, "FileA.txt", b"identical");
    write(&f, "FileB.txt", b"identical");
    let file_a = root(&f).join("FileA.txt");
    let file_b = root(&f).join("FileB.txt");
    let file_a_lower = root(&f).join("filea.txt");
    let missing = root(&f).join("missing.txt");

    assert!(same_entry(&file_a, &file_a).unwrap());
    assert!(!same_entry(&file_a, &file_b).unwrap());
    assert!(!same_entry(&file_a, &missing).unwrap());
    assert!(!same_entry(&missing, &file_a).unwrap());
    if fs::symlink_metadata(&file_a_lower).is_ok() {
        assert!(same_entry(&file_a, &file_a_lower).unwrap());
    }

    let dir_a = root(&f).join("DirA");
    let dir_b = root(&f).join("DirB");
    fs::create_dir(&dir_a).unwrap();
    fs::create_dir(&dir_b).unwrap();
    let dir_a_lower = root(&f).join("dira");

    assert!(same_entry(&dir_a, &dir_a).unwrap());
    assert!(!same_entry(&dir_a, &dir_b).unwrap());
    if fs::symlink_metadata(&dir_a_lower).is_ok() {
        assert!(same_entry(&dir_a, &dir_a_lower).unwrap());
    }
}

#[test]
fn same_entry_windows_does_not_follow_symlinks_or_junctions() {
    let f = setup();
    write(&f, "target.txt", b"payload");
    let target_file = root(&f).join("target.txt");
    let file_link = root(&f).join("FileLink.txt");
    if std::os::windows::fs::symlink_file(&target_file, &file_link).is_ok() {
        assert!(same_entry(&file_link, &file_link).unwrap());
        assert!(!same_entry(&file_link, &target_file).unwrap());
        let file_link_lower = root(&f).join("filelink.txt");
        if fs::symlink_metadata(&file_link_lower).is_ok() {
            assert!(same_entry(&file_link, &file_link_lower).unwrap());
        }
    }

    let target_dir = root(&f).join("target_dir");
    fs::create_dir(&target_dir).unwrap();
    let dir_link = root(&f).join("DirLink");
    if std::os::windows::fs::symlink_dir(&target_dir, &dir_link).is_ok() {
        assert!(same_entry(&dir_link, &dir_link).unwrap());
        assert!(!same_entry(&dir_link, &target_dir).unwrap());
        let dir_link_lower = root(&f).join("dirlink");
        if fs::symlink_metadata(&dir_link_lower).is_ok() {
            assert!(same_entry(&dir_link, &dir_link_lower).unwrap());
        }
    }

    let junction_a = root(&f).join("JunctionA");
    let junction_b = root(&f).join("JunctionB");
    let out_a = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction_a)
        .arg(&target_dir)
        .output()
        .unwrap();
    let out_b = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction_b)
        .arg(&target_dir)
        .output()
        .unwrap();
    if out_a.status.success() {
        assert!(same_entry(&junction_a, &junction_a).unwrap());
        assert!(!same_entry(&junction_a, &target_dir).unwrap());
        let junction_a_lower = root(&f).join("junctiona");
        if fs::symlink_metadata(&junction_a_lower).is_ok() {
            assert!(same_entry(&junction_a, &junction_a_lower).unwrap());
        }
        if out_b.status.success() {
            assert!(!same_entry(&junction_a, &junction_b).unwrap());
        }
    }
}
