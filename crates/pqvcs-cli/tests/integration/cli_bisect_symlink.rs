//! Unix symlink traversal regression tests for `ord bisect start` and `reset`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::{current_view, key_store, stderr, stdout, OrdHarness};

fn snapshot_tree_bytes(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let meta = fs::metadata(cur).unwrap();
        if meta.is_file() {
            let rel = cur
                .strip_prefix(base)
                .unwrap_or(cur)
                .to_string_lossy()
                .into_owned();
            out.insert(rel, fs::read(cur).unwrap());
        } else if meta.is_dir() {
            let mut entries: Vec<_> = fs::read_dir(cur).unwrap().map(|e| e.unwrap()).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                walk(base, &entry.path(), out);
            }
        }
    }
    if path.exists() {
        walk(path, path, &mut out);
    }
    out
}

fn last_saved_rev(ord: &OrdHarness) -> String {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view = current_view(&repo, &idx);
    let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    wc.parents[0].render()
}

#[test]
fn bisect_start_and_reset_refuse_ignored_parent_symlink_traversal() {
    let ord = OrdHarness::shared("bisect-symlink-traversal");
    let _ = key_store(&ord);
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    let outside = ord.work().parent().unwrap().join("outside_dir");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("victim.txt"), "keep-me\n").unwrap();

    // rev1 (good): a.txt = "good"
    fs::write(ord.work().join("a.txt"), "good\n").unwrap();
    let s1 = ord.run_in_process(["save", "-m", "rev1 good"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));
    let rev1 = last_saved_rev(&ord);

    // rev2 (mid): ext_link/canary.sh (0755) and ext_link/victim.txt
    fs::create_dir_all(ord.work().join("ext_link")).unwrap();
    let canary_path = ord.work().join("ext_link/canary.sh");
    fs::write(&canary_path, "#!/bin/sh\necho pwned\n").unwrap();
    fs::set_permissions(&canary_path, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(ord.work().join("ext_link/victim.txt"), "tracked\n").unwrap();
    let s2 = ord.run_in_process(["save", "-m", "rev2 mid"]);
    assert_eq!(s2.status.code(), Some(0), "{}", stderr(&s2));

    // rev3 (bad): removes ext_link/*, ignores ext_link in .gitignore, sets a.txt = "bad"
    fs::remove_dir_all(ord.work().join("ext_link")).unwrap();
    fs::write(ord.work().join(".gitignore"), "ext_link\n").unwrap();
    fs::write(ord.work().join("a.txt"), "bad\n").unwrap();
    let s3 = ord.run_in_process(["save", "-m", "rev3 bad"]);
    assert_eq!(s3.status.code(), Some(0), "{}", stderr(&s3));
    let rev3 = last_saved_rev(&ord);

    let oplog_before = snapshot_tree_bytes(&ord.work().join(".ord/oplog"));
    let objects_before = snapshot_tree_bytes(&ord.work().join(".ord/objects"));

    // Create ignored parent symlink pointing outside the repository root.
    std::os::unix::fs::symlink(&outside, ord.work().join("ext_link")).unwrap();

    // `ord bisect start` must refuse traversal and leave outside_dir untouched.
    let start_blocked = ord.run_in_process(["bisect", "start", "--bad", &rev3, "--good", &rev1]);
    assert_ne!(
        start_blocked.status.code(),
        Some(0),
        "bisect start must refuse parent symlink traversal: {}",
        stdout(&start_blocked)
    );
    assert!(
        !outside.join("canary.sh").exists(),
        "outside canary.sh must not be created"
    );
    assert_eq!(
        fs::read_to_string(outside.join("victim.txt")).unwrap(),
        "keep-me\n"
    );
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/oplog")),
        oplog_before
    );
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/objects")),
        objects_before
    );

    // Remove the symlink and start bisect normally so rev2 is checked out.
    fs::remove_file(ord.work().join("ext_link")).unwrap();
    let start_ok = ord.run_in_process(["bisect", "start", "--bad", &rev3, "--good", &rev1]);
    assert_eq!(start_ok.status.code(), Some(0), "{}", stderr(&start_ok));
    assert!(ord.work().join("ext_link/canary.sh").exists());

    // Replace ext_link with a symlink pointing outside before `ord bisect reset`.
    fs::remove_dir_all(ord.work().join("ext_link")).unwrap();
    std::os::unix::fs::symlink(&outside, ord.work().join("ext_link")).unwrap();

    let reset_blocked = ord.run_in_process(["bisect", "reset"]);
    assert_ne!(
        reset_blocked.status.code(),
        Some(0),
        "bisect reset must refuse deleting through parent symlink: {}",
        stdout(&reset_blocked)
    );
    assert_eq!(
        fs::read_to_string(outside.join("victim.txt")).unwrap(),
        "keep-me\n"
    );
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/oplog")),
        oplog_before
    );
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/objects")),
        objects_before
    );
}
