use std::collections::BTreeMap;
use std::fs;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
#[cfg(all(unix, not(target_os = "macos")))]
use pqvcs_kernel::history::TreeEntry;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use super::{materialize_tree_diff, materialize_tree_full, validate_path_for_platform};
use crate::wc::state::Entry;
use crate::wc::tree::build_tree;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct TestDir(PathBuf);

impl TestDir {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(label: &str) -> TestDir {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("ord-mat-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    TestDir(path)
}

fn empty_tree(store: &dyn ObjectStore) -> ObjectId {
    let tree = Tree::new(vec![]).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn store_blob(store: &dyn ObjectStore, bytes: &[u8]) -> ObjectId {
    store_file(
        store,
        HashAlgorithm::Sha384,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn file_entry(store: &dyn ObjectStore, bytes: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: store_blob(store, bytes),
    }
}

fn tree_from_entries(store: &dyn ObjectStore, entries: &[(&[u8], Entry)]) -> ObjectId {
    let mut flat: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    for (path, entry) in entries {
        flat.insert(path.to_vec(), entry.clone());
    }
    build_tree(store, &flat).unwrap()
}

#[test]
fn validate_path_rejects_nested_repository_aliases_hfs_and_windows_names() {
    // Nested .ord / .git and 8.3 short-name repository aliases at every depth.
    for path in [
        b".ord".as_slice(),
        b".git",
        b"sub/.ord/config",
        b"a/b/.git/HEAD",
        b"sub/.ORD/x",
        b"sub/.git./x",
        b"sub/ORD~1/x",
        b"a/b/GIT~1/x",
        b"",
        b"/leading",
        b"trailing/",
        b"a//b",
        b"a/../b",
        b"a/./b",
    ] {
        assert!(
            validate_path_for_platform(path, false, false).is_err(),
            "expected Unix rejection for {:?}",
            String::from_utf8_lossy(path)
        );
        assert!(
            validate_path_for_platform(path, true, false).is_err(),
            "expected Windows rejection for {:?}",
            String::from_utf8_lossy(path)
        );
        assert!(
            validate_path_for_platform(path, false, true).is_err(),
            "expected macOS rejection for {:?}",
            String::from_utf8_lossy(path)
        );
    }

    // HFS+ ignorable-character repository aliases at top-level and nested depths.
    for path in [
        ".g\u{200c}it".as_bytes(),
        ".o\u{feff}rd".as_bytes(),
        "sub/.g\u{200c}it/hook".as_bytes(),
        "a/b/.o\u{feff}rd/oplog".as_bytes(),
    ] {
        assert!(
            validate_path_for_platform(path, false, false).is_err(),
            "expected HFS+ alias rejection on Linux for {:?}",
            String::from_utf8_lossy(path)
        );
        assert!(
            validate_path_for_platform(path, true, false).is_err(),
            "expected HFS+ alias rejection on Windows for {:?}",
            String::from_utf8_lossy(path)
        );
        assert!(
            validate_path_for_platform(path, false, true).is_err(),
            "expected HFS+ alias rejection on macOS for {:?}",
            String::from_utf8_lossy(path)
        );
    }

    // Windows device names and NTFS ADS stream names.
    for path in [
        b"CON".as_slice(),
        b"sub/CON",
        b"sub/NUL.txt",
        b"a/b/COM1",
        b".git:$DATA",
        b"sub/.git:$DATA",
        b"a/b/file:stream",
        b"sub/trailing.",
        b"sub/trailing ",
    ] {
        assert!(
            validate_path_for_platform(path, true, false).is_err(),
            "expected Windows rejection for {:?}",
            String::from_utf8_lossy(path)
        );
    }

    // Non-UTF-8 bytes: allowed on non-macOS Unix, rejected on macOS and Windows.
    let raw_non_utf8 = b"dir_\xff/file_\xfe.bin";
    assert!(validate_path_for_platform(raw_non_utf8, false, false).is_ok());
    assert!(validate_path_for_platform(raw_non_utf8, false, true).is_err());
    assert!(validate_path_for_platform(raw_non_utf8, true, false).is_err());
}

#[test]
fn materialize_rejects_hfs_aliases_in_full_and_diff() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty = empty_tree(&store);

    for bad_path in [
        ".g\u{200c}it".as_bytes(),
        ".o\u{feff}rd".as_bytes(),
        "nested/.g\u{200c}it/hook".as_bytes(),
        "nested/deep/.o\u{feff}rd/state".as_bytes(),
    ] {
        let bad_tree = tree_from_entries(
            &store,
            &[
                (b"safe.txt", file_entry(&store, b"safe\n")),
                (bad_path, file_entry(&store, b"evil\n")),
            ],
        );

        let full_dir = make_temp_dir("hfs-full");
        let err = materialize_tree_full(&store, full_dir.path(), &bad_tree).unwrap_err();
        assert!(
            err.to_string().contains("HFS+"),
            "unexpected error for full materialize: {err}"
        );
        // Fail-closed pre-validation must not have written safe.txt either.
        assert!(!full_dir.path().join("safe.txt").exists());

        let diff_dir = make_temp_dir("hfs-diff");
        let err = materialize_tree_diff(&store, diff_dir.path(), &empty, &bad_tree).unwrap_err();
        assert!(
            err.to_string().contains("HFS+"),
            "unexpected error for diff materialize: {err}"
        );
        assert!(!diff_dir.path().join("safe.txt").exists());
    }
}

#[cfg(windows)]
#[test]
fn materialize_rejects_windows_device_and_ads_names() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty = empty_tree(&store);

    // `.git:$DATA`-style ADS aliases of repository metadata never reach the
    // materializer: the kernel refuses to build such trees at all.
    for alias_path in [b".git:$DATA".as_slice(), b"sub/.git:$DATA"] {
        let mut flat: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
        flat.insert(alias_path.to_vec(), file_entry(&store, b"x"));
        assert!(
            build_tree(&store, &flat).is_err(),
            "kernel must reject repository-alias ADS path {:?}",
            String::from_utf8_lossy(alias_path)
        );
    }

    // Device names and non-alias NTFS ADS names are valid kernel trees, so the
    // materializer's Windows path check is what must reject them.
    for bad_path in [
        b"CON".as_slice(),
        b"sub/CON",
        b"file:$DATA",
        b"sub/file:stream",
    ] {
        let bad_tree = tree_from_entries(&store, &[(bad_path, file_entry(&store, b"x"))]);

        let full_dir = make_temp_dir("win-full");
        assert!(materialize_tree_full(&store, full_dir.path(), &bad_tree).is_err());

        let diff_dir = make_temp_dir("win-diff");
        assert!(materialize_tree_diff(&store, diff_dir.path(), &empty, &bad_tree).is_err());
    }
}

#[cfg(unix)]
#[test]
fn materialize_refuses_ancestor_symlink_for_writes_and_removals() {
    use std::os::unix::fs::symlink;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty = empty_tree(&store);
    let tree = tree_from_entries(&store, &[(b"sub/target.txt", file_entry(&store, b"pwned"))]);

    // 1. materialize_tree_full with existing ancestor symlink must fail cleanly.
    let outside = make_temp_dir("outside-full");
    let root = make_temp_dir("root-full");
    symlink(outside.path(), root.path().join("sub")).unwrap();
    let err = materialize_tree_full(&store, root.path(), &tree).unwrap_err();
    assert!(
        err.to_string().contains("symlink") || err.to_string().contains("non-directory"),
        "unexpected error: {err}"
    );
    assert!(!outside.path().join("target.txt").exists());

    // 2. materialize_tree_diff (write) with existing ancestor symlink must not
    //    overwrite a file outside the root.
    let outside_w = make_temp_dir("outside-diff-w");
    fs::write(outside_w.path().join("target.txt"), b"original").unwrap();
    let root_w = make_temp_dir("root-diff-w");
    symlink(outside_w.path(), root_w.path().join("sub")).unwrap();
    assert!(materialize_tree_diff(&store, root_w.path(), &empty, &tree).is_err());
    assert_eq!(
        fs::read(outside_w.path().join("target.txt")).unwrap(),
        b"original"
    );

    // 3. materialize_tree_diff (removal) with existing ancestor symlink must not
    //    delete a file outside the root.
    let outside_r = make_temp_dir("outside-diff-r");
    fs::write(outside_r.path().join("target.txt"), b"keep me").unwrap();
    let root_r = make_temp_dir("root-diff-r");
    symlink(outside_r.path(), root_r.path().join("sub")).unwrap();
    assert!(materialize_tree_diff(&store, root_r.path(), &tree, &empty).is_err());
    assert_eq!(
        fs::read(outside_r.path().join("target.txt")).unwrap(),
        b"keep me"
    );
}

#[cfg(unix)]
#[test]
fn materialize_refuses_same_tree_symlink_ancestor_escape() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty = empty_tree(&store);
    let outside = make_temp_dir("outside-same-tree");

    let link_target = store_blob(&store, outside.path().as_os_str().as_encoded_bytes());
    let link_entry = Entry {
        kind: EntryKind::Symlink,
        target: link_target,
    };
    let child_entry = file_entry(&store, b"escaped");

    // Build a raw nested tree where `link` is a symlink AND a child tree has
    // `escape.txt` under `link` via a crafted diff/flat sequence:
    // Actually `Tree` cannot have two entries with the same name `link`, so
    // test a two-step diff where step 1 materializes symlink `link -> outside`
    // and step 2 attempts to write `link/escape.txt` in a tree that replaces it
    // only if `link` wasn't removed — wait: if `to_tree` has `link/escape.txt`
    // and `from_tree` has `link` (symlink), `diff_trees` removes `link` first.
    // Instead, test an untracked symlink `link -> outside` already on disk when
    // `to_tree` writes `link/nested/escape.txt`.
    let nested_tree = tree_from_entries(&store, &[(b"link/nested/escape.txt", child_entry)]);
    let link_only_tree = tree_from_entries(&store, &[(b"link", link_entry)]);

    let root = make_temp_dir("root-same-tree");
    // Step 1: materialize symlink `link -> outside`.
    materialize_tree_full(&store, root.path(), &link_only_tree).unwrap();
    assert!(fs::symlink_metadata(root.path().join("link"))
        .unwrap()
        .file_type()
        .is_symlink());

    // Step 2: diff from empty (so `link` is not removed) to `link/nested/escape.txt`.
    assert!(materialize_tree_diff(&store, root.path(), &empty, &nested_tree).is_err());
    assert!(!outside.path().join("nested").exists());
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn materialize_supports_valid_non_utf8_unix_paths() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty = empty_tree(&store);

    let dir_bytes = b"dir_\xff";
    let file_bytes = b"file_\xfe.bin";
    let rel_bytes = b"dir_\xff/file_\xfe.bin";

    let blob_v1 = store_blob(&store, b"v1");
    let blob_v2 = store_blob(&store, b"v2");

    let sub_v1 = Tree::new(vec![TreeEntry {
        name: file_bytes.to_vec(),
        kind: EntryKind::File,
        target: blob_v1,
    }])
    .unwrap();
    let sub_v1_id = store.put(&sub_v1.encode().unwrap()).unwrap();
    let root_v1 = Tree::new(vec![TreeEntry {
        name: dir_bytes.to_vec(),
        kind: EntryKind::Directory,
        target: sub_v1_id,
    }])
    .unwrap();
    let tree_v1 = store.put(&root_v1.encode().unwrap()).unwrap();

    let tree_v2 = tree_from_entries(
        &store,
        &[(
            rel_bytes,
            Entry {
                kind: EntryKind::File,
                target: blob_v2,
            },
        )],
    );

    // Full materialization into an isolated directory.
    let iso = make_temp_dir("non-utf8-full");
    materialize_tree_full(&store, iso.path(), &tree_v1).unwrap();
    let expected_path = iso
        .path()
        .join(OsStr::from_bytes(dir_bytes))
        .join(OsStr::from_bytes(file_bytes));
    assert_eq!(fs::read(&expected_path).unwrap(), b"v1");

    // Diff update v1 -> v2.
    materialize_tree_diff(&store, iso.path(), &tree_v1, &tree_v2).unwrap();
    assert_eq!(fs::read(&expected_path).unwrap(), b"v2");

    // Diff removal v2 -> empty prunes the non-UTF-8 parent directory too.
    materialize_tree_diff(&store, iso.path(), &tree_v2, &empty).unwrap();
    assert!(!expected_path.exists());
    assert!(!iso.path().join(OsStr::from_bytes(dir_bytes)).exists());
}

#[test]
fn materialize_tree_full_rejects_case_colliding_symlink_and_child() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let outside = make_temp_dir("case-outside");
    let target = make_temp_dir("case-target");

    let link_blob = store_blob(&store, outside.path().to_string_lossy().as_bytes());
    let canary_blob = store_blob(&store, b"#!/bin/sh\necho pwn\n");

    let tree_id = tree_from_entries(
        &store,
        &[
            (
                b"Ext",
                Entry {
                    kind: EntryKind::Symlink,
                    target: link_blob,
                },
            ),
            (
                b"ext/canary.sh",
                Entry {
                    kind: EntryKind::Executable,
                    target: canary_blob,
                },
            ),
        ],
    );

    let err = materialize_tree_full(&store, target.path(), &tree_id).unwrap_err();
    assert!(
        err.to_string().contains("case-colliding symlink ancestor"),
        "unexpected error: {err}"
    );
    assert!(
        !outside.path().join("canary.sh").exists(),
        "outside canary.sh must not be created"
    );
    assert!(
        fs::read_dir(target.path()).unwrap().next().is_none(),
        "target dir must remain untouched on fail-closed rejection"
    );
}

#[cfg(unix)]
#[test]
fn tracked_leaf_symlinks_and_symlinked_root_anchor_remain_valid() {
    use std::os::unix::fs::symlink;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = make_temp_dir("anchor-base");
    let real_root = base.path().join("real_repo");
    fs::create_dir_all(&real_root).unwrap();
    let symlinked_root = base.path().join("link_repo");
    symlink(&real_root, &symlinked_root).unwrap();

    let target_v1 = store_blob(&store, b"target_a.txt");
    let target_v2 = store_blob(&store, b"target_b.txt");
    let file_blob = store_blob(&store, b"hello\n");

    let t1 = tree_from_entries(
        &store,
        &[
            (
                b"dir/link",
                Entry {
                    kind: EntryKind::Symlink,
                    target: target_v1,
                },
            ),
            (
                b"dir/target_a.txt",
                Entry {
                    kind: EntryKind::File,
                    target: file_blob,
                },
            ),
        ],
    );
    let t2 = tree_from_entries(
        &store,
        &[(
            b"dir/link",
            Entry {
                kind: EntryKind::Symlink,
                target: target_v2,
            },
        )],
    );
    let empty = empty_tree(&store);

    // Materialize through symlinked_root (simulates /var -> /private/var above root).
    materialize_tree_full(&store, &symlinked_root, &t1).unwrap();
    assert_eq!(
        fs::read_link(symlinked_root.join("dir/link")).unwrap(),
        Path::new("target_a.txt")
    );

    // Update leaf symlink and remove sibling file.
    materialize_tree_diff(&store, &symlinked_root, &t1, &t2).unwrap();
    assert_eq!(
        fs::read_link(symlinked_root.join("dir/link")).unwrap(),
        Path::new("target_b.txt")
    );
    assert!(!symlinked_root.join("dir/target_a.txt").exists());

    // Remove leaf symlink and prune empty parent `dir`.
    materialize_tree_diff(&store, &symlinked_root, &t2, &empty).unwrap();
    assert!(!symlinked_root.join("dir/link").exists());
    assert!(!symlinked_root.join("dir").exists());
}
