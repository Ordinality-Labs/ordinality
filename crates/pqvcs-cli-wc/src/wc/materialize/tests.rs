use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitLink, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
#[cfg(all(unix, not(target_os = "macos")))]
use pqvcs_kernel::history::TreeEntry;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use super::{
    materialize_tree_diff, materialize_tree_full, validate_path_for_platform, Materializer,
};
use crate::wc::portable::{NameFolding, Normalization};
use crate::wc::state::Entry;
use crate::wc::tree::build_tree;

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

fn submodule_entry(store: &dyn ObjectStore, fill: u8) -> Entry {
    let git_id = GitId::new(ObjectFormat::Sha1, &[fill; 20]).unwrap();
    let target = store
        .put(&GitLink { id: git_id }.encode().unwrap())
        .unwrap();
    Entry {
        kind: EntryKind::Submodule,
        target,
    }
}

fn case_folding() -> NameFolding {
    NameFolding {
        case: true,
        normalization: Normalization::None,
    }
}

fn canonical_folding() -> NameFolding {
    NameFolding {
        case: false,
        normalization: Normalization::Canonical,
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
        let err = materialize_tree_full(&store, full_dir.path(), &bad_tree, NameFolding::default())
            .unwrap_err();
        assert!(
            err.to_string().contains("HFS+"),
            "unexpected error for full materialize: {err}"
        );
        // Fail-closed pre-validation must not have written safe.txt either.
        assert!(!full_dir.path().join("safe.txt").exists());

        let diff_dir = make_temp_dir("hfs-diff");
        let err = materialize_tree_diff(
            &store,
            diff_dir.path(),
            &empty,
            &bad_tree,
            NameFolding::default(),
        )
        .unwrap_err();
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
        assert!(
            materialize_tree_full(&store, full_dir.path(), &bad_tree, NameFolding::default())
                .is_err()
        );

        let diff_dir = make_temp_dir("win-diff");
        assert!(materialize_tree_diff(
            &store,
            diff_dir.path(),
            &empty,
            &bad_tree,
            NameFolding::default(),
        )
        .is_err());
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
    let err =
        materialize_tree_full(&store, root.path(), &tree, NameFolding::default()).unwrap_err();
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
    assert!(
        materialize_tree_diff(&store, root_w.path(), &empty, &tree, NameFolding::default(),)
            .is_err()
    );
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
    assert!(
        materialize_tree_diff(&store, root_r.path(), &tree, &empty, NameFolding::default(),)
            .is_err()
    );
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
    materialize_tree_full(&store, root.path(), &link_only_tree, NameFolding::default()).unwrap();
    assert!(fs::symlink_metadata(root.path().join("link"))
        .unwrap()
        .file_type()
        .is_symlink());

    // Step 2: diff from empty (so `link` is not removed) to `link/nested/escape.txt`.
    assert!(materialize_tree_diff(
        &store,
        root.path(),
        &empty,
        &nested_tree,
        NameFolding::default(),
    )
    .is_err());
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
    materialize_tree_full(&store, iso.path(), &tree_v1, NameFolding::default()).unwrap();
    let expected_path = iso
        .path()
        .join(OsStr::from_bytes(dir_bytes))
        .join(OsStr::from_bytes(file_bytes));
    assert_eq!(fs::read(&expected_path).unwrap(), b"v1");

    // Diff update v1 -> v2.
    materialize_tree_diff(
        &store,
        iso.path(),
        &tree_v1,
        &tree_v2,
        NameFolding::default(),
    )
    .unwrap();
    assert_eq!(fs::read(&expected_path).unwrap(), b"v2");

    // Diff removal v2 -> empty prunes the non-UTF-8 parent directory too.
    materialize_tree_diff(&store, iso.path(), &tree_v2, &empty, NameFolding::default()).unwrap();
    assert!(!expected_path.exists());
    assert!(!iso.path().join(OsStr::from_bytes(dir_bytes)).exists());
}

#[test]
fn materialize_tree_diff_and_full_prefetch_blobs_in_bounded_batches() {
    use std::cell::RefCell;

    struct BatchCountingStore<'a> {
        inner: &'a dyn ObjectStore,
        single_gets: RefCell<Vec<ObjectId>>,
        batch_sizes: RefCell<Vec<usize>>,
    }
    impl ObjectStore for BatchCountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, pqvcs_kernel::KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, pqvcs_kernel::KernelError> {
            self.single_gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, pqvcs_kernel::KernelError> {
            self.inner.contains(id)
        }
        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, pqvcs_kernel::KernelError> {
            self.batch_sizes.borrow_mut().push(ids.len());
            self.inner.get_batch(ids)
        }
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty = empty_tree(&store);
    let mut entries_v1 = Vec::new();
    for i in 0..80 {
        let name = format!("f_{i:03}.txt").into_bytes();
        let content = format!("content-v1-{i:03}");
        entries_v1.push((name, file_entry(&store, content.as_bytes())));
    }
    let refs_v1: Vec<(&[u8], Entry)> = entries_v1
        .iter()
        .map(|(p, e)| (p.as_slice(), e.clone()))
        .collect();
    let tree_v1 = tree_from_entries(&store, &refs_v1);

    // 1. materialize_tree_full should prefetch blobs in bounded 64-entry windows.
    let full_dir = make_temp_dir("batch-full");
    let counting_full = BatchCountingStore {
        inner: &store,
        single_gets: RefCell::new(Vec::new()),
        batch_sizes: RefCell::new(Vec::new()),
    };
    materialize_tree_full(
        &counting_full,
        full_dir.path(),
        &tree_v1,
        NameFolding::default(),
    )
    .unwrap();
    assert_eq!(
        counting_full.batch_sizes.borrow().as_slice(),
        &[64, 16],
        "materialize_tree_full should batch blob fetches in windows of 64"
    );
    // Only the root tree object itself is fetched via single get(); zero per-blob gets.
    assert_eq!(
        counting_full.single_gets.borrow().len(),
        1,
        "expected only root tree get(), not per-blob get() calls"
    );
    assert_eq!(
        fs::read(full_dir.path().join("f_079.txt")).unwrap(),
        b"content-v1-079"
    );

    // 2. materialize_tree_diff should also prefetch blobs in bounded 64-entry windows.
    let diff_dir = make_temp_dir("batch-diff");
    let counting_diff = BatchCountingStore {
        inner: &store,
        single_gets: RefCell::new(Vec::new()),
        batch_sizes: RefCell::new(Vec::new()),
    };
    materialize_tree_diff(
        &counting_diff,
        diff_dir.path(),
        &empty,
        &tree_v1,
        NameFolding::default(),
    )
    .unwrap();
    assert_eq!(
        counting_diff.batch_sizes.borrow().as_slice(),
        &[64, 16],
        "materialize_tree_diff should batch blob fetches in windows of 64"
    );
    // Only empty + tree_v1 root trees are fetched via single get(); zero per-blob gets.
    assert_eq!(
        counting_diff.single_gets.borrow().len(),
        2,
        "expected only root tree get() calls during diff, not per-blob get() calls"
    );
    assert_eq!(
        fs::read(diff_dir.path().join("f_000.txt")).unwrap(),
        b"content-v1-000"
    );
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

    let err =
        materialize_tree_full(&store, target.path(), &tree_id, NameFolding::default()).unwrap_err();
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

#[test]
fn materialize_diff_preserves_removed_and_replaced_submodules() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty = empty_tree(&store);
    let sub = submodule_entry(&store, 0x11);

    let with_sub = tree_from_entries(
        &store,
        &[
            (b"sub", sub.clone()),
            (b"keep.txt", file_entry(&store, b"v1")),
        ],
    );
    let replaced_by_file = tree_from_entries(
        &store,
        &[
            (b"sub", file_entry(&store, b"not-a-submodule")),
            (b"keep.txt", file_entry(&store, b"v2")),
        ],
    );
    let replaced_by_dir = tree_from_entries(
        &store,
        &[
            (b"sub/child.txt", file_entry(&store, b"should-not-write")),
            (b"keep.txt", file_entry(&store, b"v3")),
        ],
    );

    // 1. Submodule removed (`with_sub` -> `empty`): existing checkout stays untouched.
    let root = make_temp_dir("sub-remove");
    fs::create_dir_all(root.path().join("sub")).unwrap();
    fs::write(root.path().join("sub/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(root.path().join("keep.txt"), b"v1").unwrap();

    materialize_tree_diff(
        &store,
        root.path(),
        &with_sub,
        &empty,
        NameFolding::default(),
    )
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("sub/HEAD")).unwrap(),
        b"ref: refs/heads/main\n"
    );
    assert!(!root.path().join("keep.txt").exists());

    // 2. Submodule replaced by a regular file: checkout stays untouched, other files update.
    fs::write(root.path().join("keep.txt"), b"v1").unwrap();
    materialize_tree_diff(
        &store,
        root.path(),
        &with_sub,
        &replaced_by_file,
        NameFolding::default(),
    )
    .unwrap();
    assert!(root.path().join("sub").is_dir());
    assert_eq!(
        fs::read(root.path().join("sub/HEAD")).unwrap(),
        b"ref: refs/heads/main\n"
    );
    assert_eq!(fs::read(root.path().join("keep.txt")).unwrap(), b"v2");

    // 3. Submodule replaced by a directory: checkout stays untouched and child is not written.
    materialize_tree_diff(
        &store,
        root.path(),
        &with_sub,
        &replaced_by_dir,
        NameFolding::default(),
    )
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("sub/HEAD")).unwrap(),
        b"ref: refs/heads/main\n"
    );
    assert!(!root.path().join("sub/child.txt").exists());
    assert_eq!(fs::read(root.path().join("keep.txt")).unwrap(), b"v3");

    // 4. Directory replaced by a submodule: existing directory contents stay untouched.
    let root_rev = make_temp_dir("dir-to-sub");
    fs::create_dir_all(root_rev.path().join("sub")).unwrap();
    fs::write(root_rev.path().join("sub/child.txt"), b"preserve-me").unwrap();
    materialize_tree_diff(
        &store,
        root_rev.path(),
        &replaced_by_dir,
        &with_sub,
        NameFolding::default(),
    )
    .unwrap();
    assert_eq!(
        fs::read(root_rev.path().join("sub/child.txt")).unwrap(),
        b"preserve-me"
    );

    // 5. Directory containing a nested submodule replaced by a regular file:
    //    nested submodule checkout must not be recursively deleted.
    let nested_sub_tree = tree_from_entries(
        &store,
        &[
            (b"parent/sub", sub),
            (b"parent/other.txt", file_entry(&store, b"remove-me")),
        ],
    );
    let parent_as_file = tree_from_entries(&store, &[(b"parent", file_entry(&store, b"file"))]);
    let root_nested = make_temp_dir("nested-sub");
    fs::create_dir_all(root_nested.path().join("parent/sub")).unwrap();
    fs::write(root_nested.path().join("parent/sub/file.txt"), b"precious").unwrap();
    fs::write(root_nested.path().join("parent/other.txt"), b"remove-me").unwrap();

    materialize_tree_diff(
        &store,
        root_nested.path(),
        &nested_sub_tree,
        &parent_as_file,
        NameFolding::default(),
    )
    .unwrap();
    assert!(!root_nested.path().join("parent/other.txt").exists());
    assert_eq!(
        fs::read(root_nested.path().join("parent/sub/file.txt")).unwrap(),
        b"precious"
    );
}

#[test]
fn materialize_full_and_diff_handle_case_and_normalization_clashes() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    // Case clash: `A.txt` (0x41) beats `a.txt` (0x61) in byte order.
    let both_case = tree_from_entries(
        &store,
        &[
            (b"A.txt", file_entry(&store, b"upper")),
            (b"a.txt", file_entry(&store, b"lower")),
        ],
    );
    let only_lower = tree_from_entries(&store, &[(b"a.txt", file_entry(&store, b"lower"))]);
    let only_upper = tree_from_entries(&store, &[(b"A.txt", file_entry(&store, b"upper"))]);

    // Full materialization with case folding writes only the winner `A.txt`.
    let root = make_temp_dir("case-clash");
    materialize_tree_full(&store, root.path(), &both_case, case_folding()).unwrap();
    let names: Vec<String> = fs::read_dir(root.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["A.txt"]);
    assert_eq!(fs::read(root.path().join("A.txt")).unwrap(), b"upper");

    // Deleting the loser (`both_case` -> `only_upper`) keeps the winner intact.
    materialize_tree_diff(&store, root.path(), &both_case, &only_upper, case_folding()).unwrap();
    assert_eq!(fs::read(root.path().join("A.txt")).unwrap(), b"upper");

    // Deleting the winner (`both_case` -> `only_lower`) removes `A.txt` and
    // promotes the surviving loser `a.txt` to winner!
    materialize_tree_diff(&store, root.path(), &both_case, &only_lower, case_folding()).unwrap();
    let names_after_promo: Vec<String> = fs::read_dir(root.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names_after_promo, vec!["a.txt"]);
    assert_eq!(fs::read(root.path().join("a.txt")).unwrap(), b"lower");

    // Re-adding `A.txt` (`only_lower` -> `both_case`) demotes `a.txt` to loser,
    // removes it, and materializes `A.txt`.
    materialize_tree_diff(&store, root.path(), &only_lower, &both_case, case_folding()).unwrap();
    let names_after_demo: Vec<String> = fs::read_dir(root.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names_after_demo, vec!["A.txt"]);
    assert_eq!(fs::read(root.path().join("A.txt")).unwrap(), b"upper");

    // Directory-level loser-to-winner promotion: `Dir/x.txt` beats `dir/y.txt`.
    let both_dirs = tree_from_entries(
        &store,
        &[
            (b"Dir/x.txt", file_entry(&store, b"from-Dir")),
            (b"dir/y.txt", file_entry(&store, b"from-dir")),
        ],
    );
    let only_lower_dir =
        tree_from_entries(&store, &[(b"dir/y.txt", file_entry(&store, b"from-dir"))]);
    let dir_root = make_temp_dir("dir-clash-promo");
    materialize_tree_full(&store, dir_root.path(), &both_dirs, case_folding()).unwrap();
    assert_eq!(
        fs::read(dir_root.path().join("Dir/x.txt")).unwrap(),
        b"from-Dir"
    );
    assert!(!dir_root.path().join("dir/y.txt").exists());

    materialize_tree_diff(
        &store,
        dir_root.path(),
        &both_dirs,
        &only_lower_dir,
        case_folding(),
    )
    .unwrap();
    assert!(!dir_root.path().join("Dir/x.txt").exists());
    assert_eq!(
        fs::read(dir_root.path().join("dir/y.txt")).unwrap(),
        b"from-dir"
    );

    // Unicode canonical normalization clash: NFD `cafe\u{301}.txt` (0x65) beats
    // NFC `caf\u{e9}.txt` (0xc3) in byte order.
    let nfd = "cafe\u{301}.txt".as_bytes();
    let nfc = "caf\u{e9}.txt".as_bytes();
    let both_norm = tree_from_entries(
        &store,
        &[
            (nfd, file_entry(&store, b"nfd")),
            (nfc, file_entry(&store, b"nfc")),
        ],
    );
    let only_nfc = tree_from_entries(&store, &[(nfc, file_entry(&store, b"nfc"))]);
    let norm_root = make_temp_dir("norm-clash");
    materialize_tree_full(&store, norm_root.path(), &both_norm, canonical_folding()).unwrap();
    let norm_names: Vec<String> = fs::read_dir(norm_root.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(norm_names, vec!["cafe\u{301}.txt"]);

    materialize_tree_diff(
        &store,
        norm_root.path(),
        &both_norm,
        &only_nfc,
        canonical_folding(),
    )
    .unwrap();
    let norm_names_after: Vec<String> = fs::read_dir(norm_root.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(norm_names_after, vec!["caf\u{e9}.txt"]);
    assert_eq!(
        fs::read(norm_root.path().join("caf\u{e9}.txt")).unwrap(),
        b"nfc"
    );
}

#[test]
fn materialize_removal_verifies_exact_on_disk_spelling_when_folding() {
    let root = make_temp_dir("exact-spelling");
    fs::create_dir_all(root.path().join("Sub")).unwrap();
    fs::write(root.path().join("README.txt"), b"keep-upper").unwrap();
    fs::write(root.path().join("Sub/File.txt"), b"keep-nested").unwrap();
    fs::write(root.path().join("caf\u{e9}.txt"), b"keep-nfc").unwrap();

    let mut mat = Materializer::new(root.path(), case_folding()).unwrap();
    // Different-case spelling must report absent and must not unlink README.txt.
    assert!(!mat.exact_spelling_exists(b"readme.txt").unwrap());
    assert!(mat.exact_spelling_exists(b"README.txt").unwrap());
    mat.remove_removed_path(b"readme.txt").unwrap();
    assert_eq!(
        fs::read(root.path().join("README.txt")).unwrap(),
        b"keep-upper"
    );

    // Different-case ancestor or leaf must not unlink Sub/File.txt.
    assert!(!mat.exact_spelling_exists(b"sub/File.txt").unwrap());
    assert!(!mat.exact_spelling_exists(b"Sub/file.txt").unwrap());
    mat.remove_removed_path(b"sub/File.txt").unwrap();
    mat.remove_removed_path(b"Sub/file.txt").unwrap();
    assert_eq!(
        fs::read(root.path().join("Sub/File.txt")).unwrap(),
        b"keep-nested"
    );

    // Exact spelling does unlink and prune.
    mat.remove_removed_path(b"Sub/File.txt").unwrap();
    assert!(!root.path().join("Sub").exists());

    // Normalization folding: NFD removal must not unlink NFC file on disk.
    let mut norm_mat = Materializer::new(root.path(), canonical_folding()).unwrap();
    assert!(!norm_mat
        .exact_spelling_exists("cafe\u{301}.txt".as_bytes())
        .unwrap());
    norm_mat
        .remove_removed_path("cafe\u{301}.txt".as_bytes())
        .unwrap();
    assert_eq!(
        fs::read(root.path().join("caf\u{e9}.txt")).unwrap(),
        b"keep-nfc"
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
    materialize_tree_full(&store, &symlinked_root, &t1, NameFolding::default()).unwrap();
    assert_eq!(
        fs::read_link(symlinked_root.join("dir/link")).unwrap(),
        Path::new("target_a.txt")
    );

    // Update leaf symlink and remove sibling file.
    materialize_tree_diff(&store, &symlinked_root, &t1, &t2, NameFolding::default()).unwrap();
    assert_eq!(
        fs::read_link(symlinked_root.join("dir/link")).unwrap(),
        Path::new("target_b.txt")
    );
    assert!(!symlinked_root.join("dir/target_a.txt").exists());

    // Remove leaf symlink and prune empty parent `dir`.
    materialize_tree_diff(&store, &symlinked_root, &t2, &empty, NameFolding::default()).unwrap();
    assert!(!symlinked_root.join("dir/link").exists());
    assert!(!symlinked_root.join("dir").exists());
}

#[cfg(unix)]
#[test]
fn materialize_unix_dir_cache_evicts_folded_aliases_on_removal_and_prune() {
    let root = make_temp_dir("unix-folded-cache");
    fs::create_dir_all(root.path().join("Dir/nested")).unwrap();
    fs::create_dir_all(root.path().join("dir/nested")).unwrap();

    // 1. remove_path_if_exists on a directory evicts folded aliases in DirFdCache.
    let mut mat = Materializer::new(root.path(), case_folding()).unwrap();
    let _ = mat.dir_cache.resolve(root.path(), b"Dir/nested").unwrap();
    let _ = mat.dir_cache.resolve(root.path(), b"dir/nested").unwrap();
    assert!(mat.dir_cache.contains(b"Dir"));
    assert!(mat.dir_cache.contains(b"dir"));
    assert!(mat.dir_cache.contains(b"dir/nested"));

    mat.remove_path_if_exists(b"Dir").unwrap();
    assert!(!mat.dir_cache.contains(b"Dir"));
    assert!(!mat.dir_cache.contains(b"dir"));
    assert!(!mat.dir_cache.contains(b"dir/nested"));

    // 2. prune_empty_parents evicts folded aliases in DirFdCache as well.
    fs::create_dir_all(root.path().join("Prune")).unwrap();
    fs::create_dir_all(root.path().join("prune")).unwrap();
    let _ = mat.dir_cache.resolve(root.path(), b"Prune").unwrap();
    let _ = mat.dir_cache.resolve(root.path(), b"prune").unwrap();
    assert!(mat.dir_cache.contains(b"Prune"));
    assert!(mat.dir_cache.contains(b"prune"));

    mat.prune_empty_parents(b"Prune/leaf.txt").unwrap();
    assert!(!mat.dir_cache.contains(b"Prune"));
    assert!(!mat.dir_cache.contains(b"prune"));
}

mod alias_and_preflight_tests;
mod folded_submodule_tests;
mod folding_and_perms_tests;
#[cfg(not(unix))]
mod non_unix_cache_tests;
