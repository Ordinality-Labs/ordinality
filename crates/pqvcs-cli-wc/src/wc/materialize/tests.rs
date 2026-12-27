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

struct RawObjectStore {
    alg: HashAlgorithm,
    objects: std::cell::RefCell<std::collections::HashMap<ObjectId, Vec<u8>>>,
}

impl RawObjectStore {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            alg,
            objects: std::cell::RefCell::new(std::collections::HashMap::new()),
        }
    }
}

impl ObjectStore for RawObjectStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, pqvcs_kernel::KernelError> {
        let id = ObjectId::of_encoded(self.alg, encoded);
        self.objects
            .borrow_mut()
            .entry(id.clone())
            .or_insert_with(|| encoded.to_vec());
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, pqvcs_kernel::KernelError> {
        self.objects
            .borrow()
            .get(id)
            .cloned()
            .ok_or_else(|| pqvcs_kernel::KernelError::NotFound(id.clone()))
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, pqvcs_kernel::KernelError> {
        Ok(self.objects.borrow().contains_key(id))
    }
}

fn raw_tree_with_path(store: &dyn ObjectStore, path: &[u8], entry: Entry) -> ObjectId {
    use pqvcs_kernel::encoding::{DomainTag, Encoder};

    let mut current_kind = entry.kind;
    let mut current_target = entry.target;
    for comp in path.split(|&b| b == b'/').rev() {
        let mut e = Encoder::new(DomainTag::TREE);
        e.list(
            &[(comp, current_kind, current_target)],
            |e, (name, kind, target)| {
                e.bytes(name);
                e.u64(kind.code());
                target.encode_into(e);
            },
        );
        let bytes = e.finish().unwrap();
        current_target = store.put(&bytes).unwrap();
        current_kind = EntryKind::Directory;
    }
    current_target
}

#[test]
fn materialize_rejects_raw_repository_alias_ads_trees() {
    let store = RawObjectStore::new(HashAlgorithm::Sha384);
    let empty = empty_tree(&store);

    let root_bad = raw_tree_with_path(&store, b".git:$DATA", file_entry(&store, b"x"));
    let full_dir = make_temp_dir("raw-ads-full");
    assert!(materialize_tree_full(&store, full_dir.path(), &root_bad).is_err());

    let diff_dir = make_temp_dir("raw-ads-diff");
    assert!(materialize_tree_diff(&store, diff_dir.path(), &empty, &root_bad).is_err());

    assert!(validate_path_for_platform(b".git:$DATA", true, false).is_err());
    assert!(validate_path_for_platform(b"sub/.git:$DATA", true, false).is_err());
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
        b"file:stream",
        b"sub/file:$DATA",
        b"sub/file:stream",
    ] {
        let bad_tree = tree_from_entries(&store, &[(bad_path, file_entry(&store, b"x"))]);

        let full_dir = make_temp_dir("win-full");
        assert!(materialize_tree_full(&store, full_dir.path(), &bad_tree).is_err());

        let diff_dir = make_temp_dir("win-diff");
        assert!(materialize_tree_diff(&store, diff_dir.path(), &empty, &bad_tree).is_err());
    }

    // Repository-alias ADS names are rejected by kernel Tree::new / Tree::decode;
    // verify raw root trees with `.git:$DATA` are still rejected without panicking.
    let raw_store = RawObjectStore::new(HashAlgorithm::Sha384);
    let raw_empty = empty_tree(&raw_store);
    let raw_bad = raw_tree_with_path(&raw_store, b".git:$DATA", file_entry(&raw_store, b"x"));

    let full_dir = make_temp_dir("win-raw-full");
    assert!(materialize_tree_full(&raw_store, full_dir.path(), &raw_bad).is_err());

    let diff_dir = make_temp_dir("win-raw-diff");
    assert!(materialize_tree_diff(&raw_store, diff_dir.path(), &raw_empty, &raw_bad).is_err());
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
