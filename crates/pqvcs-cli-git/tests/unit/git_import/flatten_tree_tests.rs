use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};

use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::{validate_ord_tree_budget_cached, TreeCache};
use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::import::import_tree::flatten_tree_cached;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::{DecodeError, KernelError};

#[test]
fn flatten_tree_cached_exceeds_lru_capacity_and_reads_each_unique_tree_once() {
    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: RefCell<Vec<ObjectId>>,
    }
    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let dir_count: usize = 4_200;
    let mut root_entries = Vec::with_capacity(dir_count);
    for i in 0..dir_count {
        let leaf_id = ObjectId::of_encoded(HashAlgorithm::Sha384, format!("leaf-{i}").as_bytes());
        let sub_id = store
            .put(
                &Tree::new(vec![TreeEntry {
                    name: b"file.txt".to_vec(),
                    kind: EntryKind::File,
                    target: leaf_id,
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        root_entries.push(TreeEntry {
            name: format!("d{i:04}").into_bytes(),
            kind: EntryKind::Directory,
            target: sub_id,
        });
    }
    let root = store
        .put(&Tree::new(root_entries).unwrap().encode().unwrap())
        .unwrap();

    let counting = CountingStore {
        inner: &store,
        gets: RefCell::new(Vec::new()),
    };
    let mut cache = TreeCache::new(&counting);
    let mut out = BTreeMap::new();
    flatten_tree_cached(&mut cache, &root, b"", &mut out).unwrap();

    assert_eq!(out.len(), dir_count.saturating_mul(2));
    assert!(out.contains_key(b"d0000/file.txt".as_slice()));
    assert!(out.contains_key(b"d4199/file.txt".as_slice()));
    let gets = counting.gets.borrow();
    let unique: HashSet<&ObjectId> = gets.iter().collect();
    assert_eq!(
        gets.len(),
        dir_count.saturating_add(1),
        "each of the {dir_count} unique subdirectories plus root must be read at most once"
    );
    assert_eq!(unique.len(), gets.len());
}

#[test]
fn flatten_tree_cached_enforces_tree_budget_and_leaves_out_clean_on_error() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put_tree = |entries: Vec<TreeEntry>| -> ObjectId {
        store
            .put(&Tree::new(entries).unwrap().encode().unwrap())
            .unwrap()
    };
    let leaf_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf");
    let sentinel_entry = Entry {
        kind: EntryKind::File,
        target: leaf_target.clone(),
    };

    // 1. Over-MAX_ENTRIES DAG bomb.
    let mut dag = put_tree(vec![TreeEntry {
        name: b"f".to_vec(),
        kind: EntryKind::File,
        target: leaf_target.clone(),
    }]);
    for _ in 0..20 {
        dag = put_tree(vec![
            TreeEntry {
                name: b"a".to_vec(),
                kind: EntryKind::Directory,
                target: dag.clone(),
            },
            TreeEntry {
                name: b"b".to_vec(),
                kind: EntryKind::Directory,
                target: dag,
            },
        ]);
    }
    let mut out = BTreeMap::new();
    out.insert(b"sentinel".to_vec(), sentinel_entry.clone());
    let err = flatten_tree_cached(&mut TreeCache::new(&store), &dag, b"", &mut out).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }))
        ),
        "unexpected entry-limit error: {err:?}"
    );
    let oracle_err =
        validate_ord_tree_budget_cached(&mut TreeCache::new(&store), &dag, b"").unwrap_err();
    assert_eq!(format!("{err:?}"), format!("{oracle_err:?}"));
    assert_eq!(out.len(), 1);
    assert!(out.contains_key(b"sentinel".as_slice()));

    // 2. Over-MAX_PATH_BYTES DAG while staying under MAX_ENTRIES.
    let mut wide = put_tree(vec![TreeEntry {
        name: vec![b'f'; 200],
        kind: EntryKind::File,
        target: leaf_target.clone(),
    }]);
    for _ in 0..17 {
        wide = put_tree(vec![
            TreeEntry {
                name: vec![b'a'; 200],
                kind: EntryKind::Directory,
                target: wide.clone(),
            },
            TreeEntry {
                name: vec![b'b'; 200],
                kind: EntryKind::Directory,
                target: wide,
            },
        ]);
    }
    let mut out = BTreeMap::new();
    out.insert(b"sentinel".to_vec(), sentinel_entry.clone());
    let err = flatten_tree_cached(&mut TreeCache::new(&store), &wide, b"", &mut out).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree path byte limit",
            }))
        ),
        "unexpected path-byte-limit error: {err:?}"
    );
    let oracle_err =
        validate_ord_tree_budget_cached(&mut TreeCache::new(&store), &wide, b"").unwrap_err();
    assert_eq!(format!("{err:?}"), format!("{oracle_err:?}"));
    assert_eq!(out.len(), 1);
    assert!(out.contains_key(b"sentinel".as_slice()));

    // 3. Over-MAX_DEPTH tree.
    let mut deep = put_tree(vec![TreeEntry {
        name: b"leaf".to_vec(),
        kind: EntryKind::File,
        target: leaf_target,
    }]);
    for _ in 0..256 {
        deep = put_tree(vec![TreeEntry {
            name: b"d".to_vec(),
            kind: EntryKind::Directory,
            target: deep,
        }]);
    }
    let mut out = BTreeMap::new();
    out.insert(b"sentinel".to_vec(), sentinel_entry);
    let err = flatten_tree_cached(&mut TreeCache::new(&store), &deep, b"", &mut out).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }))
        ),
        "unexpected depth-limit error: {err:?}"
    );
    let oracle_err =
        validate_ord_tree_budget_cached(&mut TreeCache::new(&store), &deep, b"").unwrap_err();
    assert_eq!(format!("{err:?}"), format!("{oracle_err:?}"));
    assert_eq!(out.len(), 1);
    assert!(out.contains_key(b"sentinel".as_slice()));
}
