use std::cell::RefCell;

use super::tests::{put_tree, CountingStore};
use super::*;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::TreeEntry;
use pqvcs_kernel::store::MemoryStore;

struct WriteCountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: RefCell<Vec<ObjectId>>,
    puts: RefCell<Vec<ObjectId>>,
}

impl<'a> WriteCountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: RefCell::new(Vec::new()),
            puts: RefCell::new(Vec::new()),
        }
    }

    fn get_count(&self) -> usize {
        self.gets.borrow().len()
    }

    fn put_count(&self) -> usize {
        self.puts.borrow().len()
    }
}

impl ObjectStore for WriteCountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        let id = self.inner.put(encoded)?;
        self.puts.borrow_mut().push(id.clone());
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.gets.borrow_mut().push(id.clone());
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn build_shared_dag(
    store: &MemoryStore,
    leaf_id: ObjectId,
    levels: usize,
    name_prefix: &[u8],
) -> ObjectId {
    let mut cur = leaf_id;
    for _ in 0..levels {
        let mut left = name_prefix.to_vec();
        left.push(b'a');
        let mut right = name_prefix.to_vec();
        right.push(b'b');
        cur = put_tree(
            store,
            vec![
                TreeEntry {
                    name: left,
                    kind: EntryKind::Directory,
                    target: cur.clone(),
                },
                TreeEntry {
                    name: right,
                    kind: EntryKind::Directory,
                    target: cur,
                },
            ],
        );
    }
    cur
}

fn assert_budget_err(res: Result<ObjectId, CliError>, expected_field: &str, label: &str) {
    assert!(
        matches!(
            res,
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue { field }
            ))) if field == expected_field
        ),
        "{label}: expected {expected_field:?} error, got {res:?}"
    );
}

#[test]
fn splice_and_splice_into_enforce_max_entries_without_writing_over_budget_root() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf = put_tree(
        &store,
        vec![TreeEntry {
            name: b"x".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }],
    );
    // 3 * 2^18 - 2 = 786,430 entries (<= MAX_ENTRIES). Mounting twice exceeds 1,000,000.
    let half = build_shared_dag(&store, leaf, 18, b"");
    let base_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"left".to_vec(),
            kind: EntryKind::Directory,
            target: half.clone(),
        }],
    );
    let patches = vec![(
        b"right".to_vec(),
        TreePatch::Set(Entry {
            kind: EntryKind::Directory,
            target: half,
        }),
    )];

    // Test TreeCache::splice: must fail and write zero over-budget root trees.
    let splice_store = WriteCountingStore::new(&store);
    let mut cache = TreeCache::new(&splice_store);
    assert_budget_err(
        cache.splice(&base_root, &patches),
        "working-copy tree entry limit",
        "splice MAX_ENTRIES",
    );
    assert_eq!(
        splice_store.put_count(),
        0,
        "splice must not persist an over-budget root Tree"
    );
    // DAG-bomb memoization: only base_root + 19 unique DAG trees = 20 reads.
    assert!(
        splice_store.get_count() <= 21,
        "expected O(unique trees) reads, got {}",
        splice_store.get_count()
    );

    // Test TreeCache::splice_into: must fail and write zero objects to write_store.
    let write_store = WriteCountingStore::new(&store);
    assert_budget_err(
        cache.splice_into(&write_store, &base_root, &patches),
        "working-copy tree entry limit",
        "splice_into MAX_ENTRIES",
    );
    assert_eq!(
        write_store.put_count(),
        0,
        "splice_into must not persist an over-budget root Tree"
    );
}

#[test]
fn splice_and_splice_into_enforce_max_depth_at_nested_prefix() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_root = put_tree(&store, Vec::new());
    let mut chain = put_tree(
        &store,
        vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }],
    );
    // max_depth = MAX_DEPTH - 2: fits at depth 1 ("d1"), exceeds MAX_DEPTH at depth 2 ("x/y").
    for _ in 0..(MAX_DEPTH - 2) {
        chain = put_tree(
            &store,
            vec![TreeEntry {
                name: b"d".to_vec(),
                kind: EntryKind::Directory,
                target: chain,
            }],
        );
    }

    let mut cache = TreeCache::new(&store);
    let ok_root = cache
        .splice(
            &empty_root,
            &[(
                b"d1".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::Directory,
                    target: chain.clone(),
                }),
            )],
        )
        .unwrap();
    assert!(cache.stats.get(&ok_root).is_some());

    let deep_patch = vec![(
        b"x/y".to_vec(),
        TreePatch::Set(Entry {
            kind: EntryKind::Directory,
            target: chain,
        }),
    )];
    let write_store = WriteCountingStore::new(&store);
    assert_budget_err(
        cache.splice_into(&write_store, &empty_root, &deep_patch),
        "working-copy tree depth limit",
        "splice_into MAX_DEPTH",
    );
    assert_eq!(
        write_store.put_count(),
        0,
        "splice_into must not persist any tree when depth limit is exceeded"
    );

    let splice_store = WriteCountingStore::new(&store);
    let mut fresh_cache = TreeCache::new(&splice_store);
    assert_budget_err(
        fresh_cache.splice(&empty_root, &deep_patch),
        "working-copy tree depth limit",
        "splice MAX_DEPTH",
    );
    assert_eq!(
        splice_store.put_count(),
        0,
        "splice must not persist any tree when depth limit is exceeded"
    );
}

#[test]
fn splice_and_splice_into_enforce_max_path_bytes_under_long_prefix() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_root = put_tree(&store, Vec::new());
    let leaf = put_tree(
        &store,
        vec![TreeEntry {
            name: b"f".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }],
    );
    // 3 * 2^16 - 2 = 196,606 entries: fits at root, exceeds 128 MiB under ~800-byte prefix.
    let wide = build_shared_dag(&store, leaf, 16, b"");

    let mut long_prefix = Vec::new();
    for ch in *b"pqrs" {
        if !long_prefix.is_empty() {
            long_prefix.push(b'/');
        }
        long_prefix.extend(std::iter::repeat_n(ch, 200));
    }
    let patch = vec![(
        long_prefix,
        TreePatch::Set(Entry {
            kind: EntryKind::Directory,
            target: wide.clone(),
        }),
    )];

    let splice_store = WriteCountingStore::new(&store);
    let mut cache = TreeCache::new(&splice_store);
    // First mount at root succeeds and caches `wide` stats.
    cache
        .splice(
            &empty_root,
            &[(
                b"w".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::Directory,
                    target: wide,
                }),
            )],
        )
        .unwrap();
    let puts_before = splice_store.put_count();
    assert_budget_err(
        cache.splice(&empty_root, &patch),
        "working-copy tree path byte limit",
        "splice MAX_PATH_BYTES",
    );
    assert_eq!(
        splice_store.put_count(),
        puts_before,
        "splice must not persist over-budget trees on path byte overflow"
    );

    let write_store = WriteCountingStore::new(&store);
    assert_budget_err(
        cache.splice_into(&write_store, &empty_root, &patch),
        "working-copy tree path byte limit",
        "splice_into MAX_PATH_BYTES",
    );
    assert_eq!(
        write_store.put_count(),
        0,
        "splice_into must not persist over-budget trees on path byte overflow"
    );
}

#[test]
fn splice_validates_root_override_and_noop_branches() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = put_tree(&store, Vec::new());
    // 2^21 - 2 > 1,000,000 entries.
    let bomb_root = build_shared_dag(&store, empty_tree.clone(), 20, b"");

    let mut cache = TreeCache::new(&store);
    // BaseTree::Override at root (path == b"") must reject over-budget replacement.
    let err = cache.splice(
        &empty_tree,
        &[(
            Vec::new(),
            TreePatch::Set(Entry {
                kind: EntryKind::Directory,
                target: bomb_root.clone(),
            }),
        )],
    );
    assert_budget_err(
        err,
        "working-copy tree entry limit",
        "BaseTree::Override root",
    );

    // No-op branch (updates.is_empty()) on an over-budget base_root must also reject.
    let err = cache.splice(&bomb_root, &[(b"missing.txt".to_vec(), TreePatch::Remove)]);
    assert_budget_err(err, "working-copy tree entry limit", "no-op splice");
}

#[test]
fn splice_preserves_opaque_non_tree_directory_lenient_semantics() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        store
            .put(
                &Blob {
                    content: tag.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };
    let opaque_blob = blob(b"opaque-dir");
    let file_v1 = blob(b"v1");
    let file_v2 = blob(b"v2");
    let root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: file_v1,
            },
            TreeEntry {
                name: b"opaque_dir".to_vec(),
                kind: EntryKind::Directory,
                target: opaque_blob.clone(),
            },
        ],
    );

    let mut cache = TreeCache::new(&store);
    let spliced = cache
        .splice(
            &root,
            &[(
                b"a.txt".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::File,
                    target: file_v2.clone(),
                }),
            )],
        )
        .unwrap();

    assert!(
        matches!(cache.stats.get(&opaque_blob), Some(None)),
        "opaque non-tree Directory target must be cached as None"
    );
    let expected = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: file_v2,
            },
            TreeEntry {
                name: b"opaque_dir".to_vec(),
                kind: EntryKind::Directory,
                target: opaque_blob,
            },
        ],
    );
    assert_eq!(spliced, expected);
}

#[test]
fn warm_splice_and_cached_trees_handoff_read_zero_unchanged_siblings() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mk_entry = |tag: &[u8]| Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
    };
    let mut base_map = BTreeMap::new();
    for dir in 0..10 {
        for f in 0..5 {
            let p = format!("dir_{dir:02}/sub/f_{f:02}.txt").into_bytes();
            base_map.insert(p.clone(), mk_entry(&p));
        }
    }
    let base_root = build_tree(&store, &base_map).unwrap();

    // First splice populates stats for unchanged siblings and newly written ancestors.
    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let spliced1 = cache
        .splice(
            &base_root,
            &[(
                b"dir_00/sub/f_00.txt".to_vec(),
                TreePatch::Set(mk_entry(b"edit-1")),
            )],
        )
        .unwrap();
    let reads_after_first = counting.read_ids().len();
    assert!(reads_after_first > 0);

    // Second splice on the same TreeCache reads zero unchanged sibling subtrees.
    let spliced2 = cache
        .splice(
            &spliced1,
            &[(
                b"dir_00/sub/f_01.txt".to_vec(),
                TreePatch::Set(mk_entry(b"edit-2")),
            )],
        )
        .unwrap();
    assert_eq!(
        counting.read_ids().len(),
        reads_after_first,
        "second splice on warm TreeCache should perform zero extra reads"
    );

    // CachedTrees handoff to a new TreeCache also performs zero extra reads.
    let handed_off = cache.into_cached_trees_inner();
    let handoff_counting = CountingStore::new(&store);
    let mut handoff_cache = TreeCache::from_cached_trees(&handoff_counting, handed_off);
    let spliced3 = handoff_cache
        .splice(
            &spliced2,
            &[(
                b"dir_00/sub/f_02.txt".to_vec(),
                TreePatch::Set(mk_entry(b"edit-3")),
            )],
        )
        .unwrap();
    assert_eq!(
        handoff_counting.read_ids().len(),
        0,
        "splice via CachedTrees handoff should perform zero extra reads for cached trees & stats"
    );

    let mut expected_map = base_map;
    expected_map.insert(b"dir_00/sub/f_00.txt".to_vec(), mk_entry(b"edit-1"));
    expected_map.insert(b"dir_00/sub/f_01.txt".to_vec(), mk_entry(b"edit-2"));
    expected_map.insert(b"dir_00/sub/f_02.txt".to_vec(), mk_entry(b"edit-3"));
    assert_eq!(spliced3, build_tree(&store, &expected_map).unwrap());
}
