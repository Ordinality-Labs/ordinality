use super::*;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::TreeEntry;
use pqvcs_kernel::store::MemoryStore;

#[test]
fn flatten_counts_reused_subtree_at_each_path() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf = Tree::new(vec![TreeEntry {
        name: b"leaf".to_vec(),
        kind: EntryKind::File,
        target: pqvcs_kernel::hash::ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
    }])
    .unwrap();
    let child = store.put(&leaf.encode().unwrap()).unwrap();
    let root = Tree::new(
        [b"a", b"b", b"c"]
            .into_iter()
            .map(|name| TreeEntry {
                name: name.to_vec(),
                kind: EntryKind::Directory,
                target: child.clone(),
            })
            .collect(),
    )
    .unwrap();
    let mut budget = TreeBudget {
        entries: 5,
        ..TreeBudget::default()
    };
    let mut flat = BTreeMap::new();
    assert!(matches!(
        flatten_at(
            &store,
            &root,
            b"",
            Some(&mut flat),
            None,
            EmptyDirs::Omit,
            &mut budget
        ),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }
        )))
    ));
    assert_eq!(flat.len(), 2);
}

#[test]
fn tree_budget_rejects_excessive_depth_and_path_bytes() {
    let tree = Tree::new(Vec::new()).unwrap();
    let mut budget = TreeBudget::default();
    assert!(budget.enter(&tree, &b"a/".repeat(MAX_DEPTH)).is_err());
    let tree = Tree::new(vec![TreeEntry {
        name: b"leaf".to_vec(),
        kind: EntryKind::File,
        target: pqvcs_kernel::hash::ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
    }])
    .unwrap();
    budget.path_bytes = 5;
    assert!(budget.enter(&tree, b"ab").is_err());
}

#[test]
fn tree_budget_enter_raw_enforces_depth_entries_and_path_bytes() {
    let mut budget = TreeBudget::default();
    assert!(matches!(
        budget.enter_raw(MAX_DEPTH, 0, []),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));

    let mut budget = TreeBudget {
        entries: 2,
        ..TreeBudget::default()
    };
    assert!(matches!(
        budget.enter_raw(0, 0, [1, 1, 1]),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }
        )))
    ));

    let mut budget = TreeBudget {
        path_bytes: 5,
        ..TreeBudget::default()
    };
    // prefix_len=2 ("ab") -> sep_prefix_len=3 ("ab/") + name_len=3 = 6 > 5
    assert!(matches!(
        budget.enter_raw(1, 2, [3]),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree path byte limit",
            }
        )))
    ));
}

#[test]
fn build_tree_round_trips_through_flatten() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut expected = BTreeMap::new();
    expected.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"a"),
        },
    );
    expected.insert(
        b"dir/nested/b.txt".to_vec(),
        Entry {
            kind: EntryKind::Executable,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"b"),
        },
    );
    expected.insert(
        b"dir/c.txt".to_vec(),
        Entry {
            kind: EntryKind::Symlink,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"c"),
        },
    );

    let root_id = build_tree(&store, &expected).unwrap();
    let root = Tree::decode(&store.get(&root_id).unwrap()).unwrap();
    let mut actual = BTreeMap::new();
    flatten(&store, &root, &mut actual, None, EmptyDirs::Omit).unwrap();
    assert_eq!(actual, expected);

    let empty_id = build_tree(&store, &BTreeMap::new()).unwrap();
    let empty = Tree::decode(&store.get(&empty_id).unwrap()).unwrap();
    assert!(empty.entries().is_empty());
}

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: std::cell::RefCell<Vec<ObjectId>>,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn read_ids(&self) -> Vec<ObjectId> {
        self.gets.borrow().clone()
    }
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

fn oracle_diff(
    store: &dyn ObjectStore,
    old_root: &ObjectId,
    new_root: &ObjectId,
) -> BTreeMap<Vec<u8>, TreeDiffEntry> {
    let old_tree = Tree::decode(&store.get(old_root).unwrap()).unwrap();
    let new_tree = Tree::decode(&store.get(new_root).unwrap()).unwrap();
    let mut old_flat = BTreeMap::new();
    let mut new_flat = BTreeMap::new();
    flatten(store, &old_tree, &mut old_flat, None, EmptyDirs::Keep).unwrap();
    flatten(store, &new_tree, &mut new_flat, None, EmptyDirs::Keep).unwrap();
    let all_paths: BTreeSet<Vec<u8>> = old_flat.keys().chain(new_flat.keys()).cloned().collect();
    let mut out = BTreeMap::new();
    for path in all_paths {
        let old = old_flat.get(&path).cloned();
        let new = new_flat.get(&path).cloned();
        if old != new {
            out.insert(path, TreeDiffEntry { old, new });
        }
    }
    out
}

fn put_tree(store: &MemoryStore, entries: Vec<TreeEntry>) -> ObjectId {
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

#[test]
fn diff_trees_matches_flatten_oracle_across_entry_kinds_and_shapes() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };

    let empty_dir = put_tree(&store, Vec::new());
    let non_tree_blob = blob(b"not a tree");

    let sub_old_dir = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"edit.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"v1"),
            },
            TreeEntry {
                name: b"removed.txt".to_vec(),
                kind: EntryKind::Executable,
                target: blob(b"rm"),
            },
            TreeEntry {
                name: b"same.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"same"),
            },
        ],
    );
    let sub_new_dir = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"added.txt".to_vec(),
                kind: EntryKind::Symlink,
                target: blob(b"sym"),
            },
            TreeEntry {
                name: b"edit.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"v2"),
            },
            TreeEntry {
                name: b"same.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"same"),
            },
        ],
    );

    let dir_to_file_old = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"child.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"child"),
            },
            TreeEntry {
                name: b"empty_child".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
        ],
    );
    let file_to_dir_new = put_tree(
        &store,
        vec![TreeEntry {
            name: b"nested.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"nested"),
        }],
    );
    let empty_to_nonempty_new = put_tree(
        &store,
        vec![TreeEntry {
            name: b"now_here.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"now"),
        }],
    );
    let unchanged_dir = put_tree(
        &store,
        vec![TreeEntry {
            name: b"untouched.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"untouched"),
        }],
    );

    let old_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"conflict_path".to_vec(),
                kind: EntryKind::Conflict,
                target: blob(b"conflict-v1"),
            },
            TreeEntry {
                name: b"dir_edit".to_vec(),
                kind: EntryKind::Directory,
                target: sub_old_dir,
            },
            TreeEntry {
                name: b"dir_to_file".to_vec(),
                kind: EntryKind::Directory,
                target: dir_to_file_old,
            },
            TreeEntry {
                name: b"empty_stays".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
            TreeEntry {
                name: b"empty_to_nonempty".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
            TreeEntry {
                name: b"file_to_dir".to_vec(),
                kind: EntryKind::File,
                target: blob(b"was-file"),
            },
            TreeEntry {
                name: b"non_tree_dir".to_vec(),
                kind: EntryKind::Directory,
                target: non_tree_blob.clone(),
            },
            TreeEntry {
                name: b"submod".to_vec(),
                kind: EntryKind::Submodule,
                target: blob(b"submod-v1"),
            },
            TreeEntry {
                name: b"unchanged".to_vec(),
                kind: EntryKind::Directory,
                target: unchanged_dir.clone(),
            },
        ],
    );

    let new_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"conflict_path".to_vec(),
                kind: EntryKind::File,
                target: blob(b"resolved"),
            },
            TreeEntry {
                name: b"dir_edit".to_vec(),
                kind: EntryKind::Directory,
                target: sub_new_dir,
            },
            TreeEntry {
                name: b"dir_to_file".to_vec(),
                kind: EntryKind::File,
                target: blob(b"now-file"),
            },
            TreeEntry {
                name: b"empty_added".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
            TreeEntry {
                name: b"empty_stays".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
            TreeEntry {
                name: b"empty_to_nonempty".to_vec(),
                kind: EntryKind::Directory,
                target: empty_to_nonempty_new,
            },
            TreeEntry {
                name: b"file_to_dir".to_vec(),
                kind: EntryKind::Directory,
                target: file_to_dir_new,
            },
            TreeEntry {
                name: b"non_tree_dir".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir,
            },
            TreeEntry {
                name: b"submod".to_vec(),
                kind: EntryKind::Submodule,
                target: blob(b"submod-v2"),
            },
            TreeEntry {
                name: b"unchanged".to_vec(),
                kind: EntryKind::Directory,
                target: unchanged_dir.clone(),
            },
        ],
    );

    let expected = oracle_diff(&store, &old_root, &new_root);

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let actual = cache.diff_trees(&old_root, &new_root).unwrap();
    assert_eq!(actual, expected);
    assert!(
        !counting.read_ids().contains(&unchanged_dir),
        "unchanged sibling directory must not be read from the object store"
    );

    // Verify diff_paths_into matches the exact key set.
    let mut paths = BTreeSet::new();
    cache
        .diff_paths_into(&old_root, &new_root, &mut paths)
        .unwrap();
    let expected_paths: BTreeSet<Vec<u8>> = expected.keys().cloned().collect();
    assert_eq!(paths, expected_paths);

    // Verify flat_entry_at and has_descendant match flatten(..., EmptyDirs::Keep).
    let mut old_flat = BTreeMap::new();
    flatten(
        &store,
        &Tree::decode(&store.get(&old_root).unwrap()).unwrap(),
        &mut old_flat,
        None,
        EmptyDirs::Keep,
    )
    .unwrap();
    for probe in [
        b"conflict_path".as_slice(),
        b"dir_edit",
        b"dir_edit/edit.txt",
        b"dir_to_file",
        b"dir_to_file/empty_child",
        b"empty_stays",
        b"non_tree_dir",
        b"non_tree_dir/child",
        b"submod",
        b"missing",
    ] {
        assert_eq!(
            cache.flat_entry_at(&old_root, probe).unwrap(),
            old_flat.get(probe).cloned(),
            "flat_entry_at mismatch for {:?}",
            String::from_utf8_lossy(probe)
        );
        let prefix = [probe, b"/"].concat();
        let expected_has_desc = old_flat.keys().any(|k| k.starts_with(&prefix));
        assert_eq!(
            cache.has_descendant(&old_root, probe).unwrap(),
            expected_has_desc,
            "has_descendant mismatch for {:?}",
            String::from_utf8_lossy(probe)
        );
    }

    // Verify has_descendant_not_in prunes and accurately detects full vs partial exclusion.
    let all_dir_to_file: BTreeSet<Vec<u8>> = [
        b"dir_to_file/child.txt".to_vec(),
        b"dir_to_file/empty_child".to_vec(),
    ]
    .into_iter()
    .collect();
    assert!(!cache
        .has_descendant_not_in(&old_root, b"dir_to_file", &all_dir_to_file)
        .unwrap());
    let partial_dir_to_file: BTreeSet<Vec<u8>> =
        [b"dir_to_file/child.txt".to_vec()].into_iter().collect();
    assert!(cache
        .has_descendant_not_in(&old_root, b"dir_to_file", &partial_dir_to_file)
        .unwrap());
}

#[test]
fn diff_trees_enforces_depth_limit() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut deep_id = put_tree(
        &store,
        vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }],
    );
    for _ in 0..MAX_DEPTH {
        deep_id = put_tree(
            &store,
            vec![TreeEntry {
                name: b"d".to_vec(),
                kind: EntryKind::Directory,
                target: deep_id,
            }],
        );
    }
    let empty_root = put_tree(&store, Vec::new());
    let mut cache = TreeCache::new(&store);
    assert!(matches!(
        cache.diff_trees(&empty_root, &deep_id),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
}

#[test]
fn diff_trees_omit_matches_flatten_oracle_and_skips_unchanged() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };

    let empty_dir = put_tree(&store, Vec::new());
    let nested_empty = put_tree(
        &store,
        vec![TreeEntry {
            name: b"inner".to_vec(),
            kind: EntryKind::Directory,
            target: empty_dir.clone(),
        }],
    );
    let unchanged_dir = put_tree(
        &store,
        vec![TreeEntry {
            name: b"stay.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"stay"),
        }],
    );
    let changed_old = put_tree(
        &store,
        vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"v1"),
        }],
    );
    let changed_new = put_tree(
        &store,
        vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"v2"),
        }],
    );

    let old_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"changed".to_vec(),
                kind: EntryKind::Directory,
                target: changed_old,
            },
            TreeEntry {
                name: b"empty_only".to_vec(),
                kind: EntryKind::Directory,
                target: nested_empty,
            },
            TreeEntry {
                name: b"unchanged".to_vec(),
                kind: EntryKind::Directory,
                target: unchanged_dir.clone(),
            },
        ],
    );
    let new_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"changed".to_vec(),
                kind: EntryKind::Directory,
                target: changed_new,
            },
            TreeEntry {
                name: b"empty_added".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir,
            },
            TreeEntry {
                name: b"unchanged".to_vec(),
                kind: EntryKind::Directory,
                target: unchanged_dir.clone(),
            },
        ],
    );

    let mut old_flat = BTreeMap::new();
    let mut new_flat = BTreeMap::new();
    flatten(
        &store,
        &Tree::decode(&store.get(&old_root).unwrap()).unwrap(),
        &mut old_flat,
        None,
        EmptyDirs::Omit,
    )
    .unwrap();
    flatten(
        &store,
        &Tree::decode(&store.get(&new_root).unwrap()).unwrap(),
        &mut new_flat,
        None,
        EmptyDirs::Omit,
    )
    .unwrap();
    let all: BTreeSet<Vec<u8>> = old_flat.keys().chain(new_flat.keys()).cloned().collect();
    let mut expected = BTreeMap::new();
    for p in all {
        let old = old_flat.get(&p).cloned();
        let new = new_flat.get(&p).cloned();
        if old != new {
            expected.insert(p, TreeDiffEntry { old, new });
        }
    }

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let actual = cache
        .diff_trees_with(&old_root, &new_root, EmptyDirs::Omit)
        .unwrap();
    assert_eq!(actual, expected);
    assert!(
        !counting.read_ids().contains(&unchanged_dir),
        "unchanged sibling directory must not be read"
    );
}

#[test]
fn inspect_object_reads_each_unique_object_at_most_once() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = store
        .put(
            &pqvcs_kernel::object::Blob {
                content: b"hello".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let tree_id = put_tree(
        &store,
        vec![TreeEntry {
            name: b"f.txt".to_vec(),
            kind: EntryKind::File,
            target: blob_id.clone(),
        }],
    );

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    assert!(matches!(
        cache.inspect_object(&tree_id).unwrap(),
        CachedObject::Tree(_)
    ));
    assert!(matches!(
        cache.inspect_object(&tree_id).unwrap(),
        CachedObject::Tree(_)
    ));
    assert!(matches!(
        cache.inspect_object(&blob_id).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert!(matches!(
        cache.inspect_object(&blob_id).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert_eq!(counting.read_ids().len(), 2);
}

#[test]
fn splice_matches_build_tree_and_only_reads_and_writes_ancestors() {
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
    base_map.insert(b"solo.txt".to_vec(), mk_entry(b"solo"));
    let base_root = build_tree(&store, &base_map).unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let spliced = cache
        .splice(
            &base_root,
            &[(
                b"dir_00/sub/f_00.txt".to_vec(),
                TreePatch::Set(mk_entry(b"new")),
            )],
        )
        .unwrap();

    let mut expected_map = base_map.clone();
    expected_map.insert(b"dir_00/sub/f_00.txt".to_vec(), mk_entry(b"new"));
    assert_eq!(spliced, build_tree(&store, &expected_map).unwrap());
    // Only root, dir_00, and dir_00/sub are read (3 reads).
    assert_eq!(counting.read_ids().len(), 3);

    // Removing a non-existent child beneath an existing file must leave the file intact.
    let untouched = cache
        .splice(
            &base_root,
            &[(b"solo.txt/child".to_vec(), TreePatch::Remove)],
        )
        .unwrap();
    assert_eq!(untouched, base_root);

    // Replacing a file with a nested file removes the ancestor leaf, and removing
    // all files in a directory prunes the empty parent directories.
    let mut complex_map = BTreeMap::new();
    complex_map.insert(b"a".to_vec(), mk_entry(b"file-a"));
    complex_map.insert(b"b/c/d.txt".to_vec(), mk_entry(b"d"));
    let complex_root = build_tree(&store, &complex_map).unwrap();
    let patched = cache
        .splice(
            &complex_root,
            &[
                (
                    b"a/nested.txt".to_vec(),
                    TreePatch::Set(mk_entry(b"nested")),
                ),
                (b"b/c/d.txt".to_vec(), TreePatch::Remove),
            ],
        )
        .unwrap();
    let mut expected_complex = BTreeMap::new();
    expected_complex.insert(b"a/nested.txt".to_vec(), mk_entry(b"nested"));
    assert_eq!(patched, build_tree(&store, &expected_complex).unwrap());
}
