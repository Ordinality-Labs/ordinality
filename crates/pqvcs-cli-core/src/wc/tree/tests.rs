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
    puts: std::cell::RefCell<Vec<ObjectId>>,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: std::cell::RefCell::new(Vec::new()),
            puts: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn read_ids(&self) -> Vec<ObjectId> {
        self.gets.borrow().clone()
    }

    fn put_ids(&self) -> Vec<ObjectId> {
        self.puts.borrow().clone()
    }
}

impl ObjectStore for CountingStore<'_> {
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

fn collect_tree_structure(
    store: &dyn ObjectStore,
    root_id: &ObjectId,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, ObjectId>,
) {
    out.insert(prefix.to_vec(), root_id.clone());
    let tree = Tree::decode(&store.get(root_id).unwrap()).unwrap();
    for entry in tree.entries() {
        if entry.kind == EntryKind::Directory
            && Tree::decode(&store.get(&entry.target).unwrap()).is_ok()
        {
            let child_prefix = join(prefix, &entry.name);
            collect_tree_structure(store, &entry.target, &child_prefix, out);
        }
    }
}

#[test]
fn patch_tree_matches_build_tree_across_all_mutation_shapes() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let empty_dir = put_tree(&store, Vec::new());
    let non_tree_blob = blob(b"opaque-non-tree");

    let mut old_flat = BTreeMap::new();
    old_flat.insert(
        b"a".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"file-a"),
        },
    );
    old_flat.insert(
        b"a-foo".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"a-foo-v1"),
        },
    );
    old_flat.insert(
        b"dir_to_file/c1.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"c1"),
        },
    );
    old_flat.insert(
        b"dir_to_file/nested/c2.txt".to_vec(),
        Entry {
            kind: EntryKind::Executable,
            target: blob(b"c2"),
        },
    );
    old_flat.insert(
        b"empty_keep".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: empty_dir.clone(),
        },
    );
    old_flat.insert(
        b"opaque_dir".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: non_tree_blob.clone(),
        },
    );
    old_flat.insert(
        b"prune/deep/only.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"only"),
        },
    );
    old_flat.insert(
        b"keep_parent/empty_child".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: empty_dir.clone(),
        },
    );
    old_flat.insert(
        b"keep_parent/gone.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"gone"),
        },
    );
    old_flat.insert(
        b"submod".to_vec(),
        Entry {
            kind: EntryKind::Submodule,
            target: blob(b"submod-v1"),
        },
    );
    old_flat.insert(
        b"conflict".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: blob(b"conflict-v1"),
        },
    );
    old_flat.insert(
        b"unchanged/x/y.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"stay"),
        },
    );

    let old_root = build_tree(&store, &old_flat).unwrap();

    let mut new_flat = old_flat.clone();
    // File-to-directory swap with intervening "a-foo" in ASCII byte order.
    new_flat.remove(b"a".as_slice());
    new_flat.insert(
        b"a/b.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"a-b"),
        },
    );
    new_flat.insert(
        b"a-foo".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"a-foo-v2"),
        },
    );
    // Directory-to-file swap.
    new_flat.remove(b"dir_to_file/c1.txt".as_slice());
    new_flat.remove(b"dir_to_file/nested/c2.txt".as_slice());
    new_flat.insert(
        b"dir_to_file".to_vec(),
        Entry {
            kind: EntryKind::Symlink,
            target: blob(b"now-symlink"),
        },
    );
    // Nested delete that empties "prune/deep" and "prune".
    new_flat.remove(b"prune/deep/only.txt".as_slice());
    // Delete file next to opaque empty dir: parent stays because empty_child remains.
    new_flat.remove(b"keep_parent/gone.txt".as_slice());
    // Add new opaque empty directory, update submodule and conflict.
    new_flat.insert(
        b"new_empty".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: empty_dir,
        },
    );
    new_flat.insert(
        b"submod".to_vec(),
        Entry {
            kind: EntryKind::Submodule,
            target: blob(b"submod-v2"),
        },
    );
    new_flat.insert(
        b"conflict".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"resolved"),
        },
    );

    let mut delta = BTreeMap::new();
    for (k, v) in &old_flat {
        match new_flat.get(k) {
            None => {
                delta.insert(k.clone(), None);
            }
            Some(nv) if nv != v => {
                delta.insert(k.clone(), Some(nv.clone()));
            }
            _ => {}
        }
    }
    for (k, nv) in &new_flat {
        if !old_flat.contains_key(k) {
            delta.insert(k.clone(), Some(nv.clone()));
        }
    }

    let expected_root = build_tree(&store, &new_flat).unwrap();
    let mut cache = TreeCache::new(&store);
    let patched_root = cache.patch_tree(&store, &old_root, &delta).unwrap();
    assert_eq!(patched_root, expected_root);

    let mut expected_structure = BTreeMap::new();
    let mut patched_structure = BTreeMap::new();
    collect_tree_structure(&store, &expected_root, b"", &mut expected_structure);
    collect_tree_structure(&store, &patched_root, b"", &mut patched_structure);
    assert_eq!(patched_structure, expected_structure);

    // Deleting every remaining entry yields the canonical empty root tree.
    let delete_all: BTreeMap<Vec<u8>, Option<Entry>> =
        new_flat.keys().map(|k| (k.clone(), None)).collect();
    let empty_patched = cache
        .patch_tree(&store, &patched_root, &delete_all)
        .unwrap();
    let empty_built = build_tree(&store, &BTreeMap::new()).unwrap();
    assert_eq!(empty_patched, empty_built);
}

#[test]
fn patch_tree_single_file_writes_only_ancestor_trees() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let mut flat = BTreeMap::new();
    for d1 in 0..5u8 {
        for d2 in 0..4u8 {
            for f in 0..3u8 {
                let path = format!("d{d1}/s{d2}/f{f}.txt").into_bytes();
                flat.insert(
                    path,
                    Entry {
                        kind: EntryKind::File,
                        target: blob(&[d1, d2, f]),
                    },
                );
            }
        }
    }
    let old_root = build_tree(&store, &flat).unwrap();
    let target_path = b"d2/s1/f0.txt".to_vec();
    let updated = Entry {
        kind: EntryKind::File,
        target: blob(b"edited"),
    };
    flat.insert(target_path.clone(), updated.clone());
    let expected_root = build_tree(&store, &flat).unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let mut delta = BTreeMap::new();
    delta.insert(target_path, Some(updated));
    let patched_root = cache.patch_tree(&counting, &old_root, &delta).unwrap();
    assert_eq!(patched_root, expected_root);
    // Only root + d2 + d2/s1 = 3 trees should be encoded and stored.
    assert_eq!(
        counting.put_ids().len(),
        3,
        "expected only 3 ancestor tree puts, got {}",
        counting.put_ids().len()
    );
}

#[test]
fn patch_tree_and_validate_cached_enforce_dag_budgets_identically() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf");
    let empty_root = put_tree(&store, Vec::new());

    // 1. DAG exceeding MAX_ENTRIES (binary doubling 2^20 > 1_000_000).
    let mut cur = put_tree(
        &store,
        vec![TreeEntry {
            name: b"x".to_vec(),
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    for _ in 0..20 {
        cur = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: cur.clone(),
                },
                TreeEntry {
                    name: b"b".to_vec(),
                    kind: EntryKind::Directory,
                    target: cur,
                },
            ],
        );
    }
    let mut delta = BTreeMap::new();
    delta.insert(
        b"dag".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: cur.clone(),
        }),
    );
    let mut cache = TreeCache::new(&store);
    let patch_err = cache.patch_tree(&store, &empty_root, &delta).unwrap_err();
    let val_cached_err =
        validate_ord_tree_budget_cached(&mut TreeCache::new(&store), &cur, b"").unwrap_err();
    let cur_tree = Tree::decode(&store.get(&cur).unwrap()).unwrap();
    let validate_err = validate(&store, &cur_tree).unwrap_err();
    for err in [patch_err, val_cached_err, validate_err] {
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }))
            ),
            "unexpected error: {err:?}"
        );
    }

    // 2. DAG exceeding MAX_PATH_BYTES while staying under MAX_ENTRIES.
    // 512-byte directory names doubled 18 times -> ~262k entries, > 128 MiB path bytes.
    let long_a = vec![b'a'; 200];
    let long_b = vec![b'b'; 200];
    let mut wide = put_tree(
        &store,
        vec![TreeEntry {
            name: vec![b'f'; 200],
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    for _ in 0..17 {
        wide = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: long_a.clone(),
                    kind: EntryKind::Directory,
                    target: wide.clone(),
                },
                TreeEntry {
                    name: long_b.clone(),
                    kind: EntryKind::Directory,
                    target: wide,
                },
            ],
        );
    }
    let mut wide_delta = BTreeMap::new();
    wide_delta.insert(
        b"wide".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: wide.clone(),
        }),
    );
    let patch_path_err = TreeCache::new(&store)
        .patch_tree(&store, &empty_root, &wide_delta)
        .unwrap_err();
    let val_path_err =
        validate_ord_tree_budget_cached(&mut TreeCache::new(&store), &wide, b"").unwrap_err();
    for err in [patch_path_err, val_path_err] {
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                    field: "working-copy tree path byte limit",
                }))
            ),
            "unexpected error: {err:?}"
        );
    }

    // 3. Tree exceeding MAX_DEPTH.
    let mut deep_path = Vec::new();
    for i in 0..MAX_DEPTH {
        if i > 0 {
            deep_path.push(b'/');
        }
        deep_path.push(b'd');
    }
    deep_path.extend_from_slice(b"/leaf");
    let mut deep_delta = BTreeMap::new();
    deep_delta.insert(
        deep_path,
        Some(Entry {
            kind: EntryKind::File,
            target: leaf_target,
        }),
    );
    let deep_err = TreeCache::new(&store)
        .patch_tree(&store, &empty_root, &deep_delta)
        .unwrap_err();
    assert!(matches!(
        deep_err,
        CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
            field: "working-copy tree depth limit",
        }))
    ));

    // 4. validate_ord_tree_budget_cached reads each unique Tree in a valid DAG once.
    let leaf_tree = put_tree(
        &store,
        vec![TreeEntry {
            name: b"file".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"f"),
        }],
    );
    let shared_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"d1".to_vec(),
                kind: EntryKind::Directory,
                target: leaf_tree.clone(),
            },
            TreeEntry {
                name: b"d2".to_vec(),
                kind: EntryKind::Directory,
                target: leaf_tree.clone(),
            },
        ],
    );
    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    validate_ord_tree_budget_cached(&mut cache, &shared_root, b"").unwrap();
    let reads = counting.read_ids();
    assert_eq!(reads.len(), 2);
    assert!(reads.contains(&shared_root));
    assert!(reads.contains(&leaf_tree));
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

#[test]
fn build_tree_enforces_tree_budget_depth_limit() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut deep_path = Vec::new();
    for i in 0..MAX_DEPTH {
        if i > 0 {
            deep_path.push(b'/');
        }
        deep_path.push(b'a');
    }
    deep_path.extend_from_slice(b"/leaf.txt");

    let mut entries = BTreeMap::new();
    entries.insert(
        deep_path,
        Entry {
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        },
    );
    let err = build_tree(&store, &entries).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }))
        ),
        "expected depth limit error, got {err:?}"
    );
}

#[test]
fn diff_from_empty_with_omit_matches_flatten_omit() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_dir = put_tree(&store, Vec::new());
    let sub_dir = put_tree(
        &store,
        vec![TreeEntry {
            name: b"nested.txt".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"nested"),
        }],
    );
    let root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"a"),
            },
            TreeEntry {
                name: b"empty_dir".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir,
            },
            TreeEntry {
                name: b"sub".to_vec(),
                kind: EntryKind::Directory,
                target: sub_dir,
            },
        ],
    );

    let mut expected_flat = BTreeMap::new();
    flatten(
        &store,
        &Tree::decode(&store.get(&root).unwrap()).unwrap(),
        &mut expected_flat,
        None,
        EmptyDirs::Omit,
    )
    .unwrap();
    let expected: BTreeMap<Vec<u8>, TreeDiffEntry> = expected_flat
        .into_iter()
        .map(|(path, entry)| {
            (
                path,
                TreeDiffEntry {
                    old: None,
                    new: Some(entry),
                },
            )
        })
        .collect();

    let mut cache = TreeCache::new(&store);
    let actual = cache.diff_from_empty_with(&root, EmptyDirs::Omit).unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn tree_cache_with_max_entries_evicts_least_recently_used() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let t1 = put_tree(
        &store,
        vec![TreeEntry {
            name: b"one.txt".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"one"),
        }],
    );
    let t2 = put_tree(
        &store,
        vec![TreeEntry {
            name: b"two.txt".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"two"),
        }],
    );
    let t3 = put_tree(
        &store,
        vec![TreeEntry {
            name: b"three.txt".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"three"),
        }],
    );

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::with_max_entries(&counting, 2);

    cache.load(&t1).unwrap();
    cache.load(&t2).unwrap();
    assert_eq!(cache.trees.len(), 2);
    assert_eq!(counting.read_ids().len(), 2);

    // Touch t1 so t2 becomes least recently used.
    cache.load(&t1).unwrap();
    assert_eq!(counting.read_ids().len(), 2);

    // Loading t3 must evict t2 while keeping t1 cached.
    cache.load(&t3).unwrap();
    assert_eq!(cache.trees.len(), 2);
    assert_eq!(counting.read_ids().len(), 3);

    // t1 is still a cache hit; t2 requires a fresh store read.
    cache.load(&t1).unwrap();
    assert_eq!(counting.read_ids().len(), 3);
    cache.load(&t2).unwrap();
    assert_eq!(counting.read_ids().len(), 4);
    assert_eq!(cache.trees.len(), 2);
}

#[test]
fn inspect_object_caches_blobs_within_budget_and_skips_oversized_or_manifest() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::object::Blob;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let b1 = store
        .put(
            &Blob {
                content: b"12345678".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let b2 = store
        .put(
            &Blob {
                content: b"abcdefgh".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let b_over_budget = store
        .put(
            &Blob {
                content: b"overflow".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let b_over_single = store
        .put(
            &Blob {
                content: b"twelve-bytes".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let manifest_id = store_file(
        &store,
        HashAlgorithm::Sha384,
        &vec![b'x'; 1_200_000],
        &ChunkerParams::default(),
    )
    .unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::with_blob_budget(&counting, 16, 10);

    // Inspect b1 twice: read once from store, cached in blobs (8 bytes).
    assert!(matches!(
        cache.inspect_object(&b1).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert!(matches!(
        cache.inspect_object(&b1).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert_eq!(cache.blob_bytes(), 8);
    assert_eq!(cache.get_blob(&b1).as_deref(), Some(b"12345678".as_slice()));

    // Inspect b2: fits remaining 8 bytes (total 16 == budget).
    assert!(matches!(
        cache.inspect_object(&b2).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert_eq!(cache.blob_bytes(), 16);

    // Inspect b_over_budget and b_over_single: skipped without exceeding budget.
    assert!(matches!(
        cache.inspect_object(&b_over_budget).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert!(matches!(
        cache.inspect_object(&b_over_single).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert!(cache.get_blob(&b_over_budget).is_none());
    assert!(cache.get_blob(&b_over_single).is_none());
    assert_eq!(cache.blob_bytes(), 16);
    assert_eq!(cache.peak_blob_bytes(), 16);

    // FileManifest is inspected as FileManifest and never cached in blobs.
    assert!(matches!(
        cache.inspect_object(&manifest_id).unwrap(),
        CachedObject::Other(Some(ObjectKind::FileManifest))
    ));
    assert!(cache.get_blob(&manifest_id).is_none());

    // Exactly one store.get per unique object inspected.
    assert_eq!(counting.read_ids().len(), 5);

    // take_blob removes entry and releases bytes; retain_blobs prunes the rest.
    assert_eq!(
        cache.take_blob(&b1).as_deref(),
        Some(b"12345678".as_slice())
    );
    assert!(cache.get_blob(&b1).is_none());
    assert_eq!(cache.blob_bytes(), 8);
    cache.retain_blobs(|_| false);
    assert_eq!(cache.blob_bytes(), 0);
}

#[test]
fn has_conflict_matches_unmemoized_oracle_for_clean_conflicted_nested_and_opaque_dirs() {
    use pqvcs_kernel::object::Blob;

    fn oracle_has_conflict(store: &dyn ObjectStore, root: &ObjectId) -> Result<bool, CliError> {
        fn walk(
            store: &dyn ObjectStore,
            tree: &Tree,
            depth: usize,
            prefix_len: usize,
            budget: &mut TreeBudget,
        ) -> Result<bool, CliError> {
            budget.enter_raw(
                depth,
                prefix_len,
                tree.entries().iter().map(|entry| entry.name.len()),
            )?;
            let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
            let child_depth = depth.saturating_add(1);
            for entry in tree.entries() {
                match entry.kind {
                    EntryKind::Conflict => return Ok(true),
                    EntryKind::Directory => {
                        let bytes = store.get(&entry.target)?;
                        if let Ok(sub) = Tree::decode(&bytes) {
                            if walk(
                                store,
                                &sub,
                                child_depth,
                                sep_prefix_len.saturating_add(entry.name.len()),
                                budget,
                            )? {
                                return Ok(true);
                            }
                        }
                    }
                    EntryKind::File
                    | EntryKind::Executable
                    | EntryKind::Symlink
                    | EntryKind::Submodule => {}
                }
            }
            Ok(false)
        }

        let tree = Tree::decode(&store.get(root)?).map_err(KernelError::from)?;
        let mut budget = TreeBudget::default();
        walk(store, &tree, 0, 0, &mut budget)
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = store
        .put(
            &Blob {
                content: b"opaque-not-a-tree".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let file_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"file");
    let conflict_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"conflict");

    let empty_tree = put_tree(&store, Vec::new());
    let clean_leaf = put_tree(
        &store,
        vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: file_target.clone(),
        }],
    );
    let opaque_dir_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"clean".to_vec(),
                kind: EntryKind::Directory,
                target: clean_leaf.clone(),
            },
            TreeEntry {
                name: b"opaque".to_vec(),
                kind: EntryKind::Directory,
                target: blob_id.clone(),
            },
        ],
    );
    let direct_conflict = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: file_target.clone(),
            },
            TreeEntry {
                name: b"c.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: conflict_target.clone(),
            },
        ],
    );
    let nested_conflict_mid = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"clean".to_vec(),
                kind: EntryKind::Directory,
                target: clean_leaf.clone(),
            },
            TreeEntry {
                name: b"inner".to_vec(),
                kind: EntryKind::Directory,
                target: direct_conflict.clone(),
            },
        ],
    );
    let nested_conflict_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"empty".to_vec(),
                kind: EntryKind::Directory,
                target: empty_tree.clone(),
            },
            TreeEntry {
                name: b"mid".to_vec(),
                kind: EntryKind::Directory,
                target: nested_conflict_mid.clone(),
            },
            TreeEntry {
                name: b"opaque".to_vec(),
                kind: EntryKind::Directory,
                target: blob_id.clone(),
            },
        ],
    );

    let roots = [
        (&empty_tree, false),
        (&clean_leaf, false),
        (&opaque_dir_root, false),
        (&direct_conflict, true),
        (&nested_conflict_mid, true),
        (&nested_conflict_root, true),
    ];

    // Check against oracle on both cold and warm cache passes.
    let mut cache = TreeCache::new(&store);
    for _pass in 0..2 {
        for &(root, expected) in &roots {
            let oracle = oracle_has_conflict(&store, root).unwrap();
            assert_eq!(oracle, expected);
            assert_eq!(cache.has_conflict(root).unwrap(), oracle);
        }
    }

    // Calling has_conflict directly on a non-tree object still returns a decode error.
    assert!(cache.has_conflict(&blob_id).is_err());
}

#[test]
fn has_conflict_memoizes_unchanged_subtrees_across_revisions_without_rewalking() {
    const TOP_DIRS: usize = 16;
    const SUB_DIRS: usize = 8;
    const FILES_PER_SUB: usize = 4;
    const REVISIONS: usize = 20;

    use std::collections::HashSet;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut unique_trees: HashSet<ObjectId> = HashSet::new();
    let mut put_tracked_tree = |entries: Vec<TreeEntry>| -> ObjectId {
        let id = put_tree(&store, entries);
        unique_trees.insert(id.clone());
        id
    };

    let mut sub_entries: Vec<Vec<Vec<TreeEntry>>> = Vec::with_capacity(TOP_DIRS);
    let mut top_entries: Vec<Vec<TreeEntry>> = Vec::with_capacity(TOP_DIRS);
    let mut root_entries: Vec<TreeEntry> = Vec::with_capacity(TOP_DIRS);

    for t in 0..TOP_DIRS {
        let mut t_subs = Vec::with_capacity(SUB_DIRS);
        let mut t_entries = Vec::with_capacity(SUB_DIRS);
        for s in 0..SUB_DIRS {
            let mut files = Vec::with_capacity(FILES_PER_SUB);
            for f in 0..FILES_PER_SUB {
                files.push(TreeEntry {
                    name: format!("f_{f}.txt").into_bytes(),
                    kind: EntryKind::File,
                    target: ObjectId::of_encoded(
                        HashAlgorithm::Sha384,
                        format!("init-{t}-{s}-{f}").as_bytes(),
                    ),
                });
            }
            let sub_id = put_tracked_tree(files.clone());
            t_subs.push(files);
            t_entries.push(TreeEntry {
                name: format!("sub_{s:02}").into_bytes(),
                kind: EntryKind::Directory,
                target: sub_id,
            });
        }
        let top_id = put_tracked_tree(t_entries.clone());
        sub_entries.push(t_subs);
        top_entries.push(t_entries);
        root_entries.push(TreeEntry {
            name: format!("top_{t:02}").into_bytes(),
            kind: EntryKind::Directory,
            target: top_id,
        });
    }

    let mut revision_roots = Vec::with_capacity(REVISIONS + 1);
    revision_roots.push(put_tracked_tree(root_entries.clone()));
    for rev in 0..REVISIONS {
        let t = rev % TOP_DIRS;
        let s = (rev / TOP_DIRS) % SUB_DIRS;
        let f = rev % FILES_PER_SUB;
        sub_entries[t][s][f].target =
            ObjectId::of_encoded(HashAlgorithm::Sha384, format!("rev-{rev}").as_bytes());
        let new_sub = put_tracked_tree(sub_entries[t][s].clone());
        top_entries[t][s].target = new_sub;
        let new_top = put_tracked_tree(top_entries[t].clone());
        root_entries[t].target = new_top;
        revision_roots.push(put_tracked_tree(root_entries.clone()));
    }

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    // Shrink decoded-tree LRU below the tree count so any re-descent into an
    // unchanged subtree would miss `trees` and trigger a CountingStore read.
    cache.trees = BoundedLruMap::new(4);

    for root in &revision_roots {
        assert!(!cache.has_conflict(root).unwrap());
    }
    // Re-checking an already-scanned root is a direct O(1) cache hit with zero reads.
    let reads_after_pass = counting.read_ids().len();
    assert!(!cache.has_conflict(&revision_roots[0]).unwrap());
    assert_eq!(counting.read_ids().len(), reads_after_pass);

    // Every unique tree ObjectId was read at most once across all K revisions.
    let reads = counting.read_ids();
    let unique_reads: HashSet<ObjectId> = reads.iter().cloned().collect();
    assert_eq!(
        reads.len(),
        unique_reads.len(),
        "unchanged subtrees were read more than once: total_reads={}, unique_reads={}",
        reads.len(),
        unique_reads.len()
    );
    assert_eq!(unique_reads.len(), unique_trees.len());

    // Bounded LRU capacity is respected when configured with a small cap.
    let mut bounded = TreeCache::with_max_entries(&store, 8);
    for root in &revision_roots {
        assert!(!bounded.has_conflict(root).unwrap());
        assert!(bounded.conflict_summaries.len() <= 8);
    }
}

#[test]
fn has_conflict_enforces_tree_budget_on_cached_clean_dag_subtrees() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf");

    // 1. Cached clean subtree mounted deep enough to exceed MAX_DEPTH.
    let deep_leaf = put_tree(
        &store,
        vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    let cached_two_level = put_tree(
        &store,
        vec![TreeEntry {
            name: b"inner".to_vec(),
            kind: EntryKind::Directory,
            target: deep_leaf,
        }],
    );
    let mut depth_cache = TreeCache::new(&store);
    // Warm the conflict summary cache for `cached_two_level` (max_depth == 1).
    assert!(!depth_cache.has_conflict(&cached_two_level).unwrap());
    // Wrap `cached_two_level` under MAX_DEPTH - 1 directories so `depth + max_depth == MAX_DEPTH`.
    let mut deep_root = cached_two_level;
    for _ in 0..(MAX_DEPTH - 1) {
        deep_root = put_tree(
            &store,
            vec![TreeEntry {
                name: b"d".to_vec(),
                kind: EntryKind::Directory,
                target: deep_root,
            }],
        );
    }
    let depth_err = depth_cache.has_conflict(&deep_root).unwrap_err();
    assert!(
        matches!(
            depth_err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }))
        ),
        "unexpected depth error: {depth_err:?}"
    );

    // 2. Cached clean subtree reused in a DAG exceeding MAX_ENTRIES.
    let mut entry_dag = put_tree(
        &store,
        vec![TreeEntry {
            name: b"x".to_vec(),
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    let mut entry_cache = TreeCache::new(&store);
    for _ in 0..19 {
        // Warm cache on each level before mounting it twice in the next level.
        assert!(!entry_cache.has_conflict(&entry_dag).unwrap());
        entry_dag = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: entry_dag.clone(),
                },
                TreeEntry {
                    name: b"b".to_vec(),
                    kind: EntryKind::Directory,
                    target: entry_dag,
                },
            ],
        );
    }
    // 2^20 - 1 > MAX_ENTRIES (1_000_000)
    let entry_err = entry_cache.has_conflict(&entry_dag).unwrap_err();
    assert!(
        matches!(
            entry_err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }))
        ),
        "unexpected entry error: {entry_err:?}"
    );

    // 3. Cached clean subtree reused in a DAG exceeding MAX_PATH_BYTES while under MAX_ENTRIES.
    let long_a = vec![b'a'; 200];
    let long_b = vec![b'b'; 200];
    let mut path_dag = put_tree(
        &store,
        vec![TreeEntry {
            name: vec![b'f'; 200],
            kind: EntryKind::File,
            target: leaf_target,
        }],
    );
    let mut path_cache = TreeCache::new(&store);
    for _ in 0..13 {
        assert!(!path_cache.has_conflict(&path_dag).unwrap());
        path_dag = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: long_a.clone(),
                    kind: EntryKind::Directory,
                    target: path_dag.clone(),
                },
                TreeEntry {
                    name: long_b.clone(),
                    kind: EntryKind::Directory,
                    target: path_dag,
                },
            ],
        );
    }
    // Warm the last clean level just below MAX_PATH_BYTES, then double once more to exceed it.
    assert!(!path_cache.has_conflict(&path_dag).unwrap());
    path_dag = put_tree(
        &store,
        vec![
            TreeEntry {
                name: long_a,
                kind: EntryKind::Directory,
                target: path_dag.clone(),
            },
            TreeEntry {
                name: long_b,
                kind: EntryKind::Directory,
                target: path_dag,
            },
        ],
    );
    let path_err = path_cache.has_conflict(&path_dag).unwrap_err();
    assert!(
        matches!(
            path_err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree path byte limit",
            }))
        ),
        "unexpected path byte error: {path_err:?}"
    );
}
