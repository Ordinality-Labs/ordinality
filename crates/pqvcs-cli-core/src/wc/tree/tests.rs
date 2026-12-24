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
fn tree_budget_charge_stats_enforces_depth_entries_and_path_bytes() {
    let mut stats = TreeStats::default();
    let mut child = TreeStats::default();
    child.add_entry(1, None).unwrap(); // "g"
    stats.add_entry(1, None).unwrap(); // "f"
    stats.add_entry(1, Some(child)).unwrap(); // "d" -> "d/g"
                                              // stats: entries = 3, path_bytes = 5 ("f" + "d" + "d/g"), max_depth = 1.

    // Depth limit: depth = MAX_DEPTH - 1 plus max_depth = 1 >= MAX_DEPTH.
    let mut budget = TreeBudget::default();
    assert!(matches!(
        budget.charge_stats(stats, MAX_DEPTH - 1, 0),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));

    // Entry limit: 2 < 3.
    let mut budget = TreeBudget {
        entries: 2,
        ..TreeBudget::default()
    };
    assert!(matches!(
        budget.charge_stats(stats, 0, 0),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }
        )))
    ));

    // Path byte limit: prefix_len = 1 ("p") -> sep_prefix_len = 2, total = 3 * 2 + 5 = 11 > 10.
    let mut budget = TreeBudget {
        path_bytes: 10,
        ..TreeBudget::default()
    };
    assert!(matches!(
        budget.charge_stats(stats, 1, 1),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree path byte limit",
            }
        )))
    ));

    // Exact fit succeeds and deducts exact counts.
    let mut budget = TreeBudget {
        entries: 3,
        path_bytes: 11,
    };
    budget.charge_stats(stats, 1, 1).unwrap();
    assert_eq!(budget.entries, 0);
    assert_eq!(budget.path_bytes, 0);
}

fn build_shared_dag(
    store: &MemoryStore,
    leaf_id: ObjectId,
    levels: usize,
    name_prefix: &[u8],
) -> (ObjectId, Vec<ObjectId>) {
    let mut nodes = vec![leaf_id.clone()];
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
        nodes.push(cur.clone());
    }
    (cur, nodes)
}

#[test]
fn shallow_dag_bomb_entry_and_path_byte_limits_enforced_in_diffs_and_queries() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = put_tree(&store, Vec::new());

    // 1. Entry-limit shallow DAG-bomb: depth 21 (< 256), binary branching -> 2^22 - 2 > 1,000,000 entries.
    // Using empty directories as leaves ensures EmptyDirs::Omit also traverses the entire DAG.
    let (entry_bomb_inner, _) = build_shared_dag(&store, empty_tree.clone(), 20, b"");
    let entry_bomb_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"root".to_vec(),
            kind: EntryKind::Directory,
            target: entry_bomb_inner,
        }],
    );

    let assert_entry_limit = |res: Result<(), CliError>, label: &str| {
        assert!(
            matches!(
                res,
                Err(CliError::Kernel(KernelError::Decode(
                    DecodeError::InvalidValue {
                        field: "working-copy tree entry limit",
                    }
                )))
            ),
            "{label}: expected entry limit error, got {res:?}"
        );
    };

    let mut cache = TreeCache::new(&store);
    assert_entry_limit(
        cache.diff_trees(&empty_tree, &entry_bomb_root).map(|_| ()),
        "diff_trees",
    );
    assert_entry_limit(
        cache.diff_from_empty(&entry_bomb_root).map(|_| ()),
        "diff_from_empty",
    );
    let mut paths = BTreeSet::new();
    assert_entry_limit(
        cache.collect_paths_into(&entry_bomb_root, &mut paths),
        "collect_paths_into",
    );
    assert_entry_limit(
        cache
            .has_descendant_not_under(&entry_bomb_root, b"root", EmptyDirs::Omit, &BTreeSet::new())
            .map(|_| ()),
        "has_descendant_not_under",
    );
    assert_entry_limit(
        cache
            .collect_dirs_not_under(&entry_bomb_root, EmptyDirs::Omit, &BTreeSet::new())
            .map(|_| ()),
        "collect_dirs_not_under",
    );
    assert_entry_limit(
        cache.has_conflict(&entry_bomb_root).map(|_| ()),
        "has_conflict",
    );
    assert_entry_limit(cache.leaf_count(&entry_bomb_root).map(|_| ()), "leaf_count");

    // 2. Path-byte-limit shallow DAG-bomb: depth 17 (< 256), ~262k entries (< 1,000,000),
    //    but 200-byte component names exceed 128 MiB of expanded path bytes.
    let long_prefix = vec![b'x'; 200];
    let (bytes_bomb_inner, _) = build_shared_dag(&store, empty_tree.clone(), 16, &long_prefix);
    let bytes_bomb_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"root".to_vec(),
            kind: EntryKind::Directory,
            target: bytes_bomb_inner,
        }],
    );

    let assert_path_byte_limit = |res: Result<(), CliError>, label: &str| {
        assert!(
            matches!(
                res,
                Err(CliError::Kernel(KernelError::Decode(
                    DecodeError::InvalidValue {
                        field: "working-copy tree path byte limit",
                    }
                )))
            ),
            "{label}: expected path byte limit error, got {res:?}"
        );
    };

    assert_path_byte_limit(
        cache.diff_trees(&empty_tree, &bytes_bomb_root).map(|_| ()),
        "diff_trees",
    );
    assert_path_byte_limit(
        cache.diff_from_empty(&bytes_bomb_root).map(|_| ()),
        "diff_from_empty",
    );
    let mut paths = BTreeSet::new();
    assert_path_byte_limit(
        cache.collect_paths_into(&bytes_bomb_root, &mut paths),
        "collect_paths_into",
    );
    assert_path_byte_limit(
        cache
            .has_descendant_not_under(&bytes_bomb_root, b"root", EmptyDirs::Omit, &BTreeSet::new())
            .map(|_| ()),
        "has_descendant_not_under",
    );
    assert_path_byte_limit(
        cache
            .collect_dirs_not_under(&bytes_bomb_root, EmptyDirs::Omit, &BTreeSet::new())
            .map(|_| ()),
        "collect_dirs_not_under",
    );
    assert_path_byte_limit(
        cache.has_conflict(&bytes_bomb_root).map(|_| ()),
        "has_conflict",
    );
    assert_path_byte_limit(cache.leaf_count(&bytes_bomb_root).map(|_| ()), "leaf_count");
}

#[test]
fn has_conflict_and_leaf_count_memoize_shared_subtrees_and_match_oracle() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = store
        .put(
            &Blob {
                content: b"data".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let empty_dir = put_tree(&store, Vec::new());

    // Leaf tree with a file, an empty directory, and an opaque non-tree directory target.
    let base_leaf = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"empty".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
            TreeEntry {
                name: b"file".to_vec(),
                kind: EntryKind::File,
                target: blob_id.clone(),
            },
            TreeEntry {
                name: b"opaque".to_vec(),
                kind: EntryKind::Directory,
                target: blob_id.clone(),
            },
        ],
    );

    // 10-level binary shared DAG -> 2^10 * 3 = 3,072 leaves, only 11 unique tree nodes (+ empty_dir + blob).
    let (clean_dag, _) = build_shared_dag(&store, base_leaf, 10, b"");

    let mut flat = BTreeMap::new();
    let clean_tree = Tree::decode(&store.get(&clean_dag).unwrap()).unwrap();
    flatten(&store, &clean_tree, &mut flat, None, EmptyDirs::Keep).unwrap();
    assert_eq!(flat.len(), 3 * (1usize << 10));

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    assert!(!cache.has_conflict(&clean_dag).unwrap());
    // Each unique object (11 DAG trees + empty_dir + opaque blob = 13) read at most once.
    assert_eq!(counting.read_ids().len(), 13);

    let counting2 = CountingStore::new(&store);
    let mut cache2 = TreeCache::new(&counting2);
    assert_eq!(cache2.leaf_count(&clean_dag).unwrap(), flat.len());
    assert_eq!(counting2.read_ids().len(), 13);

    // Add a conflict inside a shared subtree and verify has_conflict detects it in O(unique nodes).
    let conflict_leaf = put_tree(
        &store,
        vec![TreeEntry {
            name: b"c".to_vec(),
            kind: EntryKind::Conflict,
            target: blob_id,
        }],
    );
    let (conflicted_dag, _) = build_shared_dag(&store, conflict_leaf, 10, b"");
    let counting3 = CountingStore::new(&store);
    let mut cache3 = TreeCache::new(&counting3);
    assert!(cache3.has_conflict(&conflicted_dag).unwrap());
    assert_eq!(counting3.read_ids().len(), 11);
    assert_eq!(cache3.leaf_count(&conflicted_dag).unwrap(), 1usize << 10);
}
