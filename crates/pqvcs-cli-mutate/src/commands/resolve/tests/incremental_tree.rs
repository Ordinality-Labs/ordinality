use std::cell::RefCell;

use super::*;

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: RefCell<Vec<ObjectId>>,
    tree_puts: RefCell<Vec<ObjectId>>,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: RefCell::new(Vec::new()),
            tree_puts: RefCell::new(Vec::new()),
        }
    }
}

impl ObjectStore for CountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        let id = self.inner.put(encoded)?;
        if Tree::decode(encoded).is_ok() {
            self.tree_puts.borrow_mut().push(id.clone());
        }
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

fn collect_sibling_tree_ids(
    store: &dyn ObjectStore,
    root_id: &ObjectId,
    siblings: &[&[u8]],
) -> std::collections::HashSet<ObjectId> {
    let root = Tree::decode(&store.get(root_id).unwrap()).unwrap();
    let mut ids = std::collections::HashSet::new();
    for &sib in siblings {
        let dir_id = root.get(sib).unwrap().target.clone();
        let sub_id = Tree::decode(&store.get(&dir_id).unwrap())
            .unwrap()
            .get(b"sub")
            .unwrap()
            .target
            .clone();
        ids.insert(dir_id);
        ids.insert(sub_id);
    }
    ids
}

#[test]
fn resolve_take_and_tool_patch_incrementally_and_skip_unchanged_siblings() {
    let (dir, repo) = temp_repo("inc-take");
    let conflict_id = repo
        .store()
        .put(
            &Conflict {
                origin: ConflictOrigin::Merge,
                base: side(EntryKind::File, store_bytes(&repo, b"base\n")),
                current: side(EntryKind::File, store_bytes(&repo, b"ours\n")),
                other: side(EntryKind::File, store_bytes(&repo, b"theirs\n")),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    let mut base_flat = BTreeMap::new();
    base_flat.insert(
        b"a/nested/conflict.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: conflict_id.clone(),
        },
    );
    for sib in ["b", "c", "d"] {
        base_flat.insert(
            format!("{sib}/sub/keep.txt").into_bytes(),
            Entry {
                kind: EntryKind::File,
                target: store_bytes(&repo, format!("keep-{sib}\n").as_bytes()),
            },
        );
    }
    let base_tree = build_tree(repo.store(), &base_flat).unwrap();
    let untouched = collect_sibling_tree_ids(repo.store(), &base_tree, &[b"b", b"c", b"d"]);

    // 1. File replacement (equivalent to --take or --tool commit).
    let resolved_file = store_bytes(&repo, b"ours\n");
    let counting = CountingStore::new(repo.store());
    let targets = resolve_conflict_paths_incremental(
        &counting,
        &base_tree,
        false,
        &[b"a/nested/conflict.txt".to_vec()],
        NameFolding::default(),
    )
    .unwrap();
    assert_eq!(targets.len(), 1);
    let mut cache = TreeCache::new(&counting);
    let patch =
        patch_for_conflict_side(&mut cache, &side(EntryKind::File, resolved_file.clone())).unwrap();
    let new_tree = cache
        .splice_into(
            &counting,
            &base_tree,
            &[(b"a/nested/conflict.txt".to_vec(), patch)],
        )
        .unwrap();

    let mut oracle_flat = base_flat.clone();
    oracle_flat.insert(
        b"a/nested/conflict.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: resolved_file,
        },
    );
    assert_eq!(new_tree, build_tree(repo.store(), &oracle_flat).unwrap());
    assert_eq!(
        counting.tree_puts.borrow().len(),
        3,
        "only a/nested, a, and root trees should be written"
    );
    for id in counting.gets.borrow().iter() {
        assert!(
            !untouched.contains(id),
            "unchanged sibling subtree {id:?} must not be read"
        );
    }

    // 2. Deletion side (prunes empty a/nested and a, writing only root).
    let counting = CountingStore::new(repo.store());
    let mut cache = TreeCache::new(&counting);
    let patch = patch_for_conflict_side(&mut cache, &empty_side()).unwrap();
    let del_tree = cache
        .splice_into(
            &counting,
            &base_tree,
            &[(b"a/nested/conflict.txt".to_vec(), patch)],
        )
        .unwrap();
    let mut oracle_del = base_flat.clone();
    oracle_del.remove(b"a/nested/conflict.txt".as_slice());
    assert_eq!(del_tree, build_tree(repo.store(), &oracle_del).unwrap());
    assert_eq!(
        counting.tree_puts.borrow().len(),
        1,
        "pruning empty a/nested and a should write only the root tree"
    );
    for id in counting.gets.borrow().iter() {
        assert!(!untouched.contains(id));
    }

    // 3. Symlink side.
    let link_target = store_bytes(&repo, b"../target");
    let mut cache = TreeCache::new(repo.store());
    let patch = patch_for_conflict_side(&mut cache, &side(EntryKind::Symlink, link_target.clone()))
        .unwrap();
    let sym_tree = cache
        .splice_into(
            repo.store(),
            &base_tree,
            &[(b"a/nested/conflict.txt".to_vec(), patch)],
        )
        .unwrap();
    let mut oracle_sym = base_flat.clone();
    oracle_sym.insert(
        b"a/nested/conflict.txt".to_vec(),
        Entry {
            kind: EntryKind::Symlink,
            target: link_target,
        },
    );
    assert_eq!(sym_tree, build_tree(repo.store(), &oracle_sym).unwrap());

    // 4. Directory side replacing conflict.
    let mut dir_entries = BTreeMap::new();
    dir_entries.insert(
        b"inner.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: store_bytes(&repo, b"inside-dir\n"),
        },
    );
    let dir_side_tree = build_tree(repo.store(), &dir_entries).unwrap();
    let counting = CountingStore::new(repo.store());
    let mut cache = TreeCache::new(&counting);
    let patch = patch_for_conflict_side(
        &mut cache,
        &side(EntryKind::Directory, dir_side_tree.clone()),
    )
    .unwrap();
    let dir_resolved = cache
        .splice_into(
            &counting,
            &base_tree,
            &[(b"a/nested/conflict.txt".to_vec(), patch)],
        )
        .unwrap();
    let mut oracle_dir = base_flat.clone();
    oracle_dir.insert(
        b"a/nested/conflict.txt".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: dir_side_tree,
        },
    );
    assert_eq!(dir_resolved, build_tree(repo.store(), &oracle_dir).unwrap());
    assert_eq!(counting.tree_puts.borrow().len(), 3);
    for id in counting.gets.borrow().iter() {
        assert!(!untouched.contains(id));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn resolve_mark_resolved_disk_directory_splices_only_resolved_subtree() {
    let (dir, repo) = temp_repo("inc-disk-dir");
    let conflict = MultiConflict {
        bases: vec![empty_side()],
        adds: vec![
            side(EntryKind::File, store_bytes(&repo, b"file-side\n")),
            empty_side(),
        ],
        origin: ConflictOrigin::Merge,
    };
    let conflict_id = repo.store().put(&conflict.encode().unwrap()).unwrap();

    let mut base_flat = BTreeMap::new();
    base_flat.insert(
        b"a/nested/target".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: conflict_id,
        },
    );
    for sib in ["b", "c", "d"] {
        base_flat.insert(
            format!("{sib}/sub/keep.txt").into_bytes(),
            Entry {
                kind: EntryKind::File,
                target: store_bytes(&repo, format!("keep-{sib}\n").as_bytes()),
            },
        );
    }
    let base_tree = build_tree(repo.store(), &base_flat).unwrap();
    let untouched = collect_sibling_tree_ids(repo.store(), &base_tree, &[b"b", b"c", b"d"]);

    // 1. Non-empty directory on disk at a/nested/target.
    let target_dir = repo.root().join("a/nested/target");
    fs::create_dir_all(target_dir.join("inner")).unwrap();
    fs::write(target_dir.join("note.txt"), b"hello\n").unwrap();
    fs::write(target_dir.join("inner/leaf.txt"), b"nested\n").unwrap();

    let counting = CountingStore::new(repo.store());
    let patch = patch_for_disk_state(
        &repo,
        &counting,
        b"a/nested/target",
        &conflict,
        &WcState::default(),
        false,
    )
    .unwrap();
    let mut cache = TreeCache::new(&counting);
    let spliced = cache
        .splice_into(
            &counting,
            &base_tree,
            &[(b"a/nested/target".to_vec(), patch)],
        )
        .unwrap();

    let mut oracle_flat = base_flat.clone();
    oracle_flat.remove(b"a/nested/target".as_slice());
    oracle_flat.insert(
        b"a/nested/target/note.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: store_bytes(&repo, b"hello\n"),
        },
    );
    oracle_flat.insert(
        b"a/nested/target/inner/leaf.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: store_bytes(&repo, b"nested\n"),
        },
    );
    assert_eq!(spliced, build_tree(repo.store(), &oracle_flat).unwrap());
    // Written trees: inner, target, a/nested, a, root = 5 (none of b, c, d).
    assert_eq!(counting.tree_puts.borrow().len(), 5);
    for id in counting.gets.borrow().iter() {
        assert!(
            !untouched.contains(id),
            "unchanged sibling subtree {id:?} must not be read"
        );
    }

    // 2. Empty directory on disk at a/nested/target prunes empty ancestors.
    fs::remove_dir_all(&target_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();
    let counting = CountingStore::new(repo.store());
    let patch = patch_for_disk_state(
        &repo,
        &counting,
        b"a/nested/target",
        &conflict,
        &WcState::default(),
        false,
    )
    .unwrap();
    assert!(matches!(patch, TreePatch::Remove));
    let mut cache = TreeCache::new(&counting);
    let pruned = cache
        .splice_into(
            &counting,
            &base_tree,
            &[(b"a/nested/target".to_vec(), patch)],
        )
        .unwrap();
    let mut oracle_empty = base_flat.clone();
    oracle_empty.remove(b"a/nested/target".as_slice());
    assert_eq!(pruned, build_tree(repo.store(), &oracle_empty).unwrap());
    assert_eq!(counting.tree_puts.borrow().len(), 1);
    for id in counting.gets.borrow().iter() {
        assert!(!untouched.contains(id));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn interactive_verify_expected_conflict_and_splice_skip_unchanged_siblings() {
    let (dir, repo) = temp_repo("inc-interactive");
    let conflict_id = repo
        .store()
        .put(
            &Conflict {
                origin: ConflictOrigin::Merge,
                base: side(EntryKind::File, store_bytes(&repo, b"base\n")),
                current: side(EntryKind::File, store_bytes(&repo, b"ours\n")),
                other: side(EntryKind::File, store_bytes(&repo, b"theirs\n")),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    let mut base_flat = BTreeMap::new();
    base_flat.insert(
        b"a/nested/conflict.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: conflict_id.clone(),
        },
    );
    for sib in ["b", "c", "d"] {
        base_flat.insert(
            format!("{sib}/sub/keep.txt").into_bytes(),
            Entry {
                kind: EntryKind::File,
                target: store_bytes(&repo, format!("keep-{sib}\n").as_bytes()),
            },
        );
    }
    let base_tree = build_tree(repo.store(), &base_flat).unwrap();
    let untouched = collect_sibling_tree_ids(repo.store(), &base_tree, &[b"b", b"c", b"d"]);

    let counting = CountingStore::new(repo.store());
    let mut cache = TreeCache::new(&counting);
    let verified = interactive::verify_expected_conflict(
        &mut cache,
        &base_tree,
        b"a/nested/conflict.txt",
        &conflict_id,
    )
    .unwrap();
    assert_eq!(verified.target, conflict_id);

    let resolved_id = store_bytes(&repo, b"theirs\n");
    let patch =
        patch_for_conflict_side(&mut cache, &side(EntryKind::File, resolved_id.clone())).unwrap();
    let spliced = cache
        .splice_into(
            &counting,
            &base_tree,
            &[(b"a/nested/conflict.txt".to_vec(), patch)],
        )
        .unwrap();

    let mut oracle_flat = base_flat.clone();
    oracle_flat.insert(
        b"a/nested/conflict.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: resolved_id,
        },
    );
    assert_eq!(spliced, build_tree(repo.store(), &oracle_flat).unwrap());
    assert_eq!(counting.tree_puts.borrow().len(), 3);
    for id in counting.gets.borrow().iter() {
        assert!(
            !untouched.contains(id),
            "unchanged sibling subtree {id:?} must not be read"
        );
    }

    // Concurrent-modification checks remain enforced.
    let other_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"different-conflict");
    let changed_err = interactive::verify_expected_conflict(
        &mut cache,
        &base_tree,
        b"a/nested/conflict.txt",
        &other_id,
    )
    .unwrap_err();
    assert!(changed_err.to_string().contains("conflict changed"));

    let missing_err = interactive::verify_expected_conflict(
        &mut cache,
        &spliced,
        b"a/nested/conflict.txt",
        &conflict_id,
    )
    .unwrap_err();
    assert!(missing_err
        .to_string()
        .contains("already resolved or modified"));

    let _ = fs::remove_dir_all(&dir);
}
