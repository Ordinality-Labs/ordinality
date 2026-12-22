use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use pqvcs_kernel::store::MemoryStore;

use super::*;
use crate::wc::tree::{build_tree, flatten, EmptyDirs};

fn flatten_tree(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let tree = Tree::decode(&store.get(tree_id)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(store, &tree, &mut flat, None, EmptyDirs::Keep)?;
    Ok(flat)
}

fn store_tree(store: &dyn ObjectStore, entries: &[(&[u8], EntryKind, &[u8])]) -> ObjectId {
    let mut flat = BTreeMap::new();
    for &(path, kind, content) in entries {
        let target = if kind == EntryKind::Directory {
            store.put(&Tree::empty().encode().unwrap()).unwrap()
        } else {
            store_file(
                store,
                HashAlgorithm::Sha384,
                content,
                &ChunkerParams::default(),
            )
            .unwrap()
        };
        flat.insert(path.to_vec(), Entry { kind, target });
    }
    build_tree(store, &flat).unwrap()
}

/// Reference flat 3-way merger matching the prior implementation, used for
/// differential testing against the structural recursive merger.
mod reference_flat {
    use super::*;

    fn flat_conflict_side(entry: Option<&Entry>) -> Result<ConflictSide, CliError> {
        match entry {
            None => Ok(ConflictSide::absent()),
            Some(entry) if entry.kind == EntryKind::Conflict => Err(KernelError::InvalidParams(
                "cannot nest an existing conflict inside a new conflict",
            )
            .into()),
            Some(entry) => Ok(ConflictSide::entry(entry.kind, entry.target.clone())),
        }
    }

    fn flat_unwrap_conflict_base(
        store: &dyn ObjectStore,
        entry: Option<&Entry>,
    ) -> Result<ConflictSide, CliError> {
        let Some(entry) = entry else {
            return Ok(ConflictSide::absent());
        };
        if entry.kind == EntryKind::Conflict {
            let c = Conflict::decode(&store.get(&entry.target)?).map_err(KernelError::from)?;
            return Ok(c.base);
        }
        Ok(ConflictSide::entry(entry.kind, entry.target.clone()))
    }

    fn flat_try_merge_text(
        store: &dyn ObjectStore,
        hash_alg: HashAlgorithm,
        base: Option<&Entry>,
        ours: Option<&Entry>,
        theirs: Option<&Entry>,
    ) -> Result<Option<Entry>, CliError> {
        let (Some(b), Some(o), Some(t)) = (base, ours, theirs) else {
            return Ok(None);
        };
        if o.kind != b.kind
            || o.kind != t.kind
            || !matches!(o.kind, EntryKind::File | EntryKind::Executable)
        {
            return Ok(None);
        }
        let b_bytes = read_file(store, &b.target)?;
        let o_bytes = read_file(store, &o.target)?;
        let t_bytes = read_file(store, &t.target)?;
        if !(merge::is_utf8_text(&b_bytes)
            && merge::is_utf8_text(&o_bytes)
            && merge::is_utf8_text(&t_bytes))
        {
            return Ok(None);
        }
        match merge::merge_text(&o_bytes, &b_bytes, &t_bytes) {
            MergeOutcome::Clean(merged) => {
                let target = store_file(store, hash_alg, &merged, &ChunkerParams::default())?;
                Ok(Some(Entry {
                    kind: o.kind,
                    target,
                }))
            }
            MergeOutcome::Conflict { .. } => Ok(None),
        }
    }

    fn descendant_prefix(path: &[u8]) -> Vec<u8> {
        let mut prefix = Vec::with_capacity(path.len().saturating_add(1));
        prefix.extend_from_slice(path);
        prefix.push(b'/');
        prefix
    }

    fn has_descendant(flat: &BTreeMap<Vec<u8>, Entry>, path: &[u8]) -> bool {
        let prefix = descendant_prefix(path);
        flat.range((
            std::ops::Bound::Included(prefix.clone()),
            std::ops::Bound::Unbounded,
        ))
        .next()
        .is_some_and(|(other, _)| other.starts_with(&prefix))
    }

    fn is_descendant(candidate: &[u8], ancestor: &[u8]) -> bool {
        candidate
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with(b"/"))
    }

    fn entry_at(
        store: &dyn ObjectStore,
        root: &ObjectId,
        path: &[u8],
    ) -> Result<Option<Entry>, CliError> {
        let mut tree = Tree::decode(&store.get(root)?).map_err(KernelError::from)?;
        let mut rest = path;
        loop {
            let cut = rest.iter().position(|&b| b == b'/');
            let name = match cut {
                Some(cut) => rest.get(..cut).unwrap_or_default(),
                None => rest,
            };
            let Some(entry) = tree.get(name) else {
                return Ok(None);
            };
            let Some(cut) = cut else {
                return Ok(Some(Entry {
                    kind: entry.kind,
                    target: entry.target.clone(),
                }));
            };
            if entry.kind != EntryKind::Directory {
                return Ok(None);
            }
            tree = Tree::decode(&store.get(&entry.target)?).map_err(KernelError::from)?;
            rest = rest.get(cut.saturating_add(1)..).unwrap_or_default();
        }
    }

    pub(super) fn merge_trees_flat(
        store: &dyn ObjectStore,
        hash_alg: HashAlgorithm,
        base_tree: &ObjectId,
        ours_tree: &ObjectId,
        theirs_tree: &ObjectId,
        origin: ConflictOrigin,
    ) -> Result<TreeMergeResult, CliError> {
        if ours_tree == theirs_tree {
            return Ok(TreeMergeResult {
                tree: ours_tree.clone(),
                conflicts: Vec::new(),
            });
        }
        if ours_tree == base_tree {
            return Ok(TreeMergeResult {
                tree: theirs_tree.clone(),
                conflicts: Vec::new(),
            });
        }
        if theirs_tree == base_tree {
            return Ok(TreeMergeResult {
                tree: ours_tree.clone(),
                conflicts: Vec::new(),
            });
        }

        let base_flat = flatten_tree(store, base_tree)?;
        let ours_flat = flatten_tree(store, ours_tree)?;
        let theirs_flat = flatten_tree(store, theirs_tree)?;

        let all_paths: BTreeSet<&[u8]> = base_flat
            .keys()
            .chain(ours_flat.keys())
            .chain(theirs_flat.keys())
            .map(Vec::as_slice)
            .collect();

        let mut result_flat: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
        let mut conflicts: BTreeSet<Vec<u8>> = BTreeSet::new();

        for path in all_paths {
            let b = base_flat.get(path);
            let o = ours_flat.get(path);
            let t = theirs_flat.get(path);

            if o == t {
                if let Some(entry) = o {
                    result_flat.insert(path.to_vec(), entry.clone());
                }
                continue;
            }
            if o == b {
                if let Some(entry) = t {
                    result_flat.insert(path.to_vec(), entry.clone());
                }
                continue;
            }
            if t == b {
                if let Some(entry) = o {
                    result_flat.insert(path.to_vec(), entry.clone());
                }
                continue;
            }

            if b.is_some_and(|e| e.kind == EntryKind::Conflict) {
                let conflict = Conflict {
                    origin,
                    base: flat_unwrap_conflict_base(store, b)?,
                    current: flat_conflict_side(o)?,
                    other: flat_conflict_side(t)?,
                };
                let id = store.put(&conflict.encode()?)?;
                result_flat.insert(
                    path.to_vec(),
                    Entry {
                        kind: EntryKind::Conflict,
                        target: id,
                    },
                );
                conflicts.insert(path.to_vec());
                continue;
            }

            if let Some(merged_entry) = flat_try_merge_text(store, hash_alg, b, o, t)? {
                result_flat.insert(path.to_vec(), merged_entry);
                continue;
            }

            let conflict = Conflict {
                origin,
                base: flat_conflict_side(b)?,
                current: flat_conflict_side(o)?,
                other: flat_conflict_side(t)?,
            };
            let id = store.put(&conflict.encode()?)?;
            result_flat.insert(
                path.to_vec(),
                Entry {
                    kind: EntryKind::Conflict,
                    target: id,
                },
            );
            conflicts.insert(path.to_vec());
        }

        loop {
            let collision = result_flat
                .keys()
                .filter(|path| has_descendant(&result_flat, path))
                .min()
                .cloned();
            let Some(path) = collision else {
                break;
            };
            result_flat
                .retain(|candidate, _| candidate != &path && !is_descendant(candidate, &path));
            conflicts.retain(|candidate| candidate != &path && !is_descendant(candidate, &path));

            let b = entry_at(store, base_tree, &path)?;
            let o = entry_at(store, ours_tree, &path)?;
            let t = entry_at(store, theirs_tree, &path)?;

            let conflict = Conflict {
                origin,
                base: flat_unwrap_conflict_base(store, b.as_ref())?,
                current: flat_conflict_side(o.as_ref())?,
                other: flat_conflict_side(t.as_ref())?,
            };
            let id = store.put(&conflict.encode()?)?;
            result_flat.insert(
                path.clone(),
                Entry {
                    kind: EntryKind::Conflict,
                    target: id,
                },
            );
            conflicts.insert(path);
        }

        let tree = build_tree(store, &result_flat)?;
        Ok(TreeMergeResult {
            tree,
            conflicts: conflicts.into_iter().collect(),
        })
    }
}

struct CountingStore {
    inner: MemoryStore,
    gets: RefCell<Vec<ObjectId>>,
}

impl CountingStore {
    fn new() -> Self {
        Self {
            inner: MemoryStore::new(HashAlgorithm::Sha384),
            gets: RefCell::new(Vec::new()),
        }
    }

    fn clear_gets(&self) {
        self.gets.borrow_mut().clear();
    }

    fn get_count(&self, id: &ObjectId) -> usize {
        self.gets.borrow().iter().filter(|x| *x == id).count()
    }
}

impl ObjectStore for CountingStore {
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

fn assert_differential_eq(
    store: &MemoryStore,
    base: &ObjectId,
    ours: &ObjectId,
    theirs: &ObjectId,
    origin: ConflictOrigin,
) -> TreeMergeResult {
    let expected =
        reference_flat::merge_trees_flat(store, HashAlgorithm::Sha384, base, ours, theirs, origin)
            .unwrap();
    let actual = merge_trees(store, HashAlgorithm::Sha384, base, ours, theirs, origin).unwrap();
    assert_eq!(actual.tree, expected.tree, "root tree ObjectId mismatch");
    assert_eq!(
        actual.conflicts, expected.conflicts,
        "sorted conflict paths mismatch"
    );
    actual
}

#[test]
fn merges_non_overlapping_text_cleanly() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = store_tree(&store, &[(b"a.txt", EntryKind::File, b"1\n2\n3\n4\n")]);
    let ours = store_tree(&store, &[(b"a.txt", EntryKind::File, b"1-ours\n2\n3\n4\n")]);
    let theirs = store_tree(
        &store,
        &[(b"a.txt", EntryKind::File, b"1\n2\n3\n4-theirs\n")],
    );

    let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Merge);
    assert!(res.conflicts.is_empty());
    let flat = flatten_tree(&store, &res.tree).unwrap();
    let bytes = read_file(&store, &flat[b"a.txt".as_slice()].target).unwrap();
    assert_eq!(bytes, b"1-ours\n2\n3\n4-theirs\n");
}

#[test]
fn records_text_binary_and_mode_conflicts() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = store_tree(
        &store,
        &[
            (b"text.txt", EntryKind::File, b"a\nb\n"),
            (b"bin.dat", EntryKind::File, b"\x00\x01"),
            (b"script.sh", EntryKind::File, b"echo hi\n"),
        ],
    );
    let ours = store_tree(
        &store,
        &[
            (b"text.txt", EntryKind::File, b"a\nours\n"),
            (b"bin.dat", EntryKind::File, b"\x00\x02"),
            (b"script.sh", EntryKind::Executable, b"echo hi\n"),
        ],
    );
    let theirs = store_tree(
        &store,
        &[
            (b"text.txt", EntryKind::File, b"a\ntheirs\n"),
            (b"bin.dat", EntryKind::File, b"\x00\x03"),
            (b"script.sh", EntryKind::File, b"echo bye\n"),
        ],
    );

    let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Rebase);
    assert_eq!(
        res.conflicts,
        vec![
            b"bin.dat".to_vec(),
            b"script.sh".to_vec(),
            b"text.txt".to_vec(),
        ]
    );
    let flat = flatten_tree(&store, &res.tree).unwrap();
    for path in &res.conflicts {
        let entry = &flat[path];
        assert_eq!(entry.kind, EntryKind::Conflict);
        let c = Conflict::decode(&store.get(&entry.target).unwrap()).unwrap();
        assert_eq!(c.origin, ConflictOrigin::Rebase);
    }
}

#[test]
fn collapses_file_directory_collision_into_single_conflict() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = store_tree(&store, &[]);
    let ours = store_tree(&store, &[(b"foo", EntryKind::File, b"file\n")]);
    let theirs = store_tree(&store, &[(b"foo/bar", EntryKind::File, b"nested\n")]);

    let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Merge);
    assert_eq!(res.conflicts, vec![b"foo".to_vec()]);
    let flat = flatten_tree(&store, &res.tree).unwrap();
    assert_eq!(flat.len(), 1);
    assert_eq!(flat[b"foo".as_slice()].kind, EntryKind::Conflict);
}

#[test]
fn differential_empty_dirs_deletions_collisions_and_virtual_bases() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    // 1. Empty directory (EmptyDirs::Keep) preserved alongside edits, and
    //    empty directory vs non-empty directory collision.
    let base = store_tree(
        &store,
        &[
            (b"empty", EntryKind::Directory, b""),
            (b"dir_to_prune/a.txt", EntryKind::File, b"a\n"),
            (b"dir_to_prune/b.txt", EntryKind::File, b"b\n"),
            (b"replace_clean/x.txt", EntryKind::File, b"x\n"),
            (b"replace_clean/y.txt", EntryKind::File, b"y\n"),
            (b"replace_conflict/x.txt", EntryKind::File, b"x\n"),
            (b"replace_conflict/y.txt", EntryKind::File, b"y\n"),
            (b"dir_vs_empty/a.txt", EntryKind::File, b"a\n"),
            (b"dir_to_files/f.txt", EntryKind::File, b"f\n"),
            (b"leaf_to_dir", EntryKind::File, b"leaf\n"),
            (b"foo-bar", EntryKind::File, b"dash\n"),
            (b"foo/z.txt", EntryKind::File, b"z\n"),
        ],
    );
    let ours = store_tree(
        &store,
        &[
            (b"empty", EntryKind::Directory, b""),
            // Delete a.txt in dir_to_prune (theirs deletes b.txt -> dir pruned).
            (b"dir_to_prune/b.txt", EntryKind::File, b"b\n"),
            // Replace replace_clean/ with a file while theirs only deletes y.txt -> clean file!
            (b"replace_clean", EntryKind::File, b"now a file\n"),
            // Replace replace_conflict/ with a file while theirs edits x.txt -> collision!
            (b"replace_conflict", EntryKind::File, b"now a file\n"),
            // Empty dir vs modified dir -> collision!
            (b"dir_vs_empty", EntryKind::Directory, b""),
            // Delete dir_to_files while theirs replaces with file -> clean file!
            // Replace leaf_to_dir with a directory while theirs deletes leaf_to_dir -> clean dir!
            (b"leaf_to_dir/nested.txt", EntryKind::File, b"nested\n"),
            // Both sides conflict on foo-bar and foo/z.txt (tests byte-lex sort order).
            (b"foo-bar", EntryKind::File, b"dash-ours\n"),
            (b"foo/z.txt", EntryKind::File, b"z-ours\n"),
        ],
    );
    let theirs = store_tree(
        &store,
        &[
            (b"empty", EntryKind::Directory, b""),
            (b"dir_to_prune/a.txt", EntryKind::File, b"a\n"),
            (b"replace_clean/x.txt", EntryKind::File, b"x\n"),
            (b"replace_conflict/x.txt", EntryKind::File, b"x-theirs\n"),
            (b"replace_conflict/y.txt", EntryKind::File, b"y\n"),
            (b"dir_vs_empty/a.txt", EntryKind::File, b"a-theirs\n"),
            (b"dir_to_files", EntryKind::File, b"file-theirs\n"),
            (b"foo-bar", EntryKind::File, b"dash-theirs\n"),
            (b"foo/z.txt", EntryKind::File, b"z-theirs\n"),
        ],
    );

    let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Merge);
    assert_eq!(
        res.conflicts,
        vec![
            b"dir_vs_empty".to_vec(),
            b"foo-bar".to_vec(),
            b"foo/z.txt".to_vec(),
            b"replace_conflict".to_vec(),
        ]
    );
    let flat = flatten_tree(&store, &res.tree).unwrap();
    assert!(!flat.contains_key(b"dir_to_prune".as_slice()));
    assert_eq!(flat[b"empty".as_slice()].kind, EntryKind::Directory);
    assert_eq!(flat[b"replace_clean".as_slice()].kind, EntryKind::File);
    assert_eq!(flat[b"dir_to_files".as_slice()].kind, EntryKind::File);
    assert_eq!(
        flat[b"leaf_to_dir/nested.txt".as_slice()].kind,
        EntryKind::File
    );

    // 2. Criss-cross virtual base: merge with a base tree that already
    //    contains EntryKind::Conflict entries (both leaf and colliding dir).
    let virtual_base = res.tree;
    let ours2 = store_tree(
        &store,
        &[
            (b"foo-bar", EntryKind::File, b"dash-ours-2\n"),
            (b"foo/z.txt", EntryKind::File, b"z-ours-2\n"),
            (b"replace_conflict/a.txt", EntryKind::File, b"sub\n"),
        ],
    );
    let theirs2 = store_tree(
        &store,
        &[
            (b"foo-bar", EntryKind::File, b"dash-theirs-2\n"),
            (b"foo/z.txt", EntryKind::File, b"z-theirs-2\n"),
            (b"replace_conflict", EntryKind::File, b"leaf-2\n"),
        ],
    );
    assert_differential_eq(
        &store,
        &virtual_base,
        &ours2,
        &theirs2,
        ConflictOrigin::Merge,
    );
}

#[test]
fn skips_untouched_subtrees_without_reading_child_trees() {
    let store = CountingStore::new();
    let base = store_tree(
        &store,
        &[
            (b"untouched_a/deep/f1.txt", EntryKind::File, b"one\n"),
            (b"untouched_b/deep/f2.txt", EntryKind::File, b"two\n"),
            (b"changed/target.txt", EntryKind::File, b"1\n2\n3\n"),
        ],
    );
    let ours = store_tree(
        &store,
        &[
            (b"untouched_a/deep/f1.txt", EntryKind::File, b"one\n"),
            (b"untouched_b/deep/f2.txt", EntryKind::File, b"two\n"),
            (b"changed/target.txt", EntryKind::File, b"1-ours\n2\n3\n"),
        ],
    );
    let theirs = store_tree(
        &store,
        &[
            (b"untouched_a/deep/f1.txt", EntryKind::File, b"one\n"),
            (b"untouched_b/deep/f2.txt", EntryKind::File, b"two\n"),
            (b"changed/target.txt", EntryKind::File, b"1\n2\n3-theirs\n"),
        ],
    );

    let root_tree = Tree::decode(&store.get(&base).unwrap()).unwrap();
    let untouched_a_id = root_tree.get(b"untouched_a").unwrap().target.clone();
    let untouched_b_id = root_tree.get(b"untouched_b").unwrap().target.clone();

    store.clear_gets();
    let mut cache = TreeCache::new(&store);
    let res = merge_trees_with_cache(
        &mut cache,
        HashAlgorithm::Sha384,
        &base,
        &ours,
        &theirs,
        ConflictOrigin::Rebase,
    )
    .unwrap();

    assert!(res.conflicts.is_empty());
    assert_eq!(
        store.get_count(&untouched_a_id),
        0,
        "untouched_a child tree should never be read"
    );
    assert_eq!(
        store.get_count(&untouched_b_id),
        0,
        "untouched_b child tree should never be read"
    );
}

#[test]
fn first_conflict_path_stops_lexicographically_and_memoizes_clean_subtrees() {
    let store = CountingStore::new();
    let clean_file = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"clean\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let conflict_obj = Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::absent(),
        current: ConflictSide::entry(EntryKind::File, clean_file.clone()),
        other: ConflictSide::entry(EntryKind::File, clean_file.clone()),
    };
    let conflict_id = store.put(&conflict_obj.encode().unwrap()).unwrap();

    // Build clean subtree `aaa/` and conflicted subtrees `foo/z` and `foo-bar`
    // (note: `b"foo-bar" < b"foo/z"` in byte-lexicographical order).
    let aaa_tree = Tree::new(vec![TreeEntry {
        name: b"ok.txt".to_vec(),
        kind: EntryKind::File,
        target: clean_file.clone(),
    }])
    .unwrap();
    let aaa_id = store.put(&aaa_tree.encode().unwrap()).unwrap();

    let foo_tree = Tree::new(vec![TreeEntry {
        name: b"z.txt".to_vec(),
        kind: EntryKind::Conflict,
        target: conflict_id.clone(),
    }])
    .unwrap();
    let foo_id = store.put(&foo_tree.encode().unwrap()).unwrap();

    let zzz_tree = Tree::new(vec![TreeEntry {
        name: b"later.txt".to_vec(),
        kind: EntryKind::Conflict,
        target: conflict_id.clone(),
    }])
    .unwrap();
    let zzz_id = store.put(&zzz_tree.encode().unwrap()).unwrap();

    let root_with_conflicts = Tree::new(vec![
        TreeEntry {
            name: b"aaa".to_vec(),
            kind: EntryKind::Directory,
            target: aaa_id.clone(),
        },
        TreeEntry {
            name: b"foo".to_vec(),
            kind: EntryKind::Directory,
            target: foo_id.clone(),
        },
        TreeEntry {
            name: b"foo-bar".to_vec(),
            kind: EntryKind::Conflict,
            target: conflict_id,
        },
        TreeEntry {
            name: b"zzz".to_vec(),
            kind: EntryKind::Directory,
            target: zzz_id.clone(),
        },
    ])
    .unwrap();
    let root_conflict_id = store.put(&root_with_conflicts.encode().unwrap()).unwrap();

    let root_clean = Tree::new(vec![TreeEntry {
        name: b"aaa".to_vec(),
        kind: EntryKind::Directory,
        target: aaa_id.clone(),
    }])
    .unwrap();
    let root_clean_id = store.put(&root_clean.encode().unwrap()).unwrap();

    store.clear_gets();
    let mut cache = TreeCache::new(&store);
    let mut clean_trees = HashSet::new();

    // First call: scans `aaa` (marks clean), hits `foo-bar` BEFORE `foo/z.txt`,
    // and never reads `foo` or `zzz`.
    let first =
        first_conflict_path_with_cache(&mut cache, &mut clean_trees, &root_conflict_id).unwrap();
    assert_eq!(first, Some(b"foo-bar".to_vec()));
    assert_eq!(store.get_count(&aaa_id), 1);
    assert_eq!(store.get_count(&foo_id), 0);
    assert_eq!(store.get_count(&zzz_id), 0);
    assert!(clean_trees.contains(&aaa_id));
    assert!(!clean_trees.contains(&root_conflict_id));

    // Second call on a clean root sharing `aaa`: `aaa` is skipped in O(1)
    // without another store read.
    let second =
        first_conflict_path_with_cache(&mut cache, &mut clean_trees, &root_clean_id).unwrap();
    assert_eq!(second, None);
    assert_eq!(store.get_count(&aaa_id), 1);
    assert!(clean_trees.contains(&root_clean_id));

    // Third call on the same clean root: even root_clean_id is skipped.
    store.clear_gets();
    let third =
        first_conflict_path_with_cache(&mut cache, &mut clean_trees, &root_clean_id).unwrap();
    assert_eq!(third, None);
    assert_eq!(store.get_count(&root_clean_id), 0);
}

#[test]
fn enforces_tree_budget_depth_limit() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_a = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"a\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let blob_b = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"b\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let blob_c = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"c\n",
        &ChunkerParams::default(),
    )
    .unwrap();

    let make_deep = |leaf_blob: &ObjectId| -> ObjectId {
        let mut cur = store
            .put(
                &Tree::new(vec![TreeEntry {
                    name: b"leaf".to_vec(),
                    kind: EntryKind::File,
                    target: leaf_blob.clone(),
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        for _ in 0..260 {
            cur = store
                .put(
                    &Tree::new(vec![TreeEntry {
                        name: b"d".to_vec(),
                        kind: EntryKind::Directory,
                        target: cur,
                    }])
                    .unwrap()
                    .encode()
                    .unwrap(),
                )
                .unwrap();
        }
        cur
    };

    let base = make_deep(&blob_a);
    let ours = make_deep(&blob_b);
    let theirs = make_deep(&blob_c);

    let err = merge_trees(
        &store,
        HashAlgorithm::Sha384,
        &base,
        &ours,
        &theirs,
        ConflictOrigin::Merge,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("depth limit"),
        "expected tree depth limit error, got: {err}"
    );
}

#[test]
fn large_binary_merge_rejects_via_prefix_without_loading_all_chunks() {
    let store = CountingStore::new();
    let mut base_bytes = vec![0x00u8; 3 << 20];
    let mut ours_bytes = vec![0x00u8; 3 << 20];
    let mut theirs_bytes = vec![0x00u8; 3 << 20];
    base_bytes[0] = 1;
    ours_bytes[0] = 2;
    theirs_bytes[0] = 3;

    let base = store_tree(
        &store.inner,
        &[(b"asset.bin", EntryKind::File, &base_bytes)],
    );
    let ours = store_tree(
        &store.inner,
        &[(b"asset.bin", EntryKind::File, &ours_bytes)],
    );
    let theirs = store_tree(
        &store.inner,
        &[(b"asset.bin", EntryKind::File, &theirs_bytes)],
    );

    store.clear_gets();
    let res = merge_trees(
        &store,
        HashAlgorithm::Sha384,
        &base,
        &ours,
        &theirs,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(res.conflicts, vec![b"asset.bin".to_vec()]);
    // 3 tree gets + 1 manifest get + 1 first-chunk get = 5 gets total
    // (short-circuits on base prefix without loading remaining chunks or ours/theirs).
    let total_gets = store.gets.borrow().len();
    assert!(
        total_gets <= 6,
        "expected prefix short-circuit, got {total_gets} store.get calls"
    );
}
