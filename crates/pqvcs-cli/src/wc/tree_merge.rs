//! Local 3-way tree merger built on top of [`crate::wc::merge::merge_text`].
//!
//! Merges `(base, ours, theirs)` canonical [`Tree`] objects deterministically:
//! - Non-overlapping UTF-8 text edits merge cleanly.
//! - Overlapping text edits, binary files, mode mismatches, symlinks,
//!   add/add, modify/delete, and file/directory collisions are recorded as
//!   first-class [`EntryKind::Conflict`] entries in the resulting [`Tree`].

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_kernel::chunk::{read_file, read_file_prefix, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::wc::merge::{self, MergeOutcome};
use crate::wc::state::Entry;
use crate::wc::tree::{build_tree, flatten, EmptyDirs};

/// Result of a 3-way tree merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeMergeResult {
    /// The resulting canonical [`Tree`] ID stored in the object store.
    pub tree: ObjectId,
    /// Repository-relative paths that ended in [`EntryKind::Conflict`], sorted.
    pub conflicts: Vec<Vec<u8>>,
}

/// Returns the first conflicted path found in `tree_id`, or `None` if clean.
pub fn first_conflict_path(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    let flat = flatten_tree(store, tree_id)?;
    Ok(flat
        .into_iter()
        .find(|(_, entry)| entry.kind == EntryKind::Conflict)
        .map(|(path, _)| path))
}

/// Performs a deterministic 3-way merge of `ours_tree` and `theirs_tree`
/// relative to `base_tree`, recording unresolved paths as [`Conflict`] objects
/// with `origin`.
pub fn merge_trees(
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

        // If the virtual merge base itself has a conflict at this path (e.g. from
        // a criss-cross merge), unwrap its base side so we never construct an
        // invalid ConflictSide of EntryKind::Conflict, and force a conflict
        // because ours != theirs.
        if b.is_some_and(|e| e.kind == EntryKind::Conflict) {
            let base_side = unwrap_conflict_base(store, b)?;
            let conflict = Conflict {
                origin,
                base: base_side,
                current: conflict_side(o)?,
                other: conflict_side(t)?,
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

        if let Some(merged_entry) = try_merge_text_entries(store, hash_alg, b, o, t)? {
            result_flat.insert(path.to_vec(), merged_entry);
            continue;
        }

        let conflict = Conflict {
            origin,
            base: conflict_side(b)?,
            current: conflict_side(o)?,
            other: conflict_side(t)?,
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

    collapse_collisions(
        store,
        &mut result_flat,
        &mut conflicts,
        base_tree,
        ours_tree,
        theirs_tree,
        origin,
    )?;

    let tree = build_tree(store, &result_flat)?;
    Ok(TreeMergeResult {
        tree,
        conflicts: conflicts.into_iter().collect(),
    })
}

fn flatten_tree(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let tree = Tree::decode(&store.get(tree_id)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(store, &tree, &mut flat, None, EmptyDirs::Keep)?;
    Ok(flat)
}

fn conflict_side(entry: Option<&Entry>) -> Result<ConflictSide, CliError> {
    match entry {
        None => Ok(ConflictSide::absent()),
        Some(entry) if entry.kind == EntryKind::Conflict => Err(KernelError::InvalidParams(
            "cannot nest an existing conflict inside a new conflict",
        )
        .into()),
        Some(entry) => Ok(ConflictSide::entry(entry.kind, entry.target.clone())),
    }
}

fn unwrap_conflict_base(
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

fn try_merge_text_entries(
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
    for id in [&b.target, &o.target, &t.target] {
        let prefix = read_file_prefix(store, id, merge::MERGE_BINARY_SNIFF_LEN)?;
        if !merge::is_utf8_text_prefix(&prefix, prefix.len() == merge::MERGE_BINARY_SNIFF_LEN) {
            return Ok(None);
        }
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
        MergeOutcome::Conflict(_) => Ok(None),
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

fn collapse_collisions(
    store: &dyn ObjectStore,
    flat: &mut BTreeMap<Vec<u8>, Entry>,
    conflicts: &mut BTreeSet<Vec<u8>>,
    base_tree: &ObjectId,
    ours_tree: &ObjectId,
    theirs_tree: &ObjectId,
    origin: ConflictOrigin,
) -> Result<(), CliError> {
    loop {
        let collision = flat
            .keys()
            .filter(|path| has_descendant(flat, path))
            .min()
            .cloned();
        let Some(path) = collision else {
            return Ok(());
        };
        flat.retain(|candidate, _| candidate != &path && !is_descendant(candidate, &path));
        conflicts.retain(|candidate| candidate != &path && !is_descendant(candidate, &path));

        let b = entry_at(store, base_tree, &path)?;
        let o = entry_at(store, ours_tree, &path)?;
        let t = entry_at(store, theirs_tree, &path)?;

        let conflict = Conflict {
            origin,
            base: unwrap_conflict_base(store, b.as_ref())?,
            current: conflict_side(o.as_ref())?,
            other: conflict_side(t.as_ref())?,
        };
        let id = store.put(&conflict.encode()?)?;
        flat.insert(
            path.clone(),
            Entry {
                kind: EntryKind::Conflict,
                target: id,
            },
        );
        conflicts.insert(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::store::MemoryStore;

    fn store_tree(store: &MemoryStore, entries: &[(&[u8], EntryKind, &[u8])]) -> ObjectId {
        let mut flat = BTreeMap::new();
        for &(path, kind, content) in entries {
            let target = store_file(
                store,
                HashAlgorithm::Sha384,
                content,
                &ChunkerParams::default(),
            )
            .unwrap();
            flat.insert(path.to_vec(), Entry { kind, target });
        }
        build_tree(store, &flat).unwrap()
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

        let res = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &base,
            &ours,
            &theirs,
            ConflictOrigin::Merge,
        )
        .unwrap();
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

        let res = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &base,
            &ours,
            &theirs,
            ConflictOrigin::Rebase,
        )
        .unwrap();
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

        let res = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &base,
            &ours,
            &theirs,
            ConflictOrigin::Merge,
        )
        .unwrap();
        assert_eq!(res.conflicts, vec![b"foo".to_vec()]);
        let flat = flatten_tree(&store, &res.tree).unwrap();
        assert_eq!(flat.len(), 1);
        assert_eq!(flat[b"foo".as_slice()].kind, EntryKind::Conflict);
    }

    #[test]
    fn large_binary_merge_rejects_via_prefix_without_loading_all_chunks() {
        use std::cell::Cell;

        struct CountingStore {
            inner: MemoryStore,
            gets: Cell<usize>,
        }

        impl ObjectStore for CountingStore {
            fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
                self.inner.put(encoded)
            }
            fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
                self.gets.set(self.gets.get() + 1);
                self.inner.get(id)
            }
            fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
                self.inner.contains(id)
            }
        }

        let store = CountingStore {
            inner: MemoryStore::new(HashAlgorithm::Sha384),
            gets: Cell::new(0),
        };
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

        store.gets.set(0);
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
        assert!(
            store.gets.get() <= 6,
            "expected prefix short-circuit, got {} store.get calls",
            store.gets.get()
        );
    }
}
