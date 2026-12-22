//! Local 3-way tree merger built on top of [`crate::wc::merge::merge_text`].
//!
//! Merges `(base, ours, theirs)` canonical [`Tree`] objects deterministically:
//! - Non-overlapping UTF-8 text edits merge cleanly.
//! - Overlapping text edits, binary files, mode mismatches, symlinks,
//!   add/add, modify/delete, and file/directory collisions are recorded as
//!   first-class [`EntryKind::Conflict`] entries in the resulting [`Tree`].

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ConflictOrigin, ConflictSide, EntryKind, MultiConflict, Tree};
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

/// Returns all conflicted paths found in `tree_id`, sorted.
pub fn conflict_paths(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<Vec<Vec<u8>>, CliError> {
    let flat = flatten_tree(store, tree_id)?;
    Ok(flat
        .into_iter()
        .filter(|(_, entry)| entry.kind == EntryKind::Conflict)
        .map(|(path, _)| path)
        .collect())
}

/// Performs a deterministic 3-way merge of `ours_tree` and `theirs_tree`
/// relative to `base_tree`, recording unresolved paths as [`MultiConflict`]
/// (or `pqvcs/conflict/v1` when 3-term) objects with `origin`.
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
            conflicts: conflict_paths(store, ours_tree)?,
        });
    }
    if ours_tree == base_tree {
        return Ok(TreeMergeResult {
            tree: theirs_tree.clone(),
            conflicts: conflict_paths(store, theirs_tree)?,
        });
    }
    if theirs_tree == base_tree {
        return Ok(TreeMergeResult {
            tree: ours_tree.clone(),
            conflicts: conflict_paths(store, ours_tree)?,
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
                if entry.kind == EntryKind::Conflict {
                    conflicts.insert(path.to_vec());
                }
                result_flat.insert(path.to_vec(), entry.clone());
            }
            continue;
        }
        if o == b {
            if let Some(entry) = t {
                if entry.kind == EntryKind::Conflict {
                    conflicts.insert(path.to_vec());
                }
                result_flat.insert(path.to_vec(), entry.clone());
            }
            continue;
        }
        if t == b {
            if let Some(entry) = o {
                if entry.kind == EntryKind::Conflict {
                    conflicts.insert(path.to_vec());
                }
                result_flat.insert(path.to_vec(), entry.clone());
            }
            continue;
        }

        let base_expr = entry_to_expr(store, b)?;
        let ours_expr = entry_to_expr(store, o)?;
        let theirs_expr = entry_to_expr(store, t)?;
        let mut composed = compose_exprs(base_expr, ours_expr.clone(), theirs_expr.clone());

        // Guard against crisscross / opposing-resolution cancellation: when the
        // base is a conflict (e.g. a virtual merge base `A + B - O`) and `ours`
        // and `theirs` are distinct clean entries (`A` and `B`), pure algebraic
        // cancellation produces `O`, which would silently drop both edits.
        if b.is_some_and(|e| e.kind == EntryKind::Conflict)
            && composed.bases.is_empty()
            && composed.adds.len() == 1
        {
            if let (Some(only), Some(o_side), Some(t_side)) = (
                composed.adds.first(),
                (ours_expr.bases.is_empty())
                    .then(|| ours_expr.adds.first())
                    .flatten(),
                (theirs_expr.bases.is_empty())
                    .then(|| theirs_expr.adds.first())
                    .flatten(),
            ) {
                if only != o_side && only != t_side {
                    composed = ConflictExpr {
                        bases: vec![only.clone()],
                        adds: vec![o_side.clone(), t_side.clone()],
                    };
                }
            }
        }

        match resolve_expr(store, hash_alg, composed, origin, true)? {
            MergedPath::Absent => {}
            MergedPath::Clean(entry) => {
                result_flat.insert(path.to_vec(), entry);
            }
            MergedPath::Conflict(entry) => {
                result_flat.insert(path.to_vec(), entry);
                conflicts.insert(path.to_vec());
            }
        }
    }

    collapse_collisions(
        store,
        hash_alg,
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConflictExpr {
    bases: Vec<ConflictSide>,
    adds: Vec<ConflictSide>,
}

enum MergedPath {
    Absent,
    Clean(Entry),
    Conflict(Entry),
}

fn entry_to_expr(store: &dyn ObjectStore, entry: Option<&Entry>) -> Result<ConflictExpr, CliError> {
    match entry {
        None => Ok(ConflictExpr {
            bases: Vec::new(),
            adds: vec![ConflictSide::absent()],
        }),
        Some(entry) if entry.kind == EntryKind::Conflict => {
            let mc =
                MultiConflict::decode_any(&store.get(&entry.target)?).map_err(KernelError::from)?;
            Ok(ConflictExpr {
                bases: mc.bases,
                adds: mc.adds,
            })
        }
        Some(entry) => Ok(ConflictExpr {
            bases: Vec::new(),
            adds: vec![ConflictSide::entry(entry.kind, entry.target.clone())],
        }),
    }
}

fn compose_exprs(base: ConflictExpr, ours: ConflictExpr, theirs: ConflictExpr) -> ConflictExpr {
    let mut bases = ours.bases;
    bases.extend(theirs.bases);
    bases.extend(base.adds);

    let mut adds = ours.adds;
    adds.extend(theirs.adds);
    adds.extend(base.bases);

    let mut remaining_bases = bases;
    let mut remaining_adds = Vec::with_capacity(adds.len());
    for add in adds {
        if let Some(pos) = remaining_bases.iter().position(|b| b == &add) {
            remaining_bases.remove(pos);
        } else {
            remaining_adds.push(add);
        }
    }

    ConflictExpr {
        bases: remaining_bases,
        adds: remaining_adds,
    }
}

fn side_to_merged_path(side: &ConflictSide) -> Result<MergedPath, CliError> {
    match (side.kind, &side.target) {
        (None, None) => Ok(MergedPath::Absent),
        (Some(kind), Some(target)) if kind != EntryKind::Conflict => Ok(MergedPath::Clean(Entry {
            kind,
            target: target.clone(),
        })),
        _ => Err(KernelError::InvalidParams("invalid conflict side").into()),
    }
}

fn resolve_expr(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    expr: ConflictExpr,
    origin: ConflictOrigin,
    allow_text_merge: bool,
) -> Result<MergedPath, CliError> {
    if expr.bases.is_empty() {
        if let [only] = expr.adds.as_slice() {
            return side_to_merged_path(only);
        }
    }

    if allow_text_merge {
        if let ([base], [ours, theirs]) = (expr.bases.as_slice(), expr.adds.as_slice()) {
            if ours == theirs {
                return side_to_merged_path(ours);
            }
            if let Some(merged_entry) = try_merge_text_sides(store, hash_alg, base, ours, theirs)? {
                return Ok(MergedPath::Clean(merged_entry));
            }
        }
    }

    let conflict = MultiConflict {
        origin,
        bases: expr.bases,
        adds: expr.adds,
    };
    let id = store.put(&conflict.encode_minimal()?)?;
    Ok(MergedPath::Conflict(Entry {
        kind: EntryKind::Conflict,
        target: id,
    }))
}

fn try_merge_text_sides(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    base: &ConflictSide,
    ours: &ConflictSide,
    theirs: &ConflictSide,
) -> Result<Option<Entry>, CliError> {
    let (
        (Some(b_kind), Some(b_target)),
        (Some(o_kind), Some(o_target)),
        (Some(t_kind), Some(t_target)),
    ) = (
        (base.kind, &base.target),
        (ours.kind, &ours.target),
        (theirs.kind, &theirs.target),
    )
    else {
        return Ok(None);
    };
    if o_kind != b_kind
        || o_kind != t_kind
        || !matches!(o_kind, EntryKind::File | EntryKind::Executable)
    {
        return Ok(None);
    }
    let b_bytes = read_file(store, b_target)?;
    let o_bytes = read_file(store, o_target)?;
    let t_bytes = read_file(store, t_target)?;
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
                kind: o_kind,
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

#[allow(clippy::too_many_arguments)]
fn collapse_collisions(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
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

        let composed = compose_exprs(
            entry_to_expr(store, b.as_ref())?,
            entry_to_expr(store, o.as_ref())?,
            entry_to_expr(store, t.as_ref())?,
        );
        match resolve_expr(store, hash_alg, composed, origin, false)? {
            MergedPath::Absent => {}
            MergedPath::Clean(entry) => {
                flat.insert(path, entry);
            }
            MergedPath::Conflict(entry) => {
                flat.insert(path.clone(), entry);
                conflicts.insert(path);
            }
        }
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
            let c = MultiConflict::decode_any(&store.get(&entry.target).unwrap()).unwrap();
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
    fn composes_three_way_conflict_into_multi_conflict_v2() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let base = store_tree(&store, &[(b"a.txt", EntryKind::File, b"base\n")]);
        let branch_a = store_tree(&store, &[(b"a.txt", EntryKind::File, b"branch-a\n")]);
        let branch_b = store_tree(&store, &[(b"a.txt", EntryKind::File, b"branch-b\n")]);
        let branch_c = store_tree(&store, &[(b"a.txt", EntryKind::File, b"branch-c\n")]);

        let ab = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &base,
            &branch_a,
            &branch_b,
            ConflictOrigin::Merge,
        )
        .unwrap();
        assert_eq!(ab.conflicts, vec![b"a.txt".to_vec()]);

        let abc = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &base,
            &ab.tree,
            &branch_c,
            ConflictOrigin::Merge,
        )
        .unwrap();
        assert_eq!(abc.conflicts, vec![b"a.txt".to_vec()]);
        let flat = flatten_tree(&store, &abc.tree).unwrap();
        let raw = store.get(&flat[b"a.txt".as_slice()].target).unwrap();
        assert!(raw.starts_with(b"pqvcs/conflict/v2\0"));
        let mc = MultiConflict::decode_any(&raw).unwrap();
        assert_eq!(mc.bases.len(), 2);
        assert_eq!(mc.adds.len(), 3);
    }

    #[test]
    fn cancels_matching_terms_and_collapses_when_resolved() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let base = store_tree(&store, &[(b"a.txt", EntryKind::File, b"base\n")]);
        let main_t = store_tree(&store, &[(b"a.txt", EntryKind::File, b"main\n")]);
        let c1 = store_tree(&store, &[(b"a.txt", EntryKind::File, b"c1\n")]);
        let c2 = store_tree(&store, &[(b"a.txt", EntryKind::File, b"c2\n")]);

        // Rebase c1 onto main -> conflict (main + c1 - base).
        let c1_rebased = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &base,
            &main_t,
            &c1,
            ConflictOrigin::Rebase,
        )
        .unwrap();
        assert_eq!(c1_rebased.conflicts, vec![b"a.txt".to_vec()]);

        // Rebase c2 onto c1_rebased -> (main + c1 - base) + c2 - c1 = main + c2 - base.
        let c2_rebased = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &c1,
            &c1_rebased.tree,
            &c2,
            ConflictOrigin::Rebase,
        )
        .unwrap();
        assert_eq!(c2_rebased.conflicts, vec![b"a.txt".to_vec()]);
        let flat = flatten_tree(&store, &c2_rebased.tree).unwrap();
        let mc = MultiConflict::decode_any(&store.get(&flat[b"a.txt".as_slice()].target).unwrap())
            .unwrap();
        assert_eq!(mc.bases.len(), 1);
        assert_eq!(mc.adds.len(), 2);

        // Now resolve c1_rebased to a clean tree `resolved` and replay a child that
        // inherited c1_rebased's conflict unchanged -> collapses to `resolved` cleanly!
        let resolved = store_tree(&store, &[(b"a.txt", EntryKind::File, b"resolved\n")]);
        let replayed = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &c1_rebased.tree,
            &resolved,
            &c1_rebased.tree,
            ConflictOrigin::Rebase,
        )
        .unwrap();
        assert!(replayed.conflicts.is_empty());
        assert_eq!(replayed.tree, resolved);
    }
}
