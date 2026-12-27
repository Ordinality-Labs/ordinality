//! Ordinality tree traversal and `.gitattributes` discovery helpers.

use std::collections::HashMap;
use std::rc::Rc;

use pqvcs_cli_core::wc::tree::{join, TreeBudget, TreeCache, TreeStats};
use pqvcs_cli_core::CliError;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

#[derive(Clone, Debug)]
pub(super) struct OrdTreeAttrScan {
    pub(super) stats: TreeStats,
    /// Relative directory paths (empty for this subtree's root) and blob IDs
    /// of `.gitattributes` files inside this subtree, in deterministic order.
    pub(super) attr_files: Vec<(Vec<u8>, ObjectId)>,
}

#[cfg(debug_assertions)]
std::thread_local! {
    static ORD_ATTR_TREE_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_ord_attr_tree_decode() {
    ORD_ATTR_TREE_DECODES.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_ord_attr_tree_decodes() -> usize {
    ORD_ATTR_TREE_DECODES.with(|count| count.replace(0))
}

pub(super) fn append_child_attrs(
    out: &mut Vec<(Vec<u8>, ObjectId)>,
    child_name: &[u8],
    child_attrs: &[(Vec<u8>, ObjectId)],
) {
    for (rel_dir, blob_id) in child_attrs {
        let dir = if rel_dir.is_empty() {
            child_name.to_vec()
        } else {
            join(child_name, rel_dir)
        };
        out.push((dir, blob_id.clone()));
    }
}

pub(super) fn gitattributes_dir(path: &[u8]) -> Option<&[u8]> {
    if path == b".gitattributes" {
        Some(b"")
    } else {
        path.strip_suffix(b"/.gitattributes")
    }
}

/// Validates that the expanded Ordinality tree rooted at `root_id` fits within
/// [`TreeBudget`] while collecting `.gitattributes` entries in a single
/// post-order DAG traversal, memoizing per-subtree [`TreeStats`] and
/// `.gitattributes` findings in `cache`.
pub(super) fn scan_ord_tree(
    store: &dyn ObjectStore,
    root_id: &ObjectId,
    prefix: &[u8],
    cache: &mut HashMap<ObjectId, OrdTreeAttrScan>,
) -> Result<(), CliError> {
    scan_ord_tree_with(
        &mut |id| {
            #[cfg(debug_assertions)]
            record_ord_attr_tree_decode();
            Ok(Rc::new(
                Tree::decode(&store.get(id)?).map_err(KernelError::from)?,
            ))
        },
        root_id,
        prefix,
        cache,
    )
}

/// Like [`scan_ord_tree`], loading [`Tree`] objects through `tree_cache` so
/// trees already decoded during the working-copy scan (or earlier in the same
/// export) are reused without re-decoding from `store`, while still falling
/// back to `store.get` on LRU cache miss.
pub(super) fn scan_ord_tree_cached(
    tree_cache: &mut TreeCache<'_>,
    root_id: &ObjectId,
    prefix: &[u8],
    cache: &mut HashMap<ObjectId, OrdTreeAttrScan>,
) -> Result<(), CliError> {
    scan_ord_tree_with(
        &mut |id| {
            if let Some(tree) = tree_cache.get_cached(id) {
                return Ok(tree);
            }
            #[cfg(debug_assertions)]
            record_ord_attr_tree_decode();
            tree_cache.load(id)
        },
        root_id,
        prefix,
        cache,
    )
}

pub(super) fn scan_ord_tree_with(
    load_tree: &mut impl FnMut(&ObjectId) -> Result<Rc<Tree>, CliError>,
    root_id: &ObjectId,
    prefix: &[u8],
    cache: &mut HashMap<ObjectId, OrdTreeAttrScan>,
) -> Result<(), CliError> {
    struct Frame {
        id: ObjectId,
        parent_name: Option<Vec<u8>>,
        depth: usize,
        stats: TreeStats,
        attr_files: Vec<(Vec<u8>, ObjectId)>,
        pending_dirs: Vec<(Vec<u8>, ObjectId)>,
    }

    let initial_depth = if prefix.is_empty() {
        0
    } else {
        prefix.split(|&b| b == b'/').count()
    };
    if let Some(cached) = cache.get(root_id) {
        cached.stats.check_at(initial_depth, prefix.len())?;
        return Ok(());
    }
    let budget = TreeBudget::default();
    let mut enter =
        |id: ObjectId, parent_name: Option<Vec<u8>>, depth: usize| -> Result<Frame, CliError> {
            budget.check_depth(depth)?;
            let tree = load_tree(&id)?;
            let mut stats = TreeStats::default();
            let mut attr_files = Vec::new();
            let mut pending_dirs = Vec::new();
            for entry in tree.entries() {
                match entry.kind {
                    EntryKind::Directory => {
                        pending_dirs.push((entry.name.clone(), entry.target.clone()));
                    }
                    EntryKind::File | EntryKind::Executable if entry.name == b".gitattributes" => {
                        stats.add_entry(entry.name.len(), None)?;
                        attr_files.push((Vec::new(), entry.target.clone()));
                    }
                    _ => {
                        stats.add_entry(entry.name.len(), None)?;
                    }
                }
            }
            pending_dirs.reverse();
            Ok(Frame {
                id,
                parent_name,
                depth,
                stats,
                attr_files,
                pending_dirs,
            })
        };

    let mut stack = vec![enter(root_id.clone(), None, initial_depth)?];
    loop {
        let mut next_child = None;
        {
            let Some(frame) = stack.last_mut() else {
                return Ok(());
            };
            while let Some((name, child_id)) = frame.pending_dirs.pop() {
                let child_depth = frame.depth.saturating_add(1);
                budget.check_depth(child_depth)?;
                if let Some(child_scan) = cache.get(&child_id) {
                    child_scan.stats.check_at(child_depth, 0)?;
                    frame.stats.add_entry(name.len(), Some(child_scan.stats))?;
                    append_child_attrs(&mut frame.attr_files, &name, &child_scan.attr_files);
                    continue;
                }
                next_child = Some((name, child_id, child_depth));
                break;
            }
        }
        if let Some((name, child_id, child_depth)) = next_child {
            stack.push(enter(child_id, Some(name), child_depth)?);
            continue;
        }
        let Some(frame) = stack.pop() else {
            return Ok(());
        };
        let scan = OrdTreeAttrScan {
            stats: frame.stats,
            attr_files: frame.attr_files,
        };
        if let Some(parent) = stack.last_mut() {
            if let Some(name) = frame.parent_name {
                parent.stats.add_entry(name.len(), Some(scan.stats))?;
                append_child_attrs(&mut parent.attr_files, &name, &scan.attr_files);
            }
            cache.insert(frame.id, scan);
        } else {
            scan.stats.check_at(initial_depth, prefix.len())?;
            cache.insert(frame.id, scan);
            return Ok(());
        }
    }
}
