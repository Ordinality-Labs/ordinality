use std::collections::BTreeMap;

use pqvcs_cli_core::tree_path::lookup_cached;
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_core::wc::state::WcState;

#[cfg(debug_assertions)]
use super::record_flatten_tree_call;
use super::{
    is_special_path_state, join, validate_ord_tree_budget_cached, CliError, Entry, EntryKind,
    ObjectId, ObjectStore, TreeBudget, TreeCache,
};

#[doc(hidden)]
pub fn flatten_tree(
    object_store: &dyn ObjectStore,
    tree: &ObjectId,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    #[cfg(debug_assertions)]
    record_flatten_tree_call();
    let mut cache = TreeCache::new(object_store);
    flatten_tree_cached(&mut cache, tree, prefix, out)
}

#[doc(hidden)]
pub fn flatten_tree_cached(
    cache: &mut TreeCache<'_>,
    tree: &ObjectId,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    validate_ord_tree_budget_cached(cache, tree, prefix)?;
    let mut budget = TreeBudget::default();
    let mut work = vec![(tree.clone(), prefix.to_vec())];
    while let Some((tree_id, dir_prefix)) = work.pop() {
        let tree = cache.load(&tree_id)?;
        budget.enter(&tree, &dir_prefix)?;
        let mut subdirs = Vec::new();
        for entry in tree.entries() {
            let path = join(&dir_prefix, &entry.name);
            out.insert(
                path.clone(),
                Entry {
                    kind: entry.kind,
                    target: entry.target.clone(),
                },
            );
            if entry.kind == EntryKind::Directory {
                subdirs.push((entry.target.clone(), path));
            }
        }
        work.extend(subdirs.into_iter().rev());
    }
    Ok(())
}

pub(super) fn prune_stale_special_records(
    object_store: &dyn ObjectStore,
    tree: &ObjectId,
    state: &mut WcState,
) -> Result<bool, CliError> {
    let mut cache = TreeCache::new(object_store);
    let folding = NameFolding::default();
    let mut stale: Vec<Vec<u8>> = Vec::new();
    for (path, record) in &state.records {
        if !is_special_path_state(&record.state) {
            continue;
        }
        let actual = if path.is_empty() {
            None
        } else {
            let comps: Vec<Vec<u8>> = path.split(|&b| b == b'/').map(<[u8]>::to_vec).collect();
            lookup_cached(&mut cache, tree, &comps, folding)?
        };
        let actual_ref = actual.as_ref().map(|(kind, id)| (*kind, id));
        if actual_ref != record.state.entry_ref() {
            stale.push(path.to_vec());
        }
    }
    if stale.is_empty() {
        return Ok(false);
    }
    for path in stale {
        state.records.remove(&path);
    }
    Ok(true)
}
