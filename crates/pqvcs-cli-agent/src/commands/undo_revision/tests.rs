use super::{select_before_tree, Canonical, Change, CliError, ObjectId, ObjectStore, TreeCache};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{ChangeId, Tree};
use pqvcs_kernel::store::MemoryStore;

fn call_select(
    store: &MemoryStore,
    cache: &mut TreeCache<'_>,
    id: &ObjectId,
    hex: &str,
    change: &Change,
    parent: Option<usize>,
) -> Result<ObjectId, CliError> {
    select_before_tree(
        store,
        cache,
        id,
        hex,
        change,
        parent,
        CliError::UndoRevision,
    )
}

#[test]
fn select_before_tree_handles_root_single_and_merge_parents() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let make_change = |parents: Vec<ObjectId>, tree: ObjectId| {
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents,
            predecessors: Vec::new(),
            tree,
            description: Vec::new(),
            time: 0,
        };
        let id = store.put(&change.encode().unwrap()).unwrap();
        (id, change)
    };
    let (p1_id, _) = make_change(Vec::new(), empty.clone());
    let (p2_id, _) = make_change(Vec::new(), empty.clone());
    let (root_id, root_change) = make_change(Vec::new(), empty.clone());
    let (single_id, single_change) = make_change(vec![p1_id.clone()], empty.clone());
    let (merge_id, merge_change) = make_change(vec![p1_id, p2_id], empty.clone());

    let mut cache = TreeCache::new(&store);
    // Root without --parent succeeds and seeds empty tree.
    assert!(call_select(&store, &mut cache, &root_id, "root", &root_change, None).is_ok());
    // Root with --parent fails.
    assert!(call_select(&store, &mut cache, &root_id, "root", &root_change, Some(1)).is_err());

    // Single parent with None or Some(1) succeeds; Some(0) and Some(2) fail.
    assert!(call_select(&store, &mut cache, &single_id, "s", &single_change, None).is_ok());
    assert!(call_select(&store, &mut cache, &single_id, "s", &single_change, Some(1)).is_ok());
    assert!(call_select(&store, &mut cache, &single_id, "s", &single_change, Some(0)).is_err());
    assert!(call_select(&store, &mut cache, &single_id, "s", &single_change, Some(2)).is_err());

    // Merge without --parent fails with actionable message mentioning --parent.
    let err = call_select(&store, &mut cache, &merge_id, "m", &merge_change, None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("--parent"), "{err}");
    // Merge with Some(1) and Some(2) succeeds; Some(0) and Some(3) fail.
    assert!(call_select(&store, &mut cache, &merge_id, "m", &merge_change, Some(1)).is_ok());
    assert!(call_select(&store, &mut cache, &merge_id, "m", &merge_change, Some(2)).is_ok());
    assert!(call_select(&store, &mut cache, &merge_id, "m", &merge_change, Some(0)).is_err());
    assert!(call_select(&store, &mut cache, &merge_id, "m", &merge_change, Some(3)).is_err());
}
