use std::collections::{HashMap, HashSet};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel_test_support::CountingStore;

use super::{ancestors_of_bounded_cached, ancestors_of_cached};
use crate::commands::integrate::discover_stack_branches_with_cache;

fn empty_tree(store: &CountingStore<MemoryStore>) -> ObjectId {
    let tree = Tree::new(Vec::new()).expect("empty tree");
    store
        .put(&tree.encode().expect("encode tree"))
        .expect("put tree")
}

fn commit(
    store: &CountingStore<MemoryStore>,
    tree: &ObjectId,
    parents: Vec<ObjectId>,
    desc: &str,
    time: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId::random().expect("change id"),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: desc.as_bytes().to_vec(),
        time,
    };
    store
        .put(&change.encode().expect("encode change"))
        .expect("put change")
}

#[test]
fn ancestors_of_bounded_cached_stops_at_boundary_on_linear_and_diamond_dags() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let tree = empty_tree(&store);

    // Build a 150-commit trunk history.
    let mut trunk_commits = Vec::new();
    let mut prev = commit(&store, &tree, Vec::new(), "root", 1);
    trunk_commits.push(prev.clone());
    for i in 2..=150u64 {
        prev = commit(&store, &tree, vec![prev], &format!("trunk-{i}"), i);
        trunk_commits.push(prev.clone());
    }
    let trunk_tip = prev;

    // Build a diamond stack above trunk: trunk -> base -> {left, right} -> merge.
    let base = commit(&store, &tree, vec![trunk_tip.clone()], "base", 200);
    let left = commit(&store, &tree, vec![base.clone()], "left", 201);
    let right = commit(&store, &tree, vec![base.clone()], "right", 202);
    let merge = commit(
        &store,
        &tree,
        vec![left.clone(), right.clone()],
        "merge",
        203,
    );

    let mut cache = HashMap::new();
    let trunk_anc = ancestors_of_cached(&store, [trunk_tip], &mut cache).expect("trunk anc");
    assert_eq!(trunk_anc.len(), 150);

    // Reset counts and walk from `merge` bounded by `trunk_anc`.
    store.reset();
    let bounded = ancestors_of_bounded_cached(&store, [merge.clone()], &trunk_anc, &mut cache)
        .expect("bounded walk");
    assert_eq!(
        bounded,
        HashSet::from([base, left, right, merge]),
        "bounded walk must return exact stack subgraph above trunk"
    );
    assert_eq!(
        store.get_count(),
        4,
        "only the 4 commits above trunk should be read"
    );
    for t in &trunk_commits {
        assert_eq!(
            store.get_count_for(t),
            0,
            "commits at or below trunk must not be decoded during bounded walk"
        );
    }
}

#[test]
fn discover_stack_branches_with_cache_decodes_each_reachable_change_at_most_once() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let tree = empty_tree(&store);

    let mut trunk = commit(&store, &tree, Vec::new(), "root", 1);
    for i in 2..=120u64 {
        trunk = commit(&store, &tree, vec![trunk], &format!("trunk-{i}"), i);
    }

    let mut branches = vec![(b"main".to_vec(), trunk.clone())];

    // 15 unrelated local branches off trunk.
    for b in 0..15u64 {
        let mut tip = trunk.clone();
        for step in 0..3u64 {
            tip = commit(
                &store,
                &tree,
                vec![tip],
                &format!("unrelated-{b}-{step}"),
                1000 + b * 10 + step,
            );
        }
        branches.push((format!("unrelated/{b}").into_bytes(), tip));
    }

    // 4-branch diamond stack above trunk.
    let s1 = commit(&store, &tree, vec![trunk.clone()], "s1", 500);
    let s2_b = commit(&store, &tree, vec![s1.clone()], "s2-b", 501);
    let s2_a = commit(&store, &tree, vec![s1.clone()], "s2-a", 502);
    let s3 = commit(&store, &tree, vec![s2_b.clone(), s2_a.clone()], "s3", 503);
    let wc = commit(&store, &tree, vec![s3.clone()], "wc", 504);

    branches.push((b"stack/1".to_vec(), s1.clone()));
    branches.push((b"stack/2b".to_vec(), s2_b.clone()));
    branches.push((b"stack/2a".to_vec(), s2_a.clone()));
    branches.push((b"stack/3".to_vec(), s3.clone()));

    let view = View::new(wc.clone(), branches).expect("view");
    store.reset();

    let discovered =
        discover_stack_branches_with_cache(&store, &view, &wc, &[trunk], false, |name| {
            name == b"main"
        })
        .expect("discover");

    let names: Vec<&str> = discovered
        .branches
        .iter()
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(names.first().copied(), Some("stack/1"));
    assert_eq!(names.last().copied(), Some("stack/3"));
    assert_eq!(names.len(), 4);

    // Every reachable Change (120 trunk + 45 unrelated + 4 stack + 1 wc = 170)
    // must be read from the store at most once.
    assert_eq!(
        store.get_count(),
        170,
        "shared Change cache must decode each reachable Change at most once"
    );
    assert_eq!(discovered.changes.len(), 170);
}
