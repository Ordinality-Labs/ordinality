//! Unit and regression tests for commit-graph-backed and cold-fallback
//! merge-base LCA resolution.

use std::collections::{HashMap, HashSet};

use pqvcs_cli_core::commit_graph::CommitGraphCache;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_test_support::CountingStore;

use super::merge_base::{find_lcas_cold_bfs, find_lcas_with_cache};
use super::{empty_tree_id, load_change, merge_base_tree};
use crate::revset;
use crate::wc::tree::TreeCache;

fn put_tree_with_file(store: &dyn ObjectStore, name: &[u8], body: &[u8]) -> ObjectId {
    let blob_id = store
        .put(
            &Blob {
                content: body.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let tree = Tree::new(vec![TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::File,
        target: blob_id,
    }])
    .unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn put_change(
    store: &dyn ObjectStore,
    tree: &ObjectId,
    parents: Vec<ObjectId>,
    seq: u64,
) -> ObjectId {
    let mut raw_id = [0u8; 16];
    raw_id[..8].copy_from_slice(&seq.to_le_bytes());
    let change = Change {
        id: ChangeId(raw_id),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: format!("rev-{seq}").into_bytes(),
        time: seq,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

/// Brute-force reference LCA oracle matching the pre-optimization algorithm.
fn reference_find_lcas(store: &dyn ObjectStore, a: &ObjectId, b: &ObjectId) -> Vec<ObjectId> {
    let anc_a = revset::ancestors_of_with(store, [a.clone()]).unwrap();
    let anc_b = revset::ancestors_of_with(store, [b.clone()]).unwrap();
    let common: HashSet<ObjectId> = anc_a.intersection(&anc_b).cloned().collect();
    if common.is_empty() {
        return Vec::new();
    }
    let mut non_lca = HashSet::new();
    for rev in &common {
        let change = load_change(store, rev).unwrap();
        for parent in change.parents {
            if common.contains(&parent) {
                non_lca.insert(parent);
            }
        }
    }
    let mut lcas: Vec<ObjectId> = common.difference(&non_lca).cloned().collect();
    lcas.sort_by(|x, y| x.digest().cmp(y.digest()));
    lcas
}

#[test]
fn warm_and_cold_lca_match_brute_force_oracle_across_all_dag_shapes() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let empty = empty_tree_id(&store).unwrap();
    let t_a = put_tree_with_file(&store, b"a.txt", b"from-a\n");
    let t_b = put_tree_with_file(&store, b"b.txt", b"from-b\n");

    // 1. Linear + asymmetric diamond + shortcut path (tests dominated common candidate):
    let r0 = put_change(&store, &empty, vec![], 1);
    let p1 = put_change(&store, &empty, vec![r0.clone()], 2);
    let p2 = put_change(&store, &empty, vec![p1.clone()], 3);
    let c1 = put_change(&store, &t_a, vec![p2.clone()], 4);
    let x = put_change(&store, &t_a, vec![r0.clone()], 5);
    let y = put_change(&store, &t_b, vec![r0.clone()], 6);
    // Both `short_a` and `short_b` have `c1` as direct parent AND reach `r0` via `x`/`y`:
    let short_a = put_change(&store, &t_a, vec![c1.clone(), x.clone()], 7);
    let short_b = put_change(&store, &t_b, vec![c1.clone(), y.clone()], 8);

    // 2. Criss-cross merge (2 incomparable LCAs: `cc_a` and `cc_b`):
    let cc_a = put_change(&store, &t_a, vec![c1.clone()], 9);
    let cc_b = put_change(&store, &t_b, vec![c1.clone()], 10);
    let cc_m1 = put_change(&store, &t_a, vec![cc_a.clone(), cc_b.clone()], 11);
    let cc_m2 = put_change(&store, &t_b, vec![cc_b.clone(), cc_a.clone()], 12);

    // 3. Disjoint root:
    let d0 = put_change(&store, &empty, vec![], 13);
    let d1 = put_change(&store, &t_a, vec![d0.clone()], 14);

    let all = vec![
        r0, p1, p2, c1, x, y, short_a, short_b, cc_a, cc_b, cc_m1, cc_m2, d0, d1,
    ];

    let mut graph = CommitGraphCache::new_ephemeral(HashAlgorithm::Sha384);
    graph.ingest_revisions(&store, all.iter(), None).unwrap();
    let mut warm_cache = TreeCache::new(&store);
    warm_cache.set_commit_graph(graph);

    let mut cold_cache = TreeCache::new(&store);

    for a in &all {
        for b in &all {
            let expected = reference_find_lcas(&store, a, b);

            let warm = find_lcas_with_cache(&mut warm_cache, a, b).unwrap();
            assert_eq!(warm, expected, "warm LCA mismatch for ({a:?}, {b:?})");

            let cold = find_lcas_with_cache(&mut cold_cache, a, b).unwrap();
            assert_eq!(cold, expected, "cold LCA mismatch for ({a:?}, {b:?})");

            let mut fresh_changes = HashMap::new();
            let cold_fresh = find_lcas_cold_bfs(&store, a, b, &mut fresh_changes).unwrap();
            assert_eq!(
                cold_fresh, expected,
                "fresh cold BFS mismatch for ({a:?}, {b:?})"
            );

            // Verify merge_base_tree parity between warm and cold caches.
            let warm_tree = merge_base_tree(&mut warm_cache, HashAlgorithm::Sha384, a, b).unwrap();
            let cold_tree = merge_base_tree(&mut cold_cache, HashAlgorithm::Sha384, a, b).unwrap();
            assert_eq!(
                warm_tree, cold_tree,
                "merge_base_tree mismatch for ({a:?}, {b:?})"
            );
        }
    }
}

#[test]
fn deep_history_warm_zero_ancestor_reads_and_cold_od_reads() {
    const HISTORY: usize = 2_000;
    const BRANCHES: usize = 20;
    const DIV_DEPTH: usize = 15;

    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let empty = empty_tree_id(&store).unwrap();

    let mut prev = put_change(&store, &empty, vec![], 1);
    for seq in 2..=(HISTORY as u64) {
        prev = put_change(&store, &empty, vec![prev], seq);
    }
    let base = prev;

    let mut tips = Vec::with_capacity(BRANCHES);
    let mut seq = (HISTORY as u64).saturating_add(1);
    for _ in 0..BRANCHES {
        let mut tip = base.clone();
        for _ in 0..DIV_DEPTH {
            tip = put_change(&store, &empty, vec![tip], seq);
            seq = seq.saturating_add(1);
        }
        tips.push(tip);
    }

    // 1. Warm CommitGraphCache: 0 ancestor Change reads during LCA lookup,
    //    at most 1 read total to fetch `base`'s Change.tree across all 20 branches!
    let mut graph = CommitGraphCache::new_ephemeral(HashAlgorithm::Sha384);
    graph
        .ingest_revisions(&store, std::iter::once(&base).chain(tips.iter()), None)
        .unwrap();
    let mut warm_cache = TreeCache::new(&store);
    warm_cache.set_commit_graph(graph);

    store.reset();
    for tip in &tips {
        let mb = merge_base_tree(&mut warm_cache, HashAlgorithm::Sha384, &base, tip).unwrap();
        assert_eq!(mb, empty);
    }
    assert!(
        store.get_count() <= 1,
        "warm CommitGraphCache must read 0 indexed ancestors (got {} reads; at most 1 for base.tree)",
        store.get_count()
    );

    // Repeated calls (including reversed `(tip, base)` order) hit the memo cache: 0 reads!
    store.reset();
    for tip in &tips {
        let mb = merge_base_tree(&mut warm_cache, HashAlgorithm::Sha384, tip, &base).unwrap();
        assert_eq!(mb, empty);
    }
    assert_eq!(
        store.get_count(),
        0,
        "memoized merge_base_tree calls must perform 0 store reads"
    );

    // 2. Cold fallback (no CommitGraphCache): O(d) reads per branch, never scanning
    //    the 2,000-commit history!
    let mut cold_cache = TreeCache::new(&store);
    store.reset();
    for tip in &tips {
        let mb = merge_base_tree(&mut cold_cache, HashAlgorithm::Sha384, &base, tip).unwrap();
        assert_eq!(mb, empty);
    }
    let cold_reads = store.get_count();
    // Each of the 20 branches has DIV_DEPTH commits + base + at most DIV_DEPTH
    // shared commits below base (cached across branches), far below HISTORY (2000).
    let expected_upper_bound = BRANCHES
        .saturating_mul(DIV_DEPTH)
        .saturating_add(DIV_DEPTH.saturating_mul(3));
    assert!(
        cold_reads <= expected_upper_bound,
        "cold fallback should perform O(d) reads (<= {expected_upper_bound}), got {cold_reads} (history={HISTORY})"
    );
}

#[test]
fn benchmark_merge_base_lca_10000_commits_20_branches() {
    const HISTORY: usize = 10_000;
    const BRANCHES: usize = 20;
    const DIV_DEPTH: usize = 20;

    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let empty = empty_tree_id(&store).unwrap();

    let mut prev = put_change(&store, &empty, vec![], 1);
    for seq in 2..=(HISTORY as u64) {
        prev = put_change(&store, &empty, vec![prev], seq);
    }
    let base = prev;

    let mut tips = Vec::with_capacity(BRANCHES);
    let mut seq = (HISTORY as u64).saturating_add(1);
    for _ in 0..BRANCHES {
        let mut tip = base.clone();
        for _ in 0..DIV_DEPTH {
            tip = put_change(&store, &empty, vec![tip], seq);
            seq = seq.saturating_add(1);
        }
        tips.push(tip);
    }

    // Baseline: old brute-force `reference_find_lcas` across all 20 branches.
    store.reset();
    let t_base = std::time::Instant::now();
    for tip in &tips {
        let lcas = reference_find_lcas(&store, &base, tip);
        assert_eq!(lcas, vec![base.clone()]);
    }
    let base_time = t_base.elapsed();
    let base_gets = store.get_count();

    // Post-fix (warm CommitGraphCache): index once, then resolve all 20 branches.
    let mut graph = CommitGraphCache::new_ephemeral(HashAlgorithm::Sha384);
    graph
        .ingest_revisions(&store, std::iter::once(&base).chain(tips.iter()), None)
        .unwrap();
    let mut warm_cache = TreeCache::new(&store);
    warm_cache.set_commit_graph(graph);

    store.reset();
    let t_warm = std::time::Instant::now();
    for tip in &tips {
        let mb = merge_base_tree(&mut warm_cache, HashAlgorithm::Sha384, &base, tip).unwrap();
        assert_eq!(mb, empty);
    }
    let warm_time = t_warm.elapsed();
    let warm_gets = store.get_count();
    assert!(warm_gets <= 1);

    // Post-fix (cold fallback, no CommitGraphCache): O(d) reads across 20 branches.
    let mut cold_cache = TreeCache::new(&store);
    store.reset();
    let t_cold = std::time::Instant::now();
    for tip in &tips {
        let mb = merge_base_tree(&mut cold_cache, HashAlgorithm::Sha384, &base, tip).unwrap();
        assert_eq!(mb, empty);
    }
    let cold_time = t_cold.elapsed();
    let cold_gets = store.get_count();
    assert!(cold_gets < HISTORY);

    eprintln!(
        "merge-base LCA benchmark H={HISTORY}, branches={BRANCHES}, d={DIV_DEPTH}: \
         baseline=({base_gets} gets, {base_time:?}), \
         warm=({warm_gets} gets, {warm_time:?}), \
         cold=({cold_gets} gets, {cold_time:?})"
    );
}
