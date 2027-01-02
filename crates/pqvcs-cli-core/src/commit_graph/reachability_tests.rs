use std::collections::{HashSet, VecDeque};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel_test_support::CountingStore;

use super::{AncestorFrontier, CommitGraphCache};

fn empty_tree(store: &dyn ObjectStore) -> ObjectId {
    store.put(&Tree::empty().encode().unwrap()).unwrap()
}

fn put_change(
    store: &dyn ObjectStore,
    tree: &ObjectId,
    parents: Vec<ObjectId>,
    time: u64,
    nonce: u64,
) -> ObjectId {
    let mut id_bytes = [0u8; 16];
    id_bytes[..8].copy_from_slice(&nonce.to_le_bytes());
    let change = Change {
        id: ChangeId(id_bytes),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: format!("rev-{nonce}").into_bytes(),
        time,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

fn reference_ancestors(store: &dyn ObjectStore, roots: &[&ObjectId]) -> HashSet<ObjectId> {
    let mut seen = HashSet::new();
    let mut queue = VecDeque::new();
    for &root in roots {
        if seen.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }
    while let Some(cur) = queue.pop_front() {
        let change = Change::decode(&store.get(&cur).unwrap()).unwrap();
        for p in change.parents {
            if seen.insert(p.clone()) {
                queue.push_back(p);
            }
        }
    }
    seen
}

#[test]
fn ancestors_excluding_matches_reference_across_diamond_merge_and_clock_skew() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let tree = empty_tree(&store);

    // Deliberately invert timestamps (parents newer than children) to confirm
    // generation-ordered pruning is completely independent of commit timestamps.
    let r0 = put_change(&store, &tree, vec![], 10_000, 1);
    let a1 = put_change(&store, &tree, vec![r0.clone()], 9_000, 2);
    let a2 = put_change(&store, &tree, vec![a1.clone()], 8_000, 3);
    let b1 = put_change(&store, &tree, vec![r0.clone()], 9_500, 4);
    let b2 = put_change(&store, &tree, vec![b1.clone()], 7_000, 5);
    let m1 = put_change(&store, &tree, vec![a2.clone(), b2.clone()], 6_000, 6);
    let top = put_change(&store, &tree, vec![m1.clone()], 5_000, 7);
    let side = put_change(&store, &tree, vec![a1.clone()], 4_000, 8);
    let side_top = put_change(&store, &tree, vec![side.clone()], 3_000, 9);

    let all = [&r0, &a1, &a2, &b1, &b2, &m1, &top, &side, &side_top];
    let mut graph = CommitGraphCache::new([2u8; 16], HashAlgorithm::Sha384);

    for &upper in &all {
        for &excluded in &all {
            let expected: HashSet<ObjectId> = reference_ancestors(&store, &[upper])
                .into_iter()
                .filter(|id| !reference_ancestors(&store, &[excluded]).contains(id))
                .collect();
            let actual = graph
                .ancestors_excluding(&store, [upper], [excluded], None)
                .unwrap();
            assert_eq!(actual, expected, "mismatch for {excluded:?}..{upper:?}");
        }
    }

    // Multiple upper and multiple excluded roots.
    let upper_multi = [&top, &side_top];
    let excluded_multi = [&a2, &b1];
    let expected_multi: HashSet<ObjectId> = reference_ancestors(&store, &upper_multi)
        .into_iter()
        .filter(|id| !reference_ancestors(&store, &excluded_multi).contains(id))
        .collect();
    let actual_multi = graph
        .ancestors_excluding(&store, upper_multi, excluded_multi, None)
        .unwrap();
    assert_eq!(actual_multi, expected_multi);

    // Empty excluded roots equals full ancestor set.
    let expected_all = reference_ancestors(&store, &[&top]);
    let actual_all = graph
        .ancestors_excluding(&store, [&top], std::iter::empty::<&ObjectId>(), None)
        .unwrap();
    assert_eq!(actual_all, expected_all);

    // Empty upper roots equals empty set.
    let actual_empty = graph
        .ancestors_excluding(&store, std::iter::empty::<&ObjectId>(), [&top], None)
        .unwrap();
    assert!(actual_empty.is_empty());
}

#[test]
fn is_ancestor_of_any_and_frontier_match_reference_under_clock_skew() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let tree = empty_tree(&store);

    let r0 = put_change(&store, &tree, vec![], 5_000, 1);
    let m1 = put_change(&store, &tree, vec![r0.clone()], 4_000, 2);
    let m2 = put_change(&store, &tree, vec![m1.clone()], 3_000, 3);
    let f1 = put_change(&store, &tree, vec![m1.clone()], 6_000, 4);
    let f2 = put_change(&store, &tree, vec![f1.clone()], 2_000, 5);
    let merge = put_change(&store, &tree, vec![m2.clone(), f2.clone()], 1_000, 6);
    let local = put_change(&store, &tree, vec![merge.clone()], 500, 7);
    let orphan = put_change(&store, &tree, vec![], 9_999, 8);

    let heads = [&m2, &f1];
    let expected_ancestors = reference_ancestors(&store, &heads);

    let mut graph = CommitGraphCache::new([3u8; 16], HashAlgorithm::Sha384);
    let mut frontier = AncestorFrontier::new(
        CommitGraphCache::new([3u8; 16], HashAlgorithm::Sha384),
        &store,
        heads.iter().map(|id| (*id).clone()),
        None,
    )
    .unwrap();

    // Check in mixed orders (high-to-low, low-to-high, and repeated) to test
    // incremental frontier advancement and memoization.
    let query_order = [
        &local, &merge, &f2, &m2, &f1, &m1, &r0, &orphan, &m2, &local, &r0,
    ];
    for &target in &query_order {
        let expected = expected_ancestors.contains(target);
        let direct = graph
            .is_ancestor_of_any(&store, target, heads.iter().copied(), None)
            .unwrap();
        let incremental = frontier.contains(target);
        assert_eq!(
            direct, expected,
            "is_ancestor_of_any mismatch for {target:?}"
        );
        assert_eq!(
            incremental, expected,
            "AncestorFrontier mismatch for {target:?}"
        );
    }

    // Empty heads always returns false.
    let mut empty_frontier = AncestorFrontier::new(
        CommitGraphCache::new([3u8; 16], HashAlgorithm::Sha384),
        &store,
        std::iter::empty(),
        None,
    )
    .unwrap();
    assert!(!empty_frontier.contains(&r0));
    assert!(!graph
        .is_ancestor_of_any(&store, &r0, std::iter::empty::<&ObjectId>(), None)
        .unwrap());
}

#[test]
fn warm_cache_range_and_frontier_perform_zero_store_reads_on_deep_history() {
    const HISTORY: usize = 2_000;
    let store = CountingStore::new(MemoryStore::new(HashAlgorithm::Sha384));
    let tree = empty_tree(&store);

    let mut prev = put_change(&store, &tree, vec![], 1, 1);
    let mut chain = vec![prev.clone()];
    for seq in 2..=(HISTORY as u64) {
        prev = put_change(&store, &tree, vec![prev], seq, seq);
        chain.push(prev.clone());
    }
    let trunk = chain[HISTORY - 6].clone();
    let tip = chain[HISTORY - 1].clone();
    let old_tag = chain[10].clone();

    // Warm the cache once.
    let mut warm_graph = CommitGraphCache::new([4u8; 16], HashAlgorithm::Sha384);
    warm_graph
        .ingest_revisions(&store, [&tip, &trunk, &old_tag], None)
        .unwrap();

    // Reset counters and verify zero store reads for ancestors_excluding.
    store.reset();
    let range = warm_graph
        .ancestors_excluding(&store, [&tip], [&trunk], None)
        .unwrap();
    assert_eq!(store.get_count(), 0);
    assert_eq!(range.len(), 5);
    for rev in &chain[(HISTORY - 5)..HISTORY] {
        assert!(range.contains(rev));
    }
    assert!(!range.contains(&trunk));

    // Verify zero store reads for AncestorFrontier on top 10 commits.
    store.reset();
    let mut frontier = AncestorFrontier::new(
        warm_graph.clone(),
        &store,
        [trunk.clone(), old_tag.clone()],
        None,
    )
    .unwrap();
    for rev in &chain[(HISTORY - 5)..HISTORY] {
        assert!(!frontier.contains(rev));
    }
    for rev in &chain[(HISTORY - 10)..(HISTORY - 5)] {
        assert!(frontier.contains(rev));
    }
    assert_eq!(store.get_count(), 0);

    // Verify zero store reads for direct is_ancestor_of_any.
    store.reset();
    assert!(!warm_graph
        .is_ancestor_of_any(&store, &tip, [&trunk, &old_tag], None)
        .unwrap());
    assert!(warm_graph
        .is_ancestor_of_any(&store, &chain[HISTORY - 8], [&trunk, &old_tag], None)
        .unwrap());
    assert_eq!(store.get_count(), 0);
}

#[test]
#[ignore = "synthetic 50,000-commit benchmark; run with --ignored --nocapture"]
fn benchmark_50000_commits_before_and_after_generation_pruning() {
    use std::time::Instant;

    const HISTORY: usize = 50_000;
    const LOCAL_DELTA: usize = 5;
    let store = CountingStore::new(MemoryStore::new(HashAlgorithm::Sha384));
    let tree = empty_tree(&store);

    let mut prev = put_change(&store, &tree, vec![], 1, 1);
    let mut chain = Vec::with_capacity(HISTORY);
    chain.push(prev.clone());
    for seq in 2..=(HISTORY as u64) {
        prev = put_change(&store, &tree, vec![prev], seq, seq);
        chain.push(prev.clone());
    }
    let trunk = chain[HISTORY - LOCAL_DELTA - 1].clone();
    let tip = chain[HISTORY - 1].clone();
    let old_tag = chain[1_000].clone();

    let mut warm_graph = CommitGraphCache::new([5u8; 16], HashAlgorithm::Sha384);
    warm_graph
        .ingest_revisions(&store, [&tip, &trunk, &old_tag], None)
        .unwrap();

    // 1. Eager range `trunk()..@`: before (two full ancestor walks) vs after (ancestors_excluding).
    store.reset();
    let t0 = Instant::now();
    let upper = reference_ancestors(&store, &[&tip]);
    let lower = reference_ancestors(&store, &[&trunk]);
    let eager_range: HashSet<ObjectId> =
        upper.into_iter().filter(|id| !lower.contains(id)).collect();
    let before_range_ms = t0.elapsed().as_secs_f64() * 1_000.0;
    let before_range_gets = store.get_count();

    store.reset();
    let t1 = Instant::now();
    let pruned_range = warm_graph
        .ancestors_excluding(&store, [&tip], [&trunk], None)
        .unwrap();
    let after_range_ms = t1.elapsed().as_secs_f64() * 1_000.0;
    let after_range_gets = store.get_count();
    assert_eq!(eager_range, pruned_range);
    assert_eq!(after_range_gets, 0);

    // 2. Bounded `{immutable}` check for 10 displayed rows: before (full immutable() walk) vs after (AncestorFrontier).
    store.reset();
    let t2 = Instant::now();
    let eager_immutable = reference_ancestors(&store, &[&trunk, &old_tag]);
    let before_imm_flags: Vec<bool> = chain[(HISTORY - 10)..HISTORY]
        .iter()
        .rev()
        .map(|id| eager_immutable.contains(id))
        .collect();
    let before_imm_ms = t2.elapsed().as_secs_f64() * 1_000.0;
    let before_imm_gets = store.get_count();

    let frontier_graph = warm_graph.clone();
    store.reset();
    let t3 = Instant::now();
    let mut frontier = AncestorFrontier::new(
        frontier_graph,
        &store,
        [trunk.clone(), old_tag.clone()],
        None,
    )
    .unwrap();
    let after_imm_flags: Vec<bool> = chain[(HISTORY - 10)..HISTORY]
        .iter()
        .rev()
        .map(|id| frontier.contains(id))
        .collect();
    let after_imm_ms = t3.elapsed().as_secs_f64() * 1_000.0;
    let after_imm_gets = store.get_count();
    assert_eq!(before_imm_flags, after_imm_flags);
    assert_eq!(after_imm_gets, 0);

    eprintln!(
        "50,000-commit benchmark:\n  trunk()..@ range: before={before_range_ms:.2}ms ({before_range_gets} gets) -> after={after_range_ms:.3}ms ({after_range_gets} gets)\n  {{immutable}} -n 10: before={before_imm_ms:.2}ms ({before_imm_gets} gets) -> after={after_imm_ms:.3}ms ({after_imm_gets} gets)"
    );
}

#[test]
fn tree_cache_ancestry_helpers_match_reference_warm_and_cold() {
    use crate::wc::tree::TreeCache;

    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let tree = empty_tree(&store);

    let r0 = put_change(&store, &tree, vec![], 1_000, 1);
    let mut base = r0.clone();
    for seq in 2..=200u64 {
        base = put_change(&store, &tree, vec![base], 1_000 + seq, seq);
    }
    let fork_point = base.clone();
    for seq in 201..=205u64 {
        base = put_change(&store, &tree, vec![base], 1_000 + seq, seq);
    }
    let mut feat = fork_point.clone();
    let mut expected_feat_only = HashSet::new();
    for seq in 1..=5u64 {
        feat = put_change(&store, &tree, vec![feat], 2_000 + seq, 1_000 + seq);
        expected_feat_only.insert(feat.clone());
    }

    let mut graph = CommitGraphCache::new([3u8; 16], HashAlgorithm::Sha384);
    graph
        .ingest_revisions(&store, [&base, &feat], None)
        .unwrap();

    // Warm TreeCache: zero store reads for indexed commits.
    let mut warm = TreeCache::new(&store);
    warm.set_commit_graph(graph);
    store.reset();
    assert!(warm.is_ancestor_of_any(&fork_point, [&base]).unwrap());
    assert!(warm.is_ancestor_of_any(&fork_point, [&feat]).unwrap());
    assert!(!warm.is_ancestor_of_any(&base, [&feat]).unwrap());
    assert!(!warm.is_ancestor_of_any(&feat, [&base]).unwrap());
    let warm_diff = warm.ancestors_excluding([&feat], [&base]).unwrap();
    assert_eq!(warm_diff, expected_feat_only);
    assert_eq!(
        store.get_count(),
        0,
        "warm TreeCache ancestry queries must perform 0 store reads for indexed revisions"
    );

    // Cold TreeCache (no CommitGraphCache attached): identical results via ephemeral graph.
    let mut cold = TreeCache::new(&store);
    assert!(cold.is_ancestor_of_any(&fork_point, [&base]).unwrap());
    assert!(!cold.is_ancestor_of_any(&base, [&feat]).unwrap());
    let cold_diff = cold.ancestors_excluding([&feat], [&base]).unwrap();
    assert_eq!(cold_diff, expected_feat_only);
}
