use std::collections::{HashMap, HashSet, VecDeque};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel_test_support::CountingStore;

use super::{collect_view_roots, CommitGraphCache};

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

fn make_view(wc: &ObjectId, branches: &[(&str, &ObjectId)], tags: &[(&str, &ObjectId)]) -> View {
    View::new_with_workspaces(
        wc.clone(),
        branches
            .iter()
            .map(|(n, id)| (n.as_bytes().to_vec(), (*id).clone()))
            .collect(),
        tags.iter()
            .map(|(n, id)| (n.as_bytes().to_vec(), (*id).clone()))
            .collect(),
        Vec::new(),
    )
    .unwrap()
}

/// Reference full-history parent -> sorted-children builder matching
/// `reachable_children_cached`.
fn reference_children(store: &dyn ObjectStore, view: &View) -> HashMap<ObjectId, Vec<ObjectId>> {
    let mut seen: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = VecDeque::new();
    for root in collect_view_roots(view) {
        if seen.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }
    let mut children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    while let Some(cur) = queue.pop_front() {
        let change = Change::decode(&store.get(&cur).unwrap()).unwrap();
        for p in change.parents {
            children.entry(p.clone()).or_default().push(cur.clone());
            if seen.insert(p.clone()) {
                queue.push_back(p);
            }
        }
    }
    for kids in children.values_mut() {
        kids.sort_by(|a, b| a.digest().cmp(b.digest()));
        kids.dedup();
    }
    children
}

fn reference_descendants(
    seeds: &[&ObjectId],
    children: &HashMap<ObjectId, Vec<ObjectId>>,
) -> HashSet<ObjectId> {
    let mut out = HashSet::new();
    let mut queue: VecDeque<ObjectId> = seeds.iter().map(|id| (*id).clone()).collect();
    while let Some(cur) = queue.pop_front() {
        if let Some(kids) = children.get(&cur) {
            for kid in kids {
                if out.insert(kid.clone()) {
                    queue.push_back(kid.clone());
                }
            }
        }
    }
    out
}

#[test]
fn strict_descendants_of_any_and_children_match_reference_on_linear_diamond_and_disjoint() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let tree = empty_tree(&store);

    // Deliberately invert timestamps so generation-based pruning is verified
    // independent of commit timestamps.
    let r0 = put_change(&store, &tree, vec![], 10_000, 1);
    let a1 = put_change(&store, &tree, vec![r0.clone()], 9_000, 2);
    let a2 = put_change(&store, &tree, vec![a1.clone()], 8_000, 3);
    let b1 = put_change(&store, &tree, vec![r0.clone()], 9_500, 4);
    let b2 = put_change(&store, &tree, vec![b1.clone()], 7_000, 5);
    let merge = put_change(&store, &tree, vec![a2.clone(), b2.clone()], 6_000, 6);
    let top = put_change(&store, &tree, vec![merge.clone()], 5_000, 7);
    let side = put_change(&store, &tree, vec![a1.clone()], 4_000, 8);
    let side_top = put_change(&store, &tree, vec![side.clone()], 3_000, 9);
    // Disjoint history root.
    let d0 = put_change(&store, &tree, vec![], 2_000, 10);
    let d1 = put_change(&store, &tree, vec![d0.clone()], 1_000, 11);

    let view = make_view(
        &top,
        &[("side", &side_top), ("disjoint", &d1)],
        &[("old", &r0)],
    );
    let ref_children = reference_children(&store, &view);

    let mut graph = CommitGraphCache::new([7u8; 16], HashAlgorithm::Sha384);

    // Empty target set.
    assert!(graph
        .strict_descendants_of_any(&store, &view, std::iter::empty::<&ObjectId>(), None)
        .unwrap()
        .is_empty());
    assert!(graph
        .children_above_min_generation(&store, &view, std::iter::empty::<&ObjectId>(), None)
        .unwrap()
        .is_empty());
    assert!(graph
        .direct_children_of_any(&store, &view, std::iter::empty::<&ObjectId>(), None)
        .unwrap()
        .is_empty());

    let cases: Vec<Vec<&ObjectId>> = vec![
        vec![&r0],
        vec![&a1],
        vec![&top],
        vec![&a2, &b2],
        vec![&a1, &a2], // nested targets: a2 is a strict descendant of a1
        vec![&a1, &top],
        vec![&a2, &d0], // disjoint roots
        vec![&b1, &side, &d0],
        vec![&merge, &side_top, &d1],
        vec![&a1, &a1], // duplicate target
    ];

    for targets in cases {
        let expected_desc = reference_descendants(&targets, &ref_children);
        let actual_desc = graph
            .strict_descendants_of_any(&store, &view, targets.iter().copied(), None)
            .unwrap();
        assert_eq!(
            actual_desc, expected_desc,
            "descendants mismatch for {targets:?}"
        );

        let pruned_children = graph
            .children_above_min_generation(&store, &view, targets.iter().copied(), None)
            .unwrap();
        let direct_children = graph
            .direct_children_of_any(&store, &view, targets.iter().copied(), None)
            .unwrap();

        // For every target and every descendant of the target set, pruned
        // children must match reference_children identically (including order).
        for rev in targets.iter().copied().chain(expected_desc.iter()) {
            assert_eq!(
                pruned_children.get(rev),
                ref_children.get(rev),
                "pruned children mismatch at {rev:?} for targets {targets:?}"
            );
        }
        // direct_children_of_any must match reference_children on every target
        // and contain no non-target keys.
        for &target in &targets {
            assert_eq!(
                direct_children.get(target),
                ref_children.get(target),
                "direct_children_of_any mismatch at {target:?}"
            );
        }
        let target_set: HashSet<&ObjectId> = targets.iter().copied().collect();
        assert!(direct_children.keys().all(|k| target_set.contains(k)));
    }
}

#[test]
fn warm_cache_multi_target_queries_perform_zero_store_reads_on_deep_history() {
    const HISTORY: usize = 1_500;
    let store = CountingStore::new(MemoryStore::new(HashAlgorithm::Sha384));
    let tree = empty_tree(&store);

    let mut prev = put_change(&store, &tree, vec![], 1, 1);
    let mut chain = Vec::with_capacity(HISTORY);
    chain.push(prev.clone());
    for seq in 2..=(HISTORY as u64) {
        prev = put_change(&store, &tree, vec![prev], seq, seq);
        chain.push(prev.clone());
    }
    let trunk = chain[HISTORY - 4].clone();
    let s1 = chain[HISTORY - 3].clone();
    let s2 = chain[HISTORY - 2].clone();
    let tip = chain[HISTORY - 1].clone();
    let side = put_change(&store, &tree, vec![s1.clone()], 9_999, 10_000);
    let old_tag = chain[5].clone();

    let view = make_view(
        &tip,
        &[("main", &trunk), ("side", &side)],
        &[("v0", &old_tag)],
    );

    // Warm the cache once, persist to disk, and reload from commit-graph.cache.
    let dir =
        crate::test_tmp::temp_root().join(format!("ord-cg-multi-warm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut seed_graph = CommitGraphCache::new([8u8; 16], HashAlgorithm::Sha384);
    seed_graph.ingest_view_roots(&store, &view, None).unwrap();
    seed_graph.save_to(&dir);

    let mut warm_graph = CommitGraphCache::load_from_dir(&dir, [8u8; 16], HashAlgorithm::Sha384);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(warm_graph.len(), HISTORY + 1);

    // Reset counters and verify zero store reads for all generation-pruned queries.
    store.reset();

    let desc = warm_graph
        .strict_descendants_of_any(&store, &view, [&s1, &s2], None)
        .unwrap();
    assert_eq!(store.get_count(), 0);
    assert_eq!(desc, HashSet::from([s2.clone(), tip.clone(), side.clone()]));

    let pruned_children = warm_graph
        .children_above_min_generation(&store, &view, [&s1, &trunk], None)
        .unwrap();
    assert_eq!(store.get_count(), 0);
    assert_eq!(pruned_children.get(&trunk), Some(&vec![s1.clone()]));
    let mut expected_s1_kids = vec![s2.clone(), side.clone()];
    expected_s1_kids.sort_by(|a, b| a.digest().cmp(b.digest()));
    assert_eq!(pruned_children.get(&s1), Some(&expected_s1_kids));
    assert!(!pruned_children.contains_key(&old_tag));

    let direct = warm_graph
        .direct_children_of_any(&store, &view, [&s1, &s2], None)
        .unwrap();
    assert_eq!(store.get_count(), 0);
    assert_eq!(direct.get(&s1), Some(&expected_s1_kids));
    assert_eq!(direct.get(&s2), Some(&vec![tip.clone()]));
    assert_eq!(direct.len(), 2);

    let roots = collect_view_roots(&view);
    assert!(warm_graph
        .is_ancestor_of_any(&store, &s1, roots.iter().copied(), None)
        .unwrap());
    assert_eq!(store.get_count(), 0);
}

#[test]
#[ignore = "synthetic 5,000-commit benchmark; run with --ignored --nocapture"]
fn benchmark_5000_commits_multi_target_queries() {
    use std::time::Instant;

    const HISTORY: usize = 5_000;
    let store = CountingStore::new(MemoryStore::new(HashAlgorithm::Sha384));
    let tree = empty_tree(&store);

    let mut prev = put_change(&store, &tree, vec![], 1, 1);
    let mut chain = Vec::with_capacity(HISTORY);
    chain.push(prev.clone());
    for seq in 2..=(HISTORY as u64) {
        prev = put_change(&store, &tree, vec![prev], seq, seq);
        chain.push(prev.clone());
    }
    let trunk = chain[HISTORY - 4].clone();
    let s1 = chain[HISTORY - 3].clone();
    let s2 = chain[HISTORY - 2].clone();
    let tip = chain[HISTORY - 1].clone();
    let side = put_change(&store, &tree, vec![s1.clone()], 99_999, 100_000);
    let remote_tip = put_change(&store, &tree, vec![trunk.clone()], 99_998, 100_001);
    let view = make_view(
        &tip,
        &[("main", &trunk), ("side", &side)],
        &[("old", &chain[10])],
    );

    let mut warm_graph = CommitGraphCache::new([9u8; 16], HashAlgorithm::Sha384);
    warm_graph
        .ingest_revisions(
            &store,
            collect_view_roots(&view)
                .into_iter()
                .chain(std::iter::once(&remote_tip)),
            None,
        )
        .unwrap();

    // 1. ord squash (source_descendants + dest_descendants for tip -> s2)
    store.reset();
    let t = Instant::now();
    let base_kids = reference_children(&store, &view);
    let base_src_desc = reference_descendants(&[&tip], &base_kids);
    let base_dst_desc = reference_descendants(&[&s2], &base_kids);
    let squash_base = (t.elapsed(), store.get_count());

    store.reset();
    let t = Instant::now();
    let fast_src_desc = warm_graph
        .strict_descendants(&store, &view, &tip, None)
        .unwrap();
    let fast_dst_desc = warm_graph
        .strict_descendants(&store, &view, &s2, None)
        .unwrap();
    let squash_fast = (t.elapsed(), store.get_count());
    assert_eq!(fast_src_desc, base_src_desc);
    assert_eq!(fast_dst_desc, base_dst_desc);
    assert_eq!(squash_fast.1, 0);

    // 2. ord next (walk_next from s1)
    store.reset();
    let t = Instant::now();
    let next_base_kids = reference_children(&store, &view);
    let next_base = (t.elapsed(), store.get_count());

    store.reset();
    let t = Instant::now();
    let next_fast_kids = warm_graph
        .children_above_min_generation(&store, &view, [&s1], None)
        .unwrap();
    let next_fast = (t.elapsed(), store.get_count());
    assert_eq!(next_fast_kids.get(&s1), next_base_kids.get(&s1));
    assert_eq!(next_fast.1, 0);

    // 3. multi-target ord abandon ([s1, side])
    store.reset();
    let t = Instant::now();
    let ab_base_kids = reference_children(&store, &view);
    let ab_base_desc = reference_descendants(&[&s1, &side], &ab_base_kids);
    let abandon_base = (t.elapsed(), store.get_count());

    store.reset();
    let t = Instant::now();
    let ab_fast_desc = warm_graph
        .strict_descendants_of_any(&store, &view, [&s1, &side], None)
        .unwrap();
    let abandon_fast = (t.elapsed(), store.get_count());
    assert_eq!(ab_fast_desc, ab_base_desc);
    assert_eq!(abandon_fast.1, 0);

    // 4. multi-root ord rebase ([s2, side])
    store.reset();
    let t = Instant::now();
    let rb_base_kids = reference_children(&store, &view);
    let rb_base_desc = reference_descendants(&[&s2, &side], &rb_base_kids);
    let rebase_base = (t.elapsed(), store.get_count());

    store.reset();
    let t = Instant::now();
    let rb_fast_desc = warm_graph
        .strict_descendants_of_any(&store, &view, [&s2, &side], None)
        .unwrap();
    let rebase_fast = (t.elapsed(), store.get_count());
    assert_eq!(rb_fast_desc, rb_base_desc);
    assert_eq!(rebase_fast.1, 0);

    // 5. non-working-copy ord resolve reachability check (view roots + remote branch)
    let all_roots: Vec<&ObjectId> = collect_view_roots(&view)
        .into_iter()
        .chain(std::iter::once(&remote_tip))
        .collect();
    store.reset();
    let t = Instant::now();
    let mut seen = HashSet::new();
    let mut q: VecDeque<ObjectId> = all_roots.iter().map(|r| (*r).clone()).collect();
    for r in &all_roots {
        seen.insert((*r).clone());
    }
    while let Some(cur) = q.pop_front() {
        let ch = Change::decode(&store.get(&cur).unwrap()).unwrap();
        for p in ch.parents {
            if seen.insert(p.clone()) {
                q.push_back(p);
            }
        }
    }
    let resolve_base_ok = seen.contains(&remote_tip);
    let resolve_base = (t.elapsed(), store.get_count());

    store.reset();
    let t = Instant::now();
    let resolve_fast_ok = warm_graph
        .is_ancestor_of_any(&store, &remote_tip, all_roots.iter().copied(), None)
        .unwrap();
    let resolve_fast = (t.elapsed(), store.get_count());
    assert!(resolve_base_ok && resolve_fast_ok);
    assert_eq!(resolve_fast.1, 0);

    eprintln!(
        "5,000-commit + 3-commit stack benchmark (baseline vs warm-cache):\n\
         - ord squash:       baseline {:?} ({} gets) -> post-fix {:?} ({} gets)\n\
         - ord next:         baseline {:?} ({} gets) -> post-fix {:?} ({} gets)\n\
         - ord abandon (2):  baseline {:?} ({} gets) -> post-fix {:?} ({} gets)\n\
         - ord rebase (2):   baseline {:?} ({} gets) -> post-fix {:?} ({} gets)\n\
         - ord resolve (rc): baseline {:?} ({} gets) -> post-fix {:?} ({} gets)",
        squash_base.0,
        squash_base.1,
        squash_fast.0,
        squash_fast.1,
        next_base.0,
        next_base.1,
        next_fast.0,
        next_fast.1,
        abandon_base.0,
        abandon_base.1,
        abandon_fast.0,
        abandon_fast.1,
        rebase_base.0,
        rebase_base.1,
        rebase_fast.0,
        rebase_fast.1,
        resolve_base.0,
        resolve_base.1,
        resolve_fast.0,
        resolve_fast.1,
    );
}
