use super::*;
use crate::term::strip_ansi;

fn oid(n: u32) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &n.to_le_bytes())
}

#[test]
fn topo_sort_matches_deterministic_digest_order_on_large_dag() {
    // Build a 1,200-node layered DAG with fan-out and diamond merges.
    let layers = 40u32;
    let width = 30u32;
    let mut parents: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    let mut ids: Vec<Vec<ObjectId>> = Vec::new();

    for layer in 0..layers {
        let mut row = Vec::new();
        for col in 0..width {
            let id = oid(layer * width + col);
            let mut p = Vec::new();
            if layer > 0 {
                let prev = &ids[(layer - 1) as usize];
                p.push(prev[col as usize].clone());
                p.push(prev[((col + 1) % width) as usize].clone());
            }
            parents.insert(id.clone(), p);
            row.push(id);
        }
        ids.push(row);
    }

    let revs: HashSet<ObjectId> = parents.keys().cloned().collect();
    let actual = topo_sort_with(&revs, |id| Ok(parents[id].clone())).unwrap();
    assert_eq!(actual.len(), revs.len());

    // Verify every parent precedes its children and tie-breaking picks the
    // smallest available digest at every step.
    let pos: HashMap<&ObjectId, usize> = actual.iter().enumerate().map(|(i, id)| (id, i)).collect();
    for (node, ps) in &parents {
        for p in ps {
            assert!(
                pos[p] < pos[node],
                "parent must appear before child in topo_sort"
            );
        }
    }

    // Compare against reference Vec-sorted Kahn's algorithm.
    let mut indeg: HashMap<ObjectId, usize> = revs.iter().map(|id| (id.clone(), 0)).collect();
    let mut fwd: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for (node, ps) in &parents {
        for p in ps {
            fwd.entry(p.clone()).or_default().push(node.clone());
            *indeg.get_mut(node).unwrap() += 1;
        }
    }
    let mut ready: Vec<ObjectId> = indeg
        .iter()
        .filter(|&(_, &d)| d == 0)
        .map(|(id, _)| id.clone())
        .collect();
    ready.sort_by(|a, b| a.digest().cmp(b.digest()));
    let mut expected = Vec::with_capacity(revs.len());
    while !ready.is_empty() {
        let next = ready.remove(0);
        expected.push(next.clone());
        if let Some(kids) = fwd.get(&next) {
            for kid in kids {
                let d = indeg.get_mut(kid).unwrap();
                *d -= 1;
                if *d == 0 {
                    ready.push(kid.clone());
                }
            }
            ready.sort_by(|a, b| a.digest().cmp(b.digest()));
        }
    }
    assert_eq!(actual, expected);
}

#[test]
fn topo_sort_detects_cycles() {
    let a = oid(1);
    let b = oid(2);
    let c = oid(3);
    let mut parents = HashMap::new();
    parents.insert(a.clone(), vec![c.clone()]);
    parents.insert(b.clone(), vec![a.clone()]);
    parents.insert(c.clone(), vec![b.clone()]);
    let revs: HashSet<ObjectId> = [a, b, c].into_iter().collect();

    let err = topo_sort_with(&revs, |id| Ok(parents[id].clone())).unwrap_err();
    assert!(err.to_string().contains("cycle"));
}

use pqvcs_kernel_test_support::CountingStore;

fn put_change(
    store: &dyn ObjectStore,
    tree: &ObjectId,
    parents: Vec<ObjectId>,
    seq: u64,
) -> ObjectId {
    let mut raw_id = [0u8; 16];
    raw_id[..8].copy_from_slice(&seq.to_le_bytes());
    let change = Change {
        id: pqvcs_kernel::history::ChangeId(raw_id),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: format!("commit {seq}").into_bytes(),
        time: seq,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

#[test]
fn reachable_children_reads_each_commit_at_most_once() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let tree = empty_tree_id(&store).unwrap();

    // Build a branched history with a diamond merge:
    // root -> c1 -> c2 -> a1 -> a2
    //                  \-> b1 -> b2
    //                       \   /
    //                       merge (parents: [a2, b2])
    let root = put_change(&store, &tree, vec![], 1);
    let c1 = put_change(&store, &tree, vec![root.clone()], 2);
    let c2 = put_change(&store, &tree, vec![c1.clone()], 3);
    let a1 = put_change(&store, &tree, vec![c2.clone()], 4);
    let a2 = put_change(&store, &tree, vec![a1.clone()], 5);
    let b1 = put_change(&store, &tree, vec![c2.clone()], 6);
    let b2 = put_change(&store, &tree, vec![b1.clone()], 7);
    let merge = put_change(&store, &tree, vec![a2.clone(), b2.clone()], 8);
    let total_commits = 8usize;

    let view = View::new_with_workspaces(
        merge.clone(),
        vec![
            (b"main".to_vec(), a2.clone()),
            (b"side".to_vec(), b2.clone()),
        ],
        vec![(b"v0".to_vec(), c1.clone())],
        vec![(b"ws1".to_vec(), merge.clone())],
    )
    .unwrap();

    store.reset();
    let children = reachable_children(&store, &view).unwrap();
    assert!(
        store.get_count() <= total_commits,
        "reachable_children must read each reachable commit at most once (got {} reads for {} commits)",
        store.get_count(),
        total_commits
    );

    let mut expected_c2_kids = vec![a1.clone(), b1.clone()];
    expected_c2_kids.sort_by(|x, y| x.digest().cmp(y.digest()));
    assert_eq!(children.get(&c2), Some(&expected_c2_kids));
    assert_eq!(children.get(&a2), Some(&vec![merge.clone()]));
    assert_eq!(children.get(&b2), Some(&vec![merge.clone()]));
    assert_eq!(children.get(&merge), None);
}

#[test]
fn reachable_children_cached_reused_by_topo_sort_and_replay() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let tree = empty_tree_id(&store).unwrap();

    let mut prev = put_change(&store, &tree, vec![], 1);
    let mut chain = vec![prev.clone()];
    for seq in 2..=50u64 {
        prev = put_change(&store, &tree, vec![prev], seq);
        chain.push(prev.clone());
    }
    let tip = chain.last().unwrap().clone();
    let view = View::new_with_workspaces(
        tip,
        vec![(b"main".to_vec(), chain[25].clone())],
        vec![],
        vec![],
    )
    .unwrap();

    store.reset();
    let mut cache = HashMap::new();
    let children = reachable_children_cached(&store, &view, &mut cache).unwrap();
    assert!(
        store.get_count() <= chain.len(),
        "expected <= {} reads, got {}",
        chain.len(),
        store.get_count()
    );
    assert_eq!(cache.len(), chain.len());

    // Subsequent descendant discovery, topo_sort_cached, and load_change_cached
    // must perform zero additional store.get calls.
    store.reset();
    let descendants = descendants_of([chain[10].clone()], &children);
    assert_eq!(descendants.len(), chain.len() - 11);
    let order = topo_sort_cached(&store, &descendants, &mut cache).unwrap();
    assert_eq!(order.len(), descendants.len());
    for rev in &order {
        let _ = load_change_cached(&store, rev, &mut cache).unwrap();
    }
    assert_eq!(
        store.get_count(),
        0,
        "topo_sort_cached and cached replay reads must reuse populated cache with 0 store gets"
    );
}

#[test]
fn descendants_of_target_cached_o1_fast_path_and_fallback() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let tree = empty_tree_id(&store).unwrap();

    let mut prev = put_change(&store, &tree, vec![], 1);
    let mut chain = vec![prev.clone()];
    for seq in 2..=200u64 {
        prev = put_change(&store, &tree, vec![prev], seq);
        chain.push(prev.clone());
    }
    let tip = chain.last().unwrap().clone();
    let mid = chain[100].clone();

    // All roots equal `tip` -> O(1) fast path with 0 store.get calls.
    let leaf_view = View::new_with_workspaces(
        tip.clone(),
        vec![(b"main".to_vec(), tip.clone())],
        vec![(b"latest".to_vec(), tip.clone())],
        vec![(b"ws".to_vec(), tip.clone())],
    )
    .unwrap();
    assert!(all_view_roots_equal(&leaf_view, &tip));

    store.reset();
    let mut cache = HashMap::new();
    let desc = descendants_of_target_cached(&store, &leaf_view, &tip, &mut cache).unwrap();
    assert!(desc.is_empty());
    assert_eq!(
        store.get_count(),
        0,
        "O(1) leaf fast path must perform 0 store reads"
    );

    // Non-matching branch disables fast path.
    let branch_view = View::new_with_workspaces(
        mid.clone(),
        vec![(b"main".to_vec(), tip.clone())],
        vec![],
        vec![],
    )
    .unwrap();
    assert!(!all_view_roots_equal(&branch_view, &mid));

    store.reset();
    let mut cache = HashMap::new();
    let desc = descendants_of_target_cached(&store, &branch_view, &mid, &mut cache).unwrap();
    assert_eq!(desc.len(), 99);
    assert!(store.get_count() <= chain.len());

    // Non-matching tag disables fast path.
    let tag_view = View::new_with_workspaces(
        mid.clone(),
        vec![],
        vec![(b"v1".to_vec(), tip.clone())],
        vec![],
    )
    .unwrap();
    assert!(!all_view_roots_equal(&tag_view, &mid));

    // Non-matching workspace disables fast path.
    let ws_view =
        View::new_with_workspaces(mid.clone(), vec![], vec![], vec![(b"other".to_vec(), tip)])
            .unwrap();
    assert!(!all_view_roots_equal(&ws_view, &mid));
}

#[test]
fn benchmark_reachable_children_5000_commits_linear_and_branched() {
    const H: usize = 5_000;

    // 1. Linear history of H = 5,000 commits.
    let linear_store = CountingStore::memory(HashAlgorithm::Sha384);
    let linear_tree = empty_tree_id(&linear_store).unwrap();
    let mut prev = put_change(&linear_store, &linear_tree, vec![], 1);
    let mut linear_chain = Vec::with_capacity(H);
    linear_chain.push(prev.clone());
    for seq in 2..=(H as u64) {
        prev = put_change(&linear_store, &linear_tree, vec![prev], seq);
        linear_chain.push(prev.clone());
    }
    let linear_tip = linear_chain.last().unwrap().clone();
    let linear_target = linear_chain[H - 20].clone();
    let linear_leaf_view = View::new_with_workspaces(
        linear_tip.clone(),
        vec![(b"main".to_vec(), linear_tip.clone())],
        vec![],
        vec![],
    )
    .unwrap();
    let linear_non_leaf_view = View::new_with_workspaces(
        linear_target.clone(),
        vec![(b"main".to_vec(), linear_tip.clone())],
        vec![],
        vec![],
    )
    .unwrap();

    // Simulate baseline two-pass (all_reachable_with + load_change + topo_sort).
    linear_store.reset();
    let t0 = std::time::Instant::now();
    let reachable = revset::all_reachable_with(&linear_store, Some(&linear_non_leaf_view)).unwrap();
    let mut baseline_children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for rev in &reachable {
        let change = load_change(&linear_store, rev).unwrap();
        for parent in change.parents {
            baseline_children
                .entry(parent)
                .or_default()
                .push(rev.clone());
        }
    }
    for list in baseline_children.values_mut() {
        list.sort_by(|a, b| a.digest().cmp(b.digest()));
        list.dedup();
    }
    let baseline_desc = descendants_of([linear_target.clone()], &baseline_children);
    let baseline_order = topo_sort(&linear_store, &baseline_desc).unwrap();
    let linear_baseline_time = t0.elapsed();
    let linear_baseline_gets = linear_store.get_count();

    // Single-pass cached (non-leaf rewrite such as rebase/describe on older commit).
    linear_store.reset();
    let t1 = std::time::Instant::now();
    let mut linear_cache = HashMap::new();
    let cached_children =
        reachable_children_cached(&linear_store, &linear_non_leaf_view, &mut linear_cache).unwrap();
    let cached_desc = descendants_of([linear_target.clone()], &cached_children);
    let cached_order = topo_sort_cached(&linear_store, &cached_desc, &mut linear_cache).unwrap();
    let linear_cached_time = t1.elapsed();
    let linear_cached_gets = linear_store.get_count();

    assert_eq!(cached_children, baseline_children);
    assert_eq!(cached_order, baseline_order);
    assert!(linear_cached_gets <= H);
    assert!(linear_cached_gets * 2 <= linear_baseline_gets);

    // O(1) leaf fast path (e.g. `ord describe` / `ord rebase -r @` on leaf tip).
    linear_store.reset();
    let t2 = std::time::Instant::now();
    let mut leaf_cache = HashMap::new();
    let leaf_desc = descendants_of_target_cached(
        &linear_store,
        &linear_leaf_view,
        &linear_tip,
        &mut leaf_cache,
    )
    .unwrap();
    let leaf_order = topo_sort_cached(&linear_store, &leaf_desc, &mut leaf_cache).unwrap();
    let linear_leaf_time = t2.elapsed();
    let linear_leaf_gets = linear_store.get_count();

    assert!(leaf_order.is_empty());
    assert_eq!(linear_leaf_gets, 0);

    // 2. Branched history of H = 5,000 commits (4,000 trunk + 10 branches of 100 commits).
    let branched_store = CountingStore::memory(HashAlgorithm::Sha384);
    let branched_tree = empty_tree_id(&branched_store).unwrap();
    let mut trunk = Vec::with_capacity(4_000);
    let mut seq = 1u64;
    let mut cur = put_change(&branched_store, &branched_tree, vec![], seq);
    trunk.push(cur.clone());
    for _ in 1..4_000 {
        seq += 1;
        cur = put_change(&branched_store, &branched_tree, vec![cur], seq);
        trunk.push(cur.clone());
    }
    let mut branches = Vec::new();
    for b in 0..10usize {
        let mut tip = trunk[3_000 + b * 100].clone();
        for _ in 0..100 {
            seq += 1;
            tip = put_change(&branched_store, &branched_tree, vec![tip], seq);
        }
        branches.push((format!("feat-{b}").into_bytes(), tip));
    }
    let branched_view =
        View::new_with_workspaces(trunk[3_999].clone(), branches, vec![], vec![]).unwrap();
    let branched_target = trunk[3_500].clone();

    branched_store.reset();
    let t3 = std::time::Instant::now();
    let b_reachable = revset::all_reachable_with(&branched_store, Some(&branched_view)).unwrap();
    let mut b_base_children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for rev in &b_reachable {
        let change = load_change(&branched_store, rev).unwrap();
        for parent in change.parents {
            b_base_children.entry(parent).or_default().push(rev.clone());
        }
    }
    for list in b_base_children.values_mut() {
        list.sort_by(|a, b| a.digest().cmp(b.digest()));
        list.dedup();
    }
    let b_base_desc = descendants_of([branched_target.clone()], &b_base_children);
    let b_base_order = topo_sort(&branched_store, &b_base_desc).unwrap();
    let branched_baseline_time = t3.elapsed();
    let branched_baseline_gets = branched_store.get_count();

    branched_store.reset();
    let t4 = std::time::Instant::now();
    let mut b_cache = HashMap::new();
    let b_cached_children =
        reachable_children_cached(&branched_store, &branched_view, &mut b_cache).unwrap();
    let b_cached_desc = descendants_of([branched_target], &b_cached_children);
    let b_cached_order = topo_sort_cached(&branched_store, &b_cached_desc, &mut b_cache).unwrap();
    let branched_cached_time = t4.elapsed();
    let branched_cached_gets = branched_store.get_count();

    assert_eq!(b_cached_children, b_base_children);
    assert_eq!(b_cached_order, b_base_order);
    assert!(branched_cached_gets <= H);
    assert!(branched_cached_gets * 2 <= branched_baseline_gets);

    eprintln!(
        "benchmark H={H} linear: baseline=({linear_baseline_gets} gets, {linear_baseline_time:?}), \
         single-pass=({linear_cached_gets} gets, {linear_cached_time:?}), \
         leaf-o1=({linear_leaf_gets} gets, {linear_leaf_time:?})"
    );
    eprintln!(
        "benchmark H={H} branched: baseline=({branched_baseline_gets} gets, {branched_baseline_time:?}), \
         single-pass=({branched_cached_gets} gets, {branched_cached_time:?})"
    );
}

#[test]
fn benchmark_commit_graph_cache_5000_commits_multi_ref() {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use pqvcs_cli_core::commit_graph::CommitGraphCache;
    use pqvcs_kernel::crypto::keys::Profile;

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);
    const H: usize = 5_000;

    let seq_id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = pqvcs_cli_core::test_tmp::temp_root()
        .join(format!("ord-cgraph-bench-{}-{seq_id}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let batch = repo.store().batch();
    let tree = empty_tree_id(&batch).unwrap();
    let mut prev = put_change(&batch, &tree, vec![], 1);
    let mut chain = Vec::with_capacity(H);
    chain.push(prev.clone());
    for seq in 2..=(H as u64) {
        prev = put_change(&batch, &tree, vec![prev], seq);
        chain.push(prev.clone());
    }
    batch.finish().unwrap();

    let leaf_tip = chain[H - 1].clone();
    let mid_target = chain[H - 20].clone();
    let multi_ref_view = View::new_with_workspaces(
        leaf_tip.clone(),
        vec![
            (b"main".to_vec(), chain[H - 2].clone()),
            (b"release-1".to_vec(), chain[1_000].clone()),
            (b"release-2".to_vec(), chain[2_500].clone()),
            (b"release-3".to_vec(), chain[4_000].clone()),
        ],
        vec![
            (b"v1.0".to_vec(), chain[500].clone()),
            (b"v2.0".to_vec(), chain[3_000].clone()),
        ],
        vec![(b"ws-other".to_vec(), chain[1_500].clone())],
    )
    .unwrap();

    CommitGraphCache::persist_view(&repo, repo.store(), &multi_ref_view);

    let counting = CountingStore::new(repo.store());

    // Baseline uncached full-graph traversal on multi-ref view.
    counting.reset();
    let t_base = std::time::Instant::now();
    let mut base_changes = HashMap::new();
    let base_children =
        reachable_children_cached(&counting, &multi_ref_view, &mut base_changes).unwrap();
    let base_leaf_desc = descendants_of([leaf_tip.clone()], &base_children);
    let base_mid_desc = descendants_of([mid_target.clone()], &base_children);
    let base_time = t_base.elapsed();
    let base_gets = counting.get_count();
    assert!(base_leaf_desc.is_empty());
    assert_eq!(base_mid_desc.len(), 19);
    assert_eq!(base_gets, H);

    // Warm commit-graph cache leaf query: 0 store.get calls!
    counting.reset();
    let t_leaf = std::time::Instant::now();
    let mut leaf_changes = HashMap::new();
    let cached_leaf_desc = descendants_of_target_in_repo_cached(
        &repo,
        &counting,
        &multi_ref_view,
        &leaf_tip,
        &mut leaf_changes,
    )
    .unwrap();
    let leaf_time = t_leaf.elapsed();
    let leaf_gets = counting.get_count();
    assert_eq!(cached_leaf_desc, base_leaf_desc);
    assert_eq!(leaf_gets, 0);

    // Warm commit-graph cache mid-stack query: 0 store.get calls!
    counting.reset();
    let t_mid = std::time::Instant::now();
    let mut mid_changes = HashMap::new();
    let cached_mid_desc = descendants_of_target_in_repo_cached(
        &repo,
        &counting,
        &multi_ref_view,
        &mid_target,
        &mut mid_changes,
    )
    .unwrap();
    let mid_time = t_mid.elapsed();
    let mid_gets = counting.get_count();
    assert_eq!(cached_mid_desc, base_mid_desc);
    assert_eq!(mid_gets, 0);

    eprintln!(
        "commit-graph benchmark H={H} multi-ref: baseline=({base_gets} gets, {base_time:?}), \
         cached-leaf=({leaf_gets} gets, {leaf_time:?}), cached-mid=({mid_gets} gets, {mid_time:?})"
    );

    drop(repo);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn format_conflict_summary_preserves_plain_and_colored_parity() {
    let wc = oid(1);
    let other = oid(2);
    let other_prefix = rev_prefix(&other);

    assert_eq!(format_conflict_summary(&[], &wc, Style::plain()), "");
    assert_eq!(format_conflict_summary(&[], &wc, Style::colored()), "");

    // Working-copy-only conflicts.
    let wc_only = vec![(
        wc.clone(),
        vec![b"src/lib.rs".to_vec(), b"bad\x1bpath".to_vec()],
    )];
    let plain_wc = format_conflict_summary(&wc_only, &wc, Style::plain());
    let colored_wc = format_conflict_summary(&wc_only, &wc, Style::colored());
    assert!(!plain_wc.contains('\x1b'));
    assert!(colored_wc.contains("\x1b["));
    assert_eq!(strip_ansi(&colored_wc), plain_wc);
    assert!(plain_wc.contains("bad\\x1bpath"));
    assert!(plain_wc.contains("ord resolve --list"));

    // Non-working-copy conflicts include revision prefixes and `-r <prefix>` hint.
    let non_wc = vec![
        (wc.clone(), vec![b"a.txt".to_vec()]),
        (other.clone(), vec![b"b.txt".to_vec()]),
    ];
    let plain_non_wc = format_conflict_summary(&non_wc, &wc, Style::plain());
    let colored_non_wc = format_conflict_summary(&non_wc, &wc, Style::colored());
    assert!(!plain_non_wc.contains('\x1b'));
    assert!(colored_non_wc.contains("\x1b["));
    assert_eq!(strip_ansi(&colored_non_wc), plain_non_wc);
    assert!(plain_non_wc.contains(&format!("(in {other_prefix})")));
    assert!(plain_non_wc.contains(&format!("ord resolve -r {other_prefix} --list")));
}

#[test]
fn format_dry_run_conflicts_deduplicates_and_preserves_parity() {
    let a = oid(1);
    let b = oid(2);

    assert_eq!(format_dry_run_conflicts(&[], Style::plain()), "");
    assert_eq!(format_dry_run_conflicts(&[], Style::colored()), "");

    let conflicts = vec![
        (a, vec![b"z.txt".to_vec(), b"a\nfile.txt".to_vec()]),
        (b, vec![b"z.txt".to_vec()]),
    ];
    let plain = format_dry_run_conflicts(&conflicts, Style::plain());
    let colored = format_dry_run_conflicts(&conflicts, Style::colored());
    assert!(!plain.contains('\x1b'));
    assert!(colored.contains("\x1b["));
    assert_eq!(strip_ansi(&colored), plain);
    assert_eq!(plain, "conflicts:\n  a\\x0afile.txt\n  z.txt\n");
}
