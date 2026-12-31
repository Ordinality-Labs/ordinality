use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, Tree};
use pqvcs_kernel::store::MemoryStore;
use pqvcs_kernel_test_support::CountingStore;

use super::{
    compute_plan, estimate_steps, find_descendant_of, is_ancestor, load_change_cached, BisectPlan,
    CliError, HashMap, HashSet, NameFolding, ObjectId, ObjectStore, PlanOutcome, VecDeque,
    BAD_ANCESTOR_OF_GOOD_ERR,
};

fn put_change(store: &MemoryStore, parents: Vec<ObjectId>, desc: &str) -> ObjectId {
    put_change_at(store, parents, desc, 1)
}

fn put_change_at(
    store: &dyn ObjectStore,
    parents: Vec<ObjectId>,
    desc: &str,
    time: u64,
) -> ObjectId {
    let empty_tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let mut raw_id = [0u8; 16];
    let bytes = desc.as_bytes();
    for (i, b) in bytes.iter().take(16).enumerate() {
        raw_id[i] = *b;
    }
    let change = Change {
        id: ChangeId(raw_id),
        parents,
        predecessors: Vec::new(),
        tree: empty_tree,
        description: desc.as_bytes().to_vec(),
        time,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

/// Reference naive implementation (unbounded good-ancestor walk + per-candidate BFS)
/// used to verify exact equivalence and measure regression speedups.
fn naive_compute_plan(
    store: &dyn ObjectStore,
    bad: &ObjectId,
    good: &HashSet<ObjectId>,
    skipped: &HashSet<ObjectId>,
) -> Result<BisectPlan, CliError> {
    let mut cache = HashMap::new();
    let mut good_ancestors = HashSet::new();
    let mut q = VecDeque::new();
    for g in good {
        if good_ancestors.insert(g.clone()) {
            q.push_back(g.clone());
        }
    }
    while let Some(rev) = q.pop_front() {
        let change = load_change_cached(store, &rev, &mut cache)?;
        for p in &change.parents {
            if good_ancestors.insert(p.clone()) {
                q.push_back(p.clone());
            }
        }
    }
    if good_ancestors.contains(bad) {
        return Err(CliError::Bisect(BAD_ANCESTOR_OF_GOOD_ERR.to_owned()));
    }

    let mut subgraph_parents: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    let mut q = VecDeque::new();
    q.push_back(bad.clone());
    subgraph_parents.insert(bad.clone(), Vec::new());
    while let Some(rev) = q.pop_front() {
        let change = load_change_cached(store, &rev, &mut cache)?;
        let mut kept = Vec::new();
        for p in &change.parents {
            if good_ancestors.contains(p) {
                continue;
            }
            kept.push(p.clone());
            if !subgraph_parents.contains_key(p) {
                subgraph_parents.insert(p.clone(), Vec::new());
                q.push_back(p.clone());
            }
        }
        subgraph_parents.insert(rev, kept);
    }

    let total = subgraph_parents.len();
    if total <= 1 {
        return Ok(BisectPlan {
            total_candidates: total,
            testable_candidates: 0,
            estimated_steps: 0,
            outcome: PlanOutcome::Culprit(bad.clone()),
        });
    }

    let mut testable: Vec<ObjectId> = subgraph_parents
        .keys()
        .filter(|rev| *rev != bad && !skipped.contains(*rev))
        .cloned()
        .collect();
    testable.sort_by(|a, b| a.digest().cmp(b.digest()));
    if testable.is_empty() {
        let mut remaining: Vec<ObjectId> = subgraph_parents.keys().cloned().collect();
        remaining.sort_by(|a, b| a.digest().cmp(b.digest()));
        return Ok(BisectPlan {
            total_candidates: total,
            testable_candidates: 0,
            estimated_steps: 0,
            outcome: PlanOutcome::Ambiguous(remaining),
        });
    }

    let mut best: Option<(usize, &ObjectId)> = None;
    for cand in &testable {
        let mut visited = HashSet::new();
        let mut bfs = VecDeque::new();
        visited.insert(cand);
        bfs.push_back(cand);
        while let Some(node) = bfs.pop_front() {
            if let Some(ps) = subgraph_parents.get(node) {
                for p in ps {
                    if visited.insert(p) {
                        bfs.push_back(p);
                    }
                }
            }
        }
        let anc = visited.len();
        let weight = anc.min(total.saturating_sub(anc));
        let replace = match best {
            None => true,
            Some((bw, bid)) => weight > bw || (weight == bw && cand.digest() < bid.digest()),
        };
        if replace {
            best = Some((weight, cand));
        }
    }
    Ok(BisectPlan {
        total_candidates: total,
        testable_candidates: testable.len(),
        estimated_steps: estimate_steps(testable.len()),
        outcome: PlanOutcome::NextCandidate(best.unwrap().1.clone()),
    })
}

#[test]
fn linear_chain_isolates_culprit_in_logarithmic_steps() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut revs = Vec::new();
    let mut prev = None;
    for i in 0..16 {
        let parents = prev.into_iter().collect();
        let rev = put_change(&store, parents, &format!("rev-{i}"));
        revs.push(rev.clone());
        prev = Some(rev);
    }

    // Suppose rev 11 is the first bad revision.
    let culprit_idx = 11;
    let mut bad = revs[15].clone();
    let mut good = HashSet::from([revs[0].clone()]);
    let skipped = HashSet::new();
    let mut steps = 0usize;

    let found = loop {
        let plan =
            compute_plan(&store, &bad, &good, &skipped, &[], NameFolding::default()).unwrap();
        match plan.outcome {
            PlanOutcome::Culprit(c) => break c,
            PlanOutcome::NextCandidate(cand) => {
                steps += 1;
                let idx = revs.iter().position(|r| r == &cand).unwrap();
                if idx >= culprit_idx {
                    bad = cand;
                } else {
                    good.insert(cand);
                }
            }
            PlanOutcome::Ambiguous(_) => panic!("unexpected ambiguous outcome"),
        }
    };

    assert_eq!(found, revs[culprit_idx]);
    assert!(steps <= 4, "expected O(log 16) <= 4 steps, got {steps}");
}

#[test]
fn merge_dag_isolates_branch_and_merge_culprits() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = put_change(&store, vec![], "base");
    let a1 = put_change(&store, vec![base.clone()], "a1");
    let a2 = put_change(&store, vec![a1.clone()], "a2");
    let b1 = put_change(&store, vec![base.clone()], "b1");
    let b2 = put_change(&store, vec![b1.clone()], "b2");
    let merge = put_change(&store, vec![a2.clone(), b2.clone()], "merge");

    // Case 1: b1 introduced the regression (b1, b2, merge are bad).
    let bad_set: HashSet<ObjectId> = [b1.clone(), b2.clone(), merge.clone()].into();
    let mut bad = merge.clone();
    let mut good = HashSet::from([base.clone()]);
    let skipped = HashSet::new();
    let found = loop {
        match compute_plan(&store, &bad, &good, &skipped, &[], NameFolding::default())
            .unwrap()
            .outcome
        {
            PlanOutcome::Culprit(c) => break c,
            PlanOutcome::NextCandidate(cand) => {
                if bad_set.contains(&cand) {
                    bad = cand;
                } else {
                    good.insert(cand);
                }
            }
            PlanOutcome::Ambiguous(_) => panic!("unexpected ambiguous"),
        }
    };
    assert_eq!(found, b1);

    // Case 2: only the merge commit itself is bad.
    let mut bad = merge.clone();
    let mut good = HashSet::from([base]);
    let found = loop {
        match compute_plan(&store, &bad, &good, &skipped, &[], NameFolding::default())
            .unwrap()
            .outcome
        {
            PlanOutcome::Culprit(c) => break c,
            PlanOutcome::NextCandidate(cand) => {
                if cand == merge {
                    bad = cand;
                } else {
                    good.insert(cand);
                }
            }
            PlanOutcome::Ambiguous(_) => panic!("unexpected ambiguous"),
        }
    };
    assert_eq!(found, merge);
}

#[test]
fn skipped_candidates_advance_and_report_ambiguous_when_exhausted() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let g = put_change(&store, vec![], "good");
    let c1 = put_change(&store, vec![g.clone()], "c1");
    let c2 = put_change(&store, vec![c1.clone()], "c2");
    let b = put_change(&store, vec![c2.clone()], "bad");

    let good = HashSet::from([g]);
    let mut skipped = HashSet::new();

    let p1 = compute_plan(&store, &b, &good, &skipped, &[], NameFolding::default()).unwrap();
    let PlanOutcome::NextCandidate(first) = p1.outcome else {
        panic!("expected candidate");
    };
    skipped.insert(first.clone());

    let p2 = compute_plan(&store, &b, &good, &skipped, &[], NameFolding::default()).unwrap();
    let PlanOutcome::NextCandidate(second) = p2.outcome else {
        panic!("expected second candidate");
    };
    assert_ne!(first, second);
    skipped.insert(second);

    let p3 = compute_plan(&store, &b, &good, &skipped, &[], NameFolding::default()).unwrap();
    match p3.outcome {
        PlanOutcome::Ambiguous(rem) => {
            assert_eq!(rem.len(), 3);
            assert!(rem.contains(&b));
            assert!(rem.contains(&c1));
            assert!(rem.contains(&c2));
        }
        other => panic!("expected Ambiguous, got {other:?}"),
    }
}

#[test]
fn rejects_bad_ancestor_of_good() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let c1 = put_change(&store, vec![], "c1");
    let c2 = put_change(&store, vec![c1.clone()], "c2");
    let err = compute_plan(
        &store,
        &c1,
        &HashSet::from([c2]),
        &HashSet::new(),
        &[],
        NameFolding::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("ancestor of a good revision"));
}

#[test]
fn bitset_dp_matches_naive_reference_on_multi_word_merge_dag() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    // Build a 150-commit merge-heavy DAG (> 2 u64 bitset words) with
    // branches, diamonds, merges, and skipped revisions.
    let mut revs = Vec::new();
    let root = put_change_at(&store, vec![], "root", 1);
    revs.push(root.clone());

    let mut main_tip = root.clone();
    let mut side_tip = root;
    for i in 1..=70u64 {
        let m = put_change_at(&store, vec![main_tip], &format!("m-{i}"), i * 10);
        revs.push(m.clone());
        main_tip = m;

        let s = put_change_at(&store, vec![side_tip], &format!("s-{i}"), i * 10 + 1);
        revs.push(s.clone());
        side_tip = s;

        if i % 7 == 0 {
            let merge = put_change_at(
                &store,
                vec![main_tip.clone(), side_tip.clone()],
                &format!("merge-{i}"),
                i * 10 + 2,
            );
            revs.push(merge.clone());
            main_tip = merge;
        }
    }

    let bad = revs.last().unwrap().clone();
    let good = HashSet::from([revs[0].clone(), revs[25].clone()]);
    let skipped = HashSet::from([revs[60].clone(), revs[80].clone(), revs[100].clone()]);

    let fast_plan =
        compute_plan(&store, &bad, &good, &skipped, &[], NameFolding::default()).unwrap();
    let ref_plan = naive_compute_plan(&store, &bad, &good, &skipped).unwrap();
    assert_eq!(fast_plan, ref_plan);
}

#[test]
fn bounded_wavefront_avoids_reading_history_older_than_suspect_range() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let mut revs = Vec::with_capacity(2_200);
    let mut prev = None;
    for i in 0..2_200u64 {
        let parents = prev.into_iter().collect();
        let rev = put_change_at(&store, parents, &format!("h-{i}"), i + 1);
        revs.push(rev.clone());
        prev = Some(rev);
    }

    // Suspect range is only the newest 200 commits, with an older good bound too.
    let bad = revs[2_199].clone();
    let good = HashSet::from([revs[100].clone(), revs[1_999].clone()]);
    let skipped = HashSet::new();

    store.reset();
    let fast_plan =
        compute_plan(&store, &bad, &good, &skipped, &[], NameFolding::default()).unwrap();
    let fast_reads = store.get_count();

    store.reset();
    let ref_plan = naive_compute_plan(&store, &bad, &good, &skipped).unwrap();
    let ref_reads = store.get_count();

    assert_eq!(fast_plan, ref_plan);
    assert!(
        fast_reads <= 205,
        "expected bounded reads (~202) for 200-commit suspect range, got {fast_reads} (naive was {ref_reads})"
    );
    assert!(
        ref_reads >= 2_200,
        "expected naive traversal to read full history, got {ref_reads}"
    );
}

#[test]
fn rejects_bad_ancestor_of_good_under_equal_and_skewed_timestamps() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);

    // 1. Equal timestamps: c1 (t=1) -> c2 (t=1), bad=c1, good={c2}.
    let eq1 = put_change_at(&store, vec![], "eq1", 1);
    let eq2 = put_change_at(&store, vec![eq1.clone()], "eq2", 1);
    let err = compute_plan(
        &store,
        &eq1,
        &HashSet::from([eq2]),
        &HashSet::new(),
        &[],
        NameFolding::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("ancestor of a good revision"));

    // 2. Skewed timestamps: parent has LARGER timestamp than child.
    let sk1 = put_change_at(&store, vec![], "sk1", 1_000);
    let sk2 = put_change_at(&store, vec![sk1.clone()], "sk2", 500);
    let err = compute_plan(
        &store,
        &sk1,
        &HashSet::from([sk2]),
        &HashSet::new(),
        &[],
        NameFolding::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("ancestor of a good revision"));

    // 3. Skewed timestamps with an older good bound already in `good`.
    let g_old = put_change_at(&store, vec![], "g-old", 100);
    let sk_bad = put_change_at(&store, vec![g_old.clone()], "sk-bad", 1_000);
    let sk_good = put_change_at(&store, vec![sk_bad.clone()], "sk-good", 500);
    let err = compute_plan(
        &store,
        &sk_bad,
        &HashSet::from([g_old, sk_good]),
        &HashSet::new(),
        &[],
        NameFolding::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("ancestor of a good revision"));

    // 4. Skewed good branch prunes an already-visited BAD ancestor.
    let base = put_change_at(&store, vec![], "base", 10);
    let x = put_change_at(&store, vec![base], "x", 200);
    let b = put_change_at(&store, vec![x.clone()], "b", 300);
    let g = put_change_at(&store, vec![x], "g", 50);
    let plan = compute_plan(
        &store,
        &b,
        &HashSet::from([g]),
        &HashSet::new(),
        &[],
        NameFolding::default(),
    )
    .unwrap();
    assert_eq!(plan.outcome, PlanOutcome::Culprit(b));
    assert_eq!(plan.total_candidates, 1);
}

#[test]
fn is_ancestor_exits_early_and_find_descendant_of_shares_traversal() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let mut revs = Vec::with_capacity(500);
    let mut prev = None;
    for i in 0..500u64 {
        let parents = prev.into_iter().collect();
        let rev = put_change_at(&store, parents, &format!("a-{i}"), i + 1);
        revs.push(rev.clone());
        prev = Some(rev);
    }
    let unrelated = put_change_at(&store, vec![], "unrelated", 999);

    // Self match: zero store reads.
    store.reset();
    assert!(is_ancestor(&store, &revs[499], &revs[499]).unwrap());
    assert_eq!(store.get_count(), 0);

    // Near ancestor: exits immediately without walking to root.
    store.reset();
    assert!(is_ancestor(&store, &revs[495], &revs[499]).unwrap());
    assert!(
        store.get_count() <= 5,
        "expected <= 5 reads for 4-hop ancestor, got {}",
        store.get_count()
    );

    // Multi-seed find_descendant_of: returns first matching descendant early.
    store.reset();
    let pair = [revs[495].clone(), revs[499].clone()];
    let found = find_descendant_of(&store, &revs[490], &pair).unwrap();
    assert_eq!(found, Some(&revs[495]));
    assert!(
        store.get_count() <= 6,
        "expected <= 6 reads for early-exit multi-seed match, got {}",
        store.get_count()
    );

    // Multi-seed negative lookup: visits shared ancestors at most once.
    store.reset();
    let seeds = [revs[100].clone(), revs[200].clone(), revs[300].clone()];
    let none = find_descendant_of(&store, &unrelated, &seeds).unwrap();
    assert_eq!(none, None);
    assert_eq!(
        store.get_count(),
        301,
        "expected each revision in shared history to be read exactly once"
    );
}

#[test]
fn deep_history_large_suspect_range_benchmark_regression() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    // 1,500 historical commits + 510 suspect commits with periodic merges.
    let mut prev = None;
    let mut time = 1u64;
    for i in 0..1_500u64 {
        let parents = prev.into_iter().collect();
        let rev = put_change_at(&store, parents, &format!("old-{i}"), time);
        time += 1;
        prev = Some(rev);
    }
    let good_rev = prev.clone().unwrap();
    let mut main_tip = good_rev.clone();
    let mut branch_tip = good_rev.clone();
    for i in 0..250u64 {
        let m = put_change_at(&store, vec![main_tip], &format!("sm-{i}"), time);
        time += 1;
        let b = put_change_at(&store, vec![branch_tip], &format!("sb-{i}"), time);
        time += 1;
        main_tip = m;
        branch_tip = b;
        if i % 25 == 24 {
            let merge = put_change_at(
                &store,
                vec![main_tip.clone(), branch_tip.clone()],
                &format!("smerge-{i}"),
                time,
            );
            time += 1;
            main_tip = merge.clone();
            branch_tip = merge;
        }
    }
    let bad_rev = main_tip;
    let good = HashSet::from([good_rev]);
    let skipped = HashSet::new();

    store.reset();
    let t0 = std::time::Instant::now();
    let fast_plan = compute_plan(
        &store,
        &bad_rev,
        &good,
        &skipped,
        &[],
        NameFolding::default(),
    )
    .unwrap();
    let fast_elapsed = t0.elapsed();
    let fast_reads = store.get_count();

    store.reset();
    let t1 = std::time::Instant::now();
    let ref_plan = naive_compute_plan(&store, &bad_rev, &good, &skipped).unwrap();
    let ref_elapsed = t1.elapsed();
    let ref_reads = store.get_count();

    assert_eq!(fast_plan, ref_plan);
    assert!(
        fast_reads < ref_reads / 3,
        "expected bounded wavefront reads ({fast_reads}) to be far lower than naive ({ref_reads})"
    );
    assert!(
        fast_elapsed < ref_elapsed,
        "expected bitset DP ({fast_elapsed:?}) to beat naive BFS ({ref_elapsed:?})"
    );
}
