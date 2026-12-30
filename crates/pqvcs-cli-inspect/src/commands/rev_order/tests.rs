use std::collections::VecDeque;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel_test_support::CountingStore;

use super::{
    ensure_change_cached, resolve_effective_parents_counted, Change, HashMap, HashSet, KernelError,
    ObjectStore,
};
use pqvcs_kernel::encoding::Canonical;

struct ReadOnlyMapStore {
    objects: HashMap<ObjectId, Vec<u8>>,
}

impl ReadOnlyMapStore {
    fn new() -> Self {
        Self {
            objects: HashMap::new(),
        }
    }

    fn insert_change(&mut self, change: &Change) -> ObjectId {
        let bytes = change.encode().expect("encode change");
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
        self.objects.insert(id.clone(), bytes);
        id
    }

    fn insert_raw_change(&mut self, id: ObjectId, change: &Change) {
        let bytes = change.encode().expect("encode change");
        self.objects.insert(id, bytes);
    }
}

impl ObjectStore for ReadOnlyMapStore {
    fn put(&self, _encoded: &[u8]) -> Result<ObjectId, KernelError> {
        Err(KernelError::InvalidParams("read-only test store"))
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.objects
            .get(id)
            .cloned()
            .ok_or_else(|| KernelError::NotFound(id.clone()))
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        Ok(self.objects.contains_key(id))
    }
}

fn new_test_store() -> CountingStore<ReadOnlyMapStore> {
    CountingStore::new(ReadOnlyMapStore::new())
}

fn dummy_tree() -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, b"dummy-tree")
}

fn make_change(index: u64, parents: Vec<ObjectId>) -> Change {
    let mut raw_id = [0u8; ChangeId::LEN];
    raw_id[..8].copy_from_slice(&index.to_le_bytes());
    Change {
        id: ChangeId(raw_id),
        parents,
        predecessors: Vec::new(),
        tree: dummy_tree(),
        description: format!("commit {index}").into_bytes(),
        time: 1_000 + index,
    }
}

fn build_linear_history(len: usize) -> (CountingStore<ReadOnlyMapStore>, Vec<ObjectId>) {
    let mut store = new_test_store();
    let mut ids: Vec<ObjectId> = Vec::with_capacity(len);
    for i in 0..len {
        let parents = if i == 0 {
            Vec::new()
        } else {
            vec![ids[i - 1].clone()]
        };
        let id = store
            .inner_mut()
            .insert_change(&make_change(i as u64, parents));
        ids.push(id);
    }
    (store, ids)
}

#[test]
fn sparse_linear_history_visits_each_non_selected_ancestor_at_most_once() {
    let h = 1_000;
    let (store, ids) = build_linear_history(h);

    // Select K = 50 sparse commits evenly across the 1,000-commit history.
    let selected_indices: Vec<usize> = (0..50).map(|i| i * 20).collect();
    let selected: HashSet<ObjectId> = selected_indices.iter().map(|&i| ids[i].clone()).collect();

    let mut changes = HashMap::new();
    let (effective, visits) =
        resolve_effective_parents_counted(&store, &selected, None, &mut changes)
            .expect("resolve effective parents");

    // Each non-selected ancestor below the highest selected commit (980)
    // must be visited at most once, and total store reads must be <= H
    // (never scaling with K * H).
    assert_eq!(visits, 980 - 49);
    assert!(
        store.get_count() <= h,
        "expected <= {h} reads, got {}",
        store.get_count()
    );

    // Verify exact parent chain among selected commits.
    assert_eq!(effective[&ids[0]], Vec::<ObjectId>::new());
    for pair in selected_indices.windows(2) {
        assert_eq!(effective[&ids[pair[1]]], vec![ids[pair[0]].clone()]);
    }

    // Now repeat with K = 200 sparse commits and confirm store reads stay O(H).
    store.reset();
    let selected_200: HashSet<ObjectId> = (0..200).map(|i| ids[i * 5].clone()).collect();
    let mut changes_200 = HashMap::new();
    let (_, visits_200) =
        resolve_effective_parents_counted(&store, &selected_200, None, &mut changes_200)
            .expect("resolve 200 effective parents");

    assert_eq!(visits_200, 995 - 199);
    assert!(
        store.get_count() <= h,
        "reads scaled with K: got {}",
        store.get_count()
    );
}

#[test]
fn boundary_pruning_stops_at_excluded_set_and_skips_older_ancestors() {
    let mut store = new_test_store();
    let mut base_ids: Vec<ObjectId> = Vec::with_capacity(500);
    for i in 0..500 {
        let parents = if i == 0 {
            Vec::new()
        } else {
            vec![base_ids[i - 1].clone()]
        };
        let id = store
            .inner_mut()
            .insert_change(&make_change(i as u64, parents));
        base_ids.push(id);
    }
    let base_tip = base_ids.last().unwrap().clone();
    let base_anc: HashSet<ObjectId> = base_ids.iter().cloned().collect();

    // Add an intermediate non-selected commit between base_tip and left_0,
    // plus 5 selected commits on top of it.
    let mid_id = store
        .inner_mut()
        .insert_change(&make_change(10_000, vec![base_tip]));
    let mut left_ids: Vec<ObjectId> = Vec::with_capacity(5);
    for i in 0..5 {
        let parent = if i == 0 {
            mid_id.clone()
        } else {
            left_ids[i - 1].clone()
        };
        let id = store
            .inner_mut()
            .insert_change(&make_change(20_000 + i as u64, vec![parent]));
        left_ids.push(id);
    }

    let left_set: HashSet<ObjectId> = left_ids.iter().cloned().collect();
    let mut changes = HashMap::new();
    let (effective, visits) =
        resolve_effective_parents_counted(&store, &left_set, Some(&base_anc), &mut changes)
            .expect("resolve with boundary pruning");

    // Only `mid_id` is a non-selected, non-excluded ancestor.
    assert_eq!(visits, 1);
    assert_eq!(store.get_count(), left_set.len() + 1);
    for base_id in &base_ids {
        assert!(
            store.get_count_for(base_id) == 0,
            "excluded base ancestor was unexpectedly decoded from ObjectStore"
        );
    }

    assert_eq!(effective[&left_ids[0]], Vec::<ObjectId>::new());
    for pair in left_ids.windows(2) {
        assert_eq!(effective[&pair[1]], vec![pair[0].clone()]);
    }
}

#[test]
fn deep_linear_history_completes_without_stack_overflow() {
    let h = 15_000;
    let (store, ids) = build_linear_history(h);

    let selected: HashSet<ObjectId> = [ids[0].clone(), ids[7_500].clone(), ids[h - 1].clone()]
        .into_iter()
        .collect();
    let mut changes = HashMap::new();
    let (effective, visits) =
        resolve_effective_parents_counted(&store, &selected, None, &mut changes)
            .expect("deep linear history should not overflow stack");

    assert_eq!(visits, h - 3);
    assert_eq!(effective[&ids[0]], Vec::<ObjectId>::new());
    assert_eq!(effective[&ids[7_500]], vec![ids[0].clone()]);
    assert_eq!(effective[&ids[h - 1]], vec![ids[7_500].clone()]);
}

#[test]
fn preserves_change_parents_order_and_deduplicates_merges_and_diamonds() {
    let mut store = new_test_store();
    let s1 = store.inner_mut().insert_change(&make_change(1, vec![]));
    let s2 = store.inner_mut().insert_change(&make_change(2, vec![]));
    let s3 = store.inner_mut().insert_change(&make_change(3, vec![]));

    // Non-selected merge nodes forming a diamond over s2.
    let a = store
        .inner_mut()
        .insert_change(&make_change(4, vec![s1.clone(), s2.clone()]));
    let b = store
        .inner_mut()
        .insert_change(&make_change(5, vec![s2.clone(), s3.clone()]));
    // Selected merge with parents [a, b, s1] (duplicate s1 and shared s2).
    let m = store
        .inner_mut()
        .insert_change(&make_change(6, vec![a, b, s1.clone()]));

    let selected: HashSet<ObjectId> = [s1.clone(), s2.clone(), s3.clone(), m.clone()]
        .into_iter()
        .collect();
    let mut changes = HashMap::new();
    let (effective, visits) =
        resolve_effective_parents_counted(&store, &selected, None, &mut changes)
            .expect("resolve merge effective parents");

    assert_eq!(visits, 2);
    assert_eq!(effective[&m], vec![s1, s2, s3]);
}

#[test]
fn handles_parent_cycles_without_infinite_loop() {
    let mut store = new_test_store();
    let x_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"cycle-x");
    let y_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"cycle-y");
    let s_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"cycle-s");

    store
        .inner_mut()
        .insert_raw_change(x_id.clone(), &make_change(1, vec![y_id.clone()]));
    store
        .inner_mut()
        .insert_raw_change(y_id.clone(), &make_change(2, vec![x_id.clone()]));
    store
        .inner_mut()
        .insert_raw_change(s_id.clone(), &make_change(3, vec![x_id]));

    let selected: HashSet<ObjectId> = [s_id.clone()].into_iter().collect();
    let mut changes = HashMap::new();
    let (effective, visits) =
        resolve_effective_parents_counted(&store, &selected, None, &mut changes)
            .expect("cycle should terminate safely");

    assert_eq!(visits, 2);
    assert_eq!(effective[&s_id], Vec::<ObjectId>::new());
}

#[test]
fn benchmark_memoized_vs_unmemoized_synthetic_deep_history() {
    // 1. Filtered `ord log` scenario: deep trunk of H = 2,000 non-selected
    // commits with K = 100 selected commits branching off the trunk tip.
    let h = 2_000;
    let k = 100;
    let (mut store, trunk_ids) = build_linear_history(h);
    let trunk_tip = trunk_ids.last().unwrap().clone();
    let mut selected = HashSet::with_capacity(k);
    for i in 0..k {
        let id = store
            .inner_mut()
            .insert_change(&make_change((h + i) as u64, vec![trunk_tip.clone()]));
        selected.insert(id);
    }

    // Previous unmemoized BFS (per-commit visited set, shared change cache).
    let t_old_log = std::time::Instant::now();
    let mut old_log_visits: usize = 0;
    let mut old_log_changes = HashMap::new();
    for id in &selected {
        ensure_change_cached(&store, id, &mut old_log_changes).unwrap();
        let direct = old_log_changes[id].parents.clone();
        let mut visited: HashSet<ObjectId> = HashSet::new();
        let mut queue: VecDeque<ObjectId> = direct.into_iter().collect();
        while let Some(cand) = queue.pop_front() {
            if !visited.insert(cand.clone()) {
                continue;
            }
            if selected.contains(&cand) {
                continue;
            }
            old_log_visits += 1;
            ensure_change_cached(&store, &cand, &mut old_log_changes).unwrap();
            for p in &old_log_changes[&cand].parents {
                if !visited.contains(p) {
                    queue.push_back(p.clone());
                }
            }
        }
    }
    let old_log_elapsed = t_old_log.elapsed();
    let old_log_reads = store.get_count();

    // New shared memoized resolver.
    store.reset();
    let t_new_log = std::time::Instant::now();
    let mut new_log_changes = HashMap::new();
    let (effective, new_log_visits) =
        resolve_effective_parents_counted(&store, &selected, None, &mut new_log_changes).unwrap();
    let new_log_elapsed = t_new_log.elapsed();
    let new_log_reads = store.get_count();

    assert_eq!(effective.len(), k);
    assert_eq!(old_log_visits, k * h);
    assert_eq!(new_log_visits, h);
    assert_eq!(new_log_reads, h + k);

    // 2. 3-argument `ord range-diff` scenario: base_anc of H = 2,000 commits,
    // left and right ranges of 50 commits each (with a merge parent into base).
    let base_anc: HashSet<ObjectId> = trunk_ids.iter().cloned().collect();
    let mut left_ids: Vec<ObjectId> = Vec::with_capacity(50);
    let mut right_ids: Vec<ObjectId> = Vec::with_capacity(50);
    for i in 0..50 {
        let lp = if i == 0 {
            vec![trunk_tip.clone()]
        } else {
            vec![left_ids[i - 1].clone(), trunk_tip.clone()]
        };
        left_ids.push(
            store
                .inner_mut()
                .insert_change(&make_change(10_000 + i as u64, lp)),
        );
        let rp = if i == 0 {
            vec![trunk_tip.clone()]
        } else {
            vec![right_ids[i - 1].clone(), trunk_tip.clone()]
        };
        right_ids.push(
            store
                .inner_mut()
                .insert_change(&make_change(20_000 + i as u64, rp)),
        );
    }
    let left_set: HashSet<ObjectId> = left_ids.iter().cloned().collect();
    let right_set: HashSet<ObjectId> = right_ids.iter().cloned().collect();

    // Previous range-diff: discards cache per range and walks to root.
    store.reset();
    let t_old_rd = std::time::Instant::now();
    let mut old_rd_visits: usize = 0;
    for range_set in [&left_set, &right_set] {
        let mut local_changes = HashMap::new();
        for id in range_set {
            ensure_change_cached(&store, id, &mut local_changes).unwrap();
        }
        for id in range_set {
            let mut visited: HashSet<ObjectId> = HashSet::new();
            let mut queue: VecDeque<ObjectId> = local_changes[id].parents.iter().cloned().collect();
            while let Some(cand) = queue.pop_front() {
                if !visited.insert(cand.clone()) {
                    continue;
                }
                if range_set.contains(&cand) {
                    continue;
                }
                old_rd_visits += 1;
                ensure_change_cached(&store, &cand, &mut local_changes).unwrap();
                for p in &local_changes[&cand].parents {
                    if !visited.contains(p) {
                        queue.push_back(p.clone());
                    }
                }
            }
        }
    }
    let old_rd_elapsed = t_old_rd.elapsed();
    let old_rd_reads = store.get_count();

    // New range-diff: reuses cache + prunes at base_anc.
    store.reset();
    let mut rd_changes = HashMap::new();
    // Simulate cache already populated by ancestors_of_cached for range commits.
    for id in left_set.iter().chain(right_set.iter()) {
        ensure_change_cached(&store, id, &mut rd_changes).unwrap();
    }
    store.reset();
    let t_new_rd = std::time::Instant::now();
    let (_, new_rd_visits_l) =
        resolve_effective_parents_counted(&store, &left_set, Some(&base_anc), &mut rd_changes)
            .unwrap();
    let (_, new_rd_visits_r) =
        resolve_effective_parents_counted(&store, &right_set, Some(&base_anc), &mut rd_changes)
            .unwrap();
    let new_rd_elapsed = t_new_rd.elapsed();
    let new_rd_reads = store.get_count();
    let new_rd_visits = new_rd_visits_l + new_rd_visits_r;

    assert_eq!(new_rd_visits, 0);
    assert_eq!(new_rd_reads, 0);

    eprintln!(
            "filtered_log (H={h}, K={k}): old_visits={old_log_visits}, new_visits={new_log_visits}, old_reads={old_log_reads}, new_reads={new_log_reads}, old_ms={:.3}, new_ms={:.3}",
            old_log_elapsed.as_secs_f64() * 1000.0,
            new_log_elapsed.as_secs_f64() * 1000.0,
        );
    eprintln!(
            "range_diff_3arg (base={h}, range=50x2): old_visits={old_rd_visits}, new_visits={new_rd_visits}, old_reads={old_rd_reads}, new_reads={new_rd_reads}, old_ms={:.3}, new_ms={:.3}",
            old_rd_elapsed.as_secs_f64() * 1000.0,
            new_rd_elapsed.as_secs_f64() * 1000.0,
        );
}
