use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel_test_support::CountingStore;

use super::codec::{decode_cache, encode_cache, COMMIT_GRAPH_CACHE_FILE, HEADER_LEN};
use super::{all_view_roots_equal, CommitGraphCache};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            crate::test_tmp::temp_root().join(format!("ord-{label}-{}-{seq}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn empty_tree(store: &dyn ObjectStore) -> ObjectId {
    store.put(&Tree::empty().encode().unwrap()).unwrap()
}

fn put_change(
    store: &dyn ObjectStore,
    tree: &ObjectId,
    parents: Vec<ObjectId>,
    time: u64,
) -> ObjectId {
    let mut id_bytes = [0u8; 16];
    id_bytes[..8].copy_from_slice(&time.to_le_bytes());
    let change = Change {
        id: ChangeId(id_bytes),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: format!("rev-{time}").into_bytes(),
        time,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

/// Brute-force reference implementation walking all reachable history from `view`.
fn reference_strict_descendants(
    store: &dyn ObjectStore,
    view: &View,
    target: &ObjectId,
) -> HashSet<ObjectId> {
    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();
    for (_, root) in view.all_working_copies() {
        if visited.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }
    for (_, root) in view.branches() {
        if visited.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }
    for (_, root) in view.tags() {
        if visited.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }
    let mut children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    while let Some(cur) = queue.pop_front() {
        let change = Change::decode(&store.get(&cur).unwrap()).unwrap();
        for p in change.parents {
            children.entry(p.clone()).or_default().push(cur.clone());
            if visited.insert(p.clone()) {
                queue.push_back(p);
            }
        }
    }
    let mut out = HashSet::new();
    let mut dq = VecDeque::from([target.clone()]);
    while let Some(cur) = dq.pop_front() {
        if let Some(kids) = children.get(&cur) {
            for kid in kids {
                if out.insert(kid.clone()) {
                    dq.push_back(kid.clone());
                }
            }
        }
    }
    out
}

#[test]
fn generation_numbers_for_root_linear_merge_and_diamond() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let tree = empty_tree(&store);

    let root = put_change(&store, &tree, vec![], 1);
    let a1 = put_change(&store, &tree, vec![root.clone()], 2);
    let a2 = put_change(&store, &tree, vec![a1.clone()], 3);
    let b1 = put_change(&store, &tree, vec![root.clone()], 4);
    let merge = put_change(&store, &tree, vec![a2.clone(), b1.clone()], 5);
    let tip = put_change(&store, &tree, vec![merge.clone()], 6);

    let mut graph = CommitGraphCache::new([7u8; 16], HashAlgorithm::Sha384);
    graph.ingest_revisions(&store, [&tip], None).unwrap();

    assert_eq!(graph.generation(&root), Some(1));
    assert_eq!(graph.generation(&a1), Some(2));
    assert_eq!(graph.generation(&a2), Some(3));
    assert_eq!(graph.generation(&b1), Some(2));
    assert_eq!(graph.generation(&merge), Some(4)); // 1 + max(3, 2)
    assert_eq!(graph.generation(&tip), Some(5));
    assert_eq!(graph.parents(&merge), Some(vec![a2, b1]));
}

#[test]
fn strict_descendants_matches_reference_across_complex_dag() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let tree = empty_tree(&store);

    let root = put_change(&store, &tree, vec![], 1);
    let m1 = put_change(&store, &tree, vec![root.clone()], 2);
    let m2 = put_change(&store, &tree, vec![m1.clone()], 3);
    let f1 = put_change(&store, &tree, vec![m1.clone()], 4);
    let f2 = put_change(&store, &tree, vec![f1.clone()], 5);
    let merge = put_change(&store, &tree, vec![m2.clone(), f2.clone()], 6);
    let top = put_change(&store, &tree, vec![merge.clone()], 7);
    let side = put_change(&store, &tree, vec![root.clone()], 8);
    let side2 = put_change(&store, &tree, vec![side.clone()], 9);

    let all_revs = [&root, &m1, &m2, &f1, &f2, &merge, &top, &side, &side2];
    let view = View::new_with_workspaces(
        top.clone(),
        vec![
            (b"main".to_vec(), m2.clone()),
            (b"feature".to_vec(), f2.clone()),
            (b"side".to_vec(), side2.clone()),
        ],
        vec![
            (b"v0.1".to_vec(), root.clone()),
            (b"v0.2".to_vec(), m1.clone()),
        ],
        vec![(b"ws2".to_vec(), merge.clone())],
    )
    .unwrap();

    let mut graph = CommitGraphCache::new([1u8; 16], HashAlgorithm::Sha384);
    for target in all_revs {
        let expected = reference_strict_descendants(&store, &view, target);
        let actual = graph
            .strict_descendants(&store, &view, target, None)
            .unwrap();
        assert_eq!(actual, expected, "mismatch for target {target:?}");

        let has_desc = graph
            .has_strict_descendants(&store, &view, target, None)
            .unwrap();
        assert_eq!(
            has_desc,
            !expected.is_empty(),
            "has_strict_descendants mismatch"
        );
    }
}

#[test]
fn warm_cache_prunes_older_branches_and_tags_with_zero_store_reads() {
    const HISTORY: usize = 2_000;
    let store = CountingStore::new(MemoryStore::new(HashAlgorithm::Sha384));
    let tree = empty_tree(&store);

    let mut prev = put_change(&store, &tree, vec![], 1);
    let mut chain = vec![prev.clone()];
    for seq in 2..=(HISTORY as u64) {
        prev = put_change(&store, &tree, vec![prev], seq);
        chain.push(prev.clone());
    }
    let tip = chain.last().unwrap().clone();
    let mid = chain[HISTORY - 5].clone();

    let view = View::new_with_workspaces(
        tip.clone(),
        vec![
            (b"main".to_vec(), chain[HISTORY - 2].clone()),
            (b"release-1".to_vec(), chain[500].clone()),
            (b"release-2".to_vec(), chain[1000].clone()),
        ],
        vec![
            (b"v1.0".to_vec(), chain[100].clone()),
            (b"v2.0".to_vec(), chain[1500].clone()),
        ],
        vec![(b"ws-old".to_vec(), chain[250].clone())],
    )
    .unwrap();
    assert!(!all_view_roots_equal(&view, &tip));

    let mut graph = CommitGraphCache::new([2u8; 16], HashAlgorithm::Sha384);
    graph.ingest_view_roots(&store, &view, None).unwrap();

    // Leaf check with warm cache: 0 store.get calls!
    store.reset();
    let leaf_desc = graph.strict_descendants(&store, &view, &tip, None).unwrap();
    assert!(leaf_desc.is_empty());
    assert_eq!(
        store.get_count(),
        0,
        "warm cache leaf query must do 0 store reads"
    );

    let has_leaf = graph
        .has_strict_descendants(&store, &view, &tip, None)
        .unwrap();
    assert!(!has_leaf);
    assert_eq!(
        store.get_count(),
        0,
        "warm cache has_strict_descendants must do 0 store reads"
    );

    // Mid-stack check with warm cache: 0 store.get calls!
    let mid_desc = graph.strict_descendants(&store, &view, &mid, None).unwrap();
    assert_eq!(mid_desc.len(), 4);
    assert_eq!(
        store.get_count(),
        0,
        "warm cache mid-stack query must do 0 store reads"
    );
    assert!(graph
        .has_strict_descendants(&store, &view, &mid, None)
        .unwrap());
    assert_eq!(store.get_count(), 0);
}

#[test]
fn round_trip_persistence_and_corruption_fallback() {
    let dir = TestDir::new("commit-graph-codec");
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let tree = empty_tree(&store);

    let r1 = put_change(&store, &tree, vec![], 1);
    let r2 = put_change(&store, &tree, vec![r1.clone()], 2);
    let r3 = put_change(&store, &tree, vec![r1.clone()], 3);
    let r4 = put_change(&store, &tree, vec![r2.clone(), r3.clone()], 4);

    let repo_id = [42u8; 16];
    let mut graph = CommitGraphCache::new(repo_id, HashAlgorithm::Sha384);
    graph.ingest_revisions(&store, [&r4], None).unwrap();
    graph.save_to(dir.path());

    let loaded = CommitGraphCache::load_from_dir(dir.path(), repo_id, HashAlgorithm::Sha384);
    assert_eq!(loaded.len(), 4);
    assert!(!loaded.is_dirty());
    assert_eq!(loaded.generation(&r1), Some(1));
    assert_eq!(loaded.generation(&r2), Some(2));
    assert_eq!(loaded.generation(&r3), Some(2));
    assert_eq!(loaded.generation(&r4), Some(3));

    // Wrong repository UUID -> falls back cleanly to empty cache.
    let wrong_repo = CommitGraphCache::load_from_dir(dir.path(), [99u8; 16], HashAlgorithm::Sha384);
    assert!(wrong_repo.is_empty());

    // Wrong hash algorithm -> falls back cleanly to empty cache.
    let wrong_alg = CommitGraphCache::load_from_dir(dir.path(), repo_id, HashAlgorithm::Sha512);
    assert!(wrong_alg.is_empty());

    // Corrupt checksum -> falls back cleanly to empty cache.
    let encoded = encode_cache(&graph).unwrap();
    assert!(decode_cache(&encoded, repo_id, HashAlgorithm::Sha384).is_some());

    let mut flipped_body = encoded.clone();
    let mid = HEADER_LEN + 1;
    flipped_body[mid] ^= 0xff;
    assert!(decode_cache(&flipped_body, repo_id, HashAlgorithm::Sha384).is_none());

    let mut flipped_header = encoded.clone();
    flipped_header[0] ^= 0xff;
    assert!(decode_cache(&flipped_header, repo_id, HashAlgorithm::Sha384).is_none());

    let truncated = &encoded[..encoded.len() - 5];
    assert!(decode_cache(truncated, repo_id, HashAlgorithm::Sha384).is_none());

    // Write garbage directly to disk -> load_from_dir returns empty cache without error.
    let cache_path = dir.path().join(COMMIT_GRAPH_CACHE_FILE);
    fs::write(&cache_path, b"corrupt-cache-data").unwrap();
    let recovered = CommitGraphCache::load_from_dir(dir.path(), repo_id, HashAlgorithm::Sha384);
    assert!(recovered.is_empty());

    // Delete cache file -> load_from_dir returns empty cache without error.
    fs::remove_file(&cache_path).unwrap();
    let missing = CommitGraphCache::load_from_dir(dir.path(), repo_id, HashAlgorithm::Sha384);
    assert!(missing.is_empty());
}

#[test]
fn ephemeral_overlay_queries_never_mutate_on_disk_cache() {
    let dir = TestDir::new("commit-graph-overlay");
    let store = CountingStore::new(MemoryStore::new(HashAlgorithm::Sha384));
    let tree = empty_tree(&store);

    let r1 = put_change(&store, &tree, vec![], 1);
    let r2 = put_change(&store, &tree, vec![r1.clone()], 2);
    let r3 = put_change(&store, &tree, vec![r2.clone()], 3);

    let repo_id = [11u8; 16];
    let mut persisted = CommitGraphCache::new(repo_id, HashAlgorithm::Sha384);
    persisted.ingest_revisions(&store, [&r3], None).unwrap();
    persisted.save_to(dir.path());
    let before_bytes = fs::read(dir.path().join(COMMIT_GRAPH_CACHE_FILE)).unwrap();

    // Create an ephemeral revision on top of r3 (not persisted to disk cache).
    let ephemeral = put_change(&store, &tree, vec![r3.clone()], 4);
    let view = View::new_with_workspaces(
        ephemeral.clone(),
        vec![
            (b"main".to_vec(), r3.clone()),
            (b"old".to_vec(), r1.clone()),
        ],
        vec![(b"v1".to_vec(), r2.clone())],
        vec![],
    )
    .unwrap();

    store.reset();
    let mut loaded = CommitGraphCache::load_from_dir(dir.path(), repo_id, HashAlgorithm::Sha384);
    let desc = loaded
        .strict_descendants(&store, &view, &ephemeral, None)
        .unwrap();
    assert!(desc.is_empty());
    // Only the single unindexed ephemeral revision is read from store; 0 historical reads!
    assert_eq!(store.get_count(), 1);
    assert!(loaded.is_dirty());

    // On-disk cache file must be completely unchanged.
    let after_bytes = fs::read(dir.path().join(COMMIT_GRAPH_CACHE_FILE)).unwrap();
    assert_eq!(before_bytes, after_bytes);
}

/// Brute-force reference LCA oracle for verifying `CommitGraphCache::find_lcas`.
fn reference_find_lcas(store: &dyn ObjectStore, a: &ObjectId, b: &ObjectId) -> Vec<ObjectId> {
    fn ancestors(store: &dyn ObjectStore, start: &ObjectId) -> HashSet<ObjectId> {
        let mut seen = HashSet::new();
        let mut queue = VecDeque::new();
        seen.insert(start.clone());
        queue.push_back(start.clone());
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

    let anc_a = ancestors(store, a);
    let anc_b = ancestors(store, b);
    let common: HashSet<ObjectId> = anc_a.intersection(&anc_b).cloned().collect();
    let mut non_lca = HashSet::new();
    for rev in &common {
        let change = Change::decode(&store.get(rev).unwrap()).unwrap();
        for p in change.parents {
            if common.contains(&p) {
                non_lca.insert(p);
            }
        }
    }
    let mut lcas: Vec<ObjectId> = common.difference(&non_lca).cloned().collect();
    lcas.sort_by(|x, y| x.digest().cmp(y.digest()));
    lcas
}

#[test]
fn find_lcas_matches_reference_across_dag_shapes() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let tree = empty_tree(&store);

    // Linear + diamond + asymmetric + criss-cross + disjoint root
    let r0 = put_change(&store, &tree, vec![], 1);
    let l1 = put_change(&store, &tree, vec![r0.clone()], 2);
    let l2 = put_change(&store, &tree, vec![l1.clone()], 3);
    let l3 = put_change(&store, &tree, vec![l2.clone()], 4);
    let r1 = put_change(&store, &tree, vec![r0.clone()], 5);
    let diamond = put_change(&store, &tree, vec![l3.clone(), r1.clone()], 6);

    // Criss-cross above diamond:
    let cc_a = put_change(&store, &tree, vec![diamond.clone()], 7);
    let cc_b = put_change(&store, &tree, vec![diamond.clone()], 8);
    let cc_m1 = put_change(&store, &tree, vec![cc_a.clone(), cc_b.clone()], 9);
    let cc_m2 = put_change(&store, &tree, vec![cc_b.clone(), cc_a.clone()], 10);
    let cc_tip1 = put_change(&store, &tree, vec![cc_m1.clone()], 11);
    let cc_tip2 = put_change(&store, &tree, vec![cc_m2.clone()], 12);

    // Disjoint root history:
    let d0 = put_change(&store, &tree, vec![], 13);
    let d1 = put_change(&store, &tree, vec![d0.clone()], 14);

    let all = vec![
        r0, l1, l2, l3, r1, diamond, cc_a, cc_b, cc_m1, cc_m2, cc_tip1, cc_tip2, d0, d1,
    ];

    let mut graph = CommitGraphCache::new([5u8; 16], HashAlgorithm::Sha384);
    for a in &all {
        for b in &all {
            let expected = reference_find_lcas(&store, a, b);
            let actual = graph.find_lcas(&store, a, b, None).unwrap();
            assert_eq!(actual, expected, "LCA mismatch for ({a:?}, {b:?})");
        }
    }
}

#[test]
fn find_lcas_identical_is_o1_and_warm_cache_reads_zero_objects() {
    const DEPTH: usize = 1_000;
    let store = CountingStore::new(MemoryStore::new(HashAlgorithm::Sha384));
    let tree = empty_tree(&store);

    let mut prev = put_change(&store, &tree, vec![], 1);
    let mut chain = vec![prev.clone()];
    for seq in 2..=(DEPTH as u64) {
        prev = put_change(&store, &tree, vec![prev], seq);
        chain.push(prev.clone());
    }
    let base = chain.last().unwrap().clone();
    let mut b1 = base.clone();
    let mut b2 = base.clone();
    for i in 1..=10u64 {
        b1 = put_change(&store, &tree, vec![b1], (DEPTH as u64) + i);
        b2 = put_change(&store, &tree, vec![b2], (DEPTH as u64) + 100 + i);
    }

    // Identical revision fast path does 0 store reads even on empty graph.
    let mut empty_graph = CommitGraphCache::new([6u8; 16], HashAlgorithm::Sha384);
    store.reset();
    let same = empty_graph.find_lcas(&store, &b1, &b1, None).unwrap();
    assert_eq!(same, vec![b1.clone()]);
    assert_eq!(store.get_count(), 0);

    // Warm graph with full history indexed: 0 store reads for LCA lookup.
    let mut warm_graph = CommitGraphCache::new([6u8; 16], HashAlgorithm::Sha384);
    warm_graph
        .ingest_revisions(&store, [&b1, &b2], None)
        .unwrap();
    store.reset();
    let lcas = warm_graph.find_lcas(&store, &b1, &b2, None).unwrap();
    assert_eq!(lcas, vec![base.clone()]);
    assert_eq!(
        store.get_count(),
        0,
        "warm CommitGraphCache::find_lcas must perform 0 store reads"
    );

    // Unindexed tip on top of warm graph: ingests ONLY the 1 new commit.
    let new_tip = put_change(&store, &tree, vec![b2.clone()], 99_999);
    store.reset();
    let lcas2 = warm_graph.find_lcas(&store, &b1, &new_tip, None).unwrap();
    assert_eq!(lcas2, vec![base]);
    assert_eq!(
        store.get_count(),
        1,
        "incremental find_lcas must only read the single unindexed tip"
    );
}
