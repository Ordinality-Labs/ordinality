use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use crate::commit_graph::{
    has_strict_descendants_for_repo, strict_descendants_for_repo, strict_descendants_uncached,
    CommitGraphCache, COMMIT_GRAPH_FILE,
};
use crate::ops::test_support::{fixture, init};

struct CountingStore<'a, S: ObjectStore + ?Sized> {
    inner: &'a S,
    gets: AtomicUsize,
}

impl<'a, S: ObjectStore + ?Sized> CountingStore<'a, S> {
    fn new(inner: &'a S) -> Self {
        Self {
            inner,
            gets: AtomicUsize::new(0),
        }
    }

    fn get_count(&self) -> usize {
        self.gets.load(Ordering::Relaxed)
    }

    fn reset(&self) {
        self.gets.store(0, Ordering::Relaxed);
    }
}

impl<S: ObjectStore + ?Sized> ObjectStore for CountingStore<'_, S> {
    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.gets.fetch_add(1, Ordering::Relaxed);
        self.inner.get(id)
    }

    fn put(&self, bytes: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

struct OverlayMemoryStore<'a, S: ObjectStore + ?Sized> {
    backing: &'a S,
    overlay: MemoryStore,
}

impl<'a, S: ObjectStore + ?Sized> OverlayMemoryStore<'a, S> {
    fn new(backing: &'a S, alg: HashAlgorithm) -> Self {
        Self {
            backing,
            overlay: MemoryStore::new(alg),
        }
    }
}

impl<S: ObjectStore + ?Sized> ObjectStore for OverlayMemoryStore<'_, S> {
    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        match self.overlay.get(id) {
            Ok(bytes) => Ok(bytes),
            Err(KernelError::NotFound(_)) => self.backing.get(id),
            Err(err) => Err(err),
        }
    }

    fn put(&self, bytes: &[u8]) -> Result<ObjectId, KernelError> {
        self.overlay.put(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        Ok(self.overlay.contains(id)? || self.backing.contains(id)?)
    }
}

fn put_change(
    store: &dyn ObjectStore,
    tree: &ObjectId,
    parents: Vec<ObjectId>,
    seq: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: format!("commit {seq}").into_bytes(),
        time: seq,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

fn baseline_strict_descendants(
    store: &dyn ObjectStore,
    view: &View,
    target: &ObjectId,
) -> HashSet<ObjectId> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();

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
    let mut desc_q = VecDeque::from([target.clone()]);
    while let Some(cur) = desc_q.pop_front() {
        if let Some(kids) = children.get(&cur) {
            for kid in kids {
                if out.insert(kid.clone()) {
                    desc_q.push_back(kid.clone());
                }
            }
        }
    }
    out
}

#[test]
fn generation_numbers_and_equivalence_across_complex_dag() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let tree = store.put(&Tree::empty().encode().unwrap()).unwrap();

    // Build a DAG with linear chain, side branch, merge commit, diamond, and tag.
    let r1 = put_change(&store, &tree, vec![], 1);
    let r2 = put_change(&store, &tree, vec![r1.clone()], 2);
    let r3 = put_change(&store, &tree, vec![r2.clone()], 3);
    // Side branch off r1 of length 4 (gen 2, 3, 4, 5).
    let b1 = put_change(&store, &tree, vec![r1.clone()], 4);
    let b2 = put_change(&store, &tree, vec![b1.clone()], 5);
    let b3 = put_change(&store, &tree, vec![b2.clone()], 6);
    let b4 = put_change(&store, &tree, vec![b3.clone()], 7);
    // Merge of r3 (gen 3) and b4 (gen 5) -> gen 6.
    let m1 = put_change(&store, &tree, vec![r3.clone(), b4.clone()], 8);
    let m2 = put_change(&store, &tree, vec![m1.clone()], 9);
    // Unrelated root commit -> gen 1.
    let orphan = put_change(&store, &tree, vec![], 10);
    // Secondary workspace child of r2 -> gen 3.
    let ws2 = put_change(&store, &tree, vec![r2.clone()], 11);

    let view = View::new_with_workspaces(
        m2.clone(),
        vec![
            (b"main".to_vec(), m2.clone()),
            (b"side".to_vec(), b4.clone()),
            (b"orphan".to_vec(), orphan.clone()),
        ],
        vec![(b"v1".to_vec(), r2.clone())],
        vec![(b"ws2".to_vec(), ws2.clone())],
    )
    .unwrap();

    let mut graph = CommitGraphCache::empty([7u8; 16], HashAlgorithm::Sha384);
    for rev in [&r1, &r2, &r3, &b1, &b2, &b3, &b4, &m1, &m2, &orphan, &ws2] {
        graph.ensure_indexed(&store, rev, None).unwrap();
    }

    assert_eq!(graph.generation_of(&r1), Some(1));
    assert_eq!(graph.generation_of(&r2), Some(2));
    assert_eq!(graph.generation_of(&r3), Some(3));
    assert_eq!(graph.generation_of(&b4), Some(5));
    assert_eq!(graph.generation_of(&m1), Some(6));
    assert_eq!(graph.generation_of(&m2), Some(7));
    assert_eq!(graph.generation_of(&orphan), Some(1));
    assert_eq!(graph.generation_of(&ws2), Some(3));

    for target in [&r1, &r2, &r3, &b1, &b2, &b3, &b4, &m1, &m2, &orphan, &ws2] {
        let expected = baseline_strict_descendants(&store, &view, target);
        let actual = graph
            .strict_descendants(&store, &view, target, None)
            .unwrap();
        assert_eq!(actual, expected, "mismatch for target {target:?}");
        let uncached = strict_descendants_uncached(&store, &view, target, None).unwrap();
        assert_eq!(
            uncached, expected,
            "uncached mismatch for target {target:?}"
        );
        let has_desc = graph
            .has_strict_descendants(&store, &view, target, None)
            .unwrap();
        assert_eq!(has_desc, !expected.is_empty());
    }
}

#[test]
fn warm_cache_prunes_older_branches_and_tags_with_zero_store_reads() {
    let mut f = fixture();
    let init_rev = init(&mut f);
    let tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();

    // Build a 1,000-commit trunk with older release tags and side branches.
    let mut prev = init_rev;
    let mut tags = Vec::new();
    let mut branches = Vec::new();
    for i in 1..=1_000u64 {
        prev = put_change(f.repo.store(), &tree, vec![prev], i);
        if i % 200 == 0 {
            tags.push((format!("v{i}").into_bytes(), prev.clone()));
            let side = put_change(f.repo.store(), &tree, vec![prev.clone()], i + 10_000);
            branches.push((format!("branch-{i}").into_bytes(), side));
        }
    }
    let leaf_wc = put_change(f.repo.store(), &tree, vec![prev.clone()], 20_000);
    branches.push((b"main".to_vec(), prev));
    branches.sort_by(|a, b| a.0.cmp(&b.0));
    tags.sort_by(|a, b| a.0.cmp(&b.0));

    let view = View::new_with_workspaces(leaf_wc.clone(), branches, tags, vec![]).unwrap();
    CommitGraphCache::persist_for_view(&f.repo, &view, &[]);
    assert!(CommitGraphCache::path(&f.repo).is_file());

    let counting = CountingStore::new(f.repo.store());
    let mut changes = HashMap::new();
    let desc = strict_descendants_for_repo(&f.repo, &counting, &view, &leaf_wc, Some(&mut changes))
        .unwrap();
    assert!(desc.is_empty());
    assert_eq!(
        counting.get_count(),
        0,
        "warm commit-graph cache must perform 0 store reads for leaf @"
    );

    counting.reset();
    let has_desc =
        has_strict_descendants_for_repo(&f.repo, &counting, &view, &leaf_wc, None).unwrap();
    assert!(!has_desc);
    assert_eq!(
        counting.get_count(),
        0,
        "warm commit-graph cache must perform 0 store reads for has_strict_descendants"
    );
}

#[test]
fn overlay_store_layers_ephemeral_revisions_without_mutating_cache_on_disk() {
    let mut f = fixture();
    let init_rev = init(&mut f);
    let tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();

    let c1 = put_change(f.repo.store(), &tree, vec![init_rev], 1);
    let c2 = put_change(f.repo.store(), &tree, vec![c1.clone()], 2);
    let persisted_view = View::new_with_workspaces(
        c2.clone(),
        vec![(b"main".to_vec(), c1.clone())],
        vec![],
        vec![],
    )
    .unwrap();
    CommitGraphCache::persist_for_view(&f.repo, &persisted_view, &[]);

    let cache_path = CommitGraphCache::path(&f.repo);
    let before_bytes = fs::read(&cache_path).unwrap();

    // Create an ephemeral child of c2 in an overlay store (never persisted to repo.store()).
    let overlay = OverlayMemoryStore::new(f.repo.store(), f.repo.config().hash);
    let ephemeral_child = put_change(&overlay, &tree, vec![c2.clone()], 3);
    let overlay_view = View::new_with_workspaces(
        c2.clone(),
        vec![
            (b"main".to_vec(), c1),
            (b"ephemeral".to_vec(), ephemeral_child.clone()),
        ],
        vec![],
        vec![],
    )
    .unwrap();

    let counting = CountingStore::new(&overlay);
    let desc = strict_descendants_for_repo(&f.repo, &counting, &overlay_view, &c2, None).unwrap();
    assert_eq!(desc, HashSet::from([ephemeral_child]));
    assert_eq!(
        counting.get_count(),
        1,
        "only the single unindexed ephemeral revision should be read from the overlay store"
    );
    assert!(has_strict_descendants_for_repo(&f.repo, &counting, &overlay_view, &c2, None).unwrap());

    let after_bytes = fs::read(&cache_path).unwrap();
    assert_eq!(
        before_bytes, after_bytes,
        "overlay queries must never modify .ord/commit-graph.cache on disk"
    );
}

#[test]
fn corrupt_truncated_or_mismatched_cache_falls_back_transparently() {
    let mut f = fixture();
    let init_rev = init(&mut f);
    let tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let c1 = put_change(f.repo.store(), &tree, vec![init_rev], 1);
    let c2 = put_change(f.repo.store(), &tree, vec![c1.clone()], 2);
    let view = View::new_with_workspaces(
        c1.clone(),
        vec![(b"main".to_vec(), c2.clone())],
        vec![],
        vec![],
    )
    .unwrap();
    CommitGraphCache::persist_for_view(&f.repo, &view, &[]);

    let cache_path = f.repo.dir().join(COMMIT_GRAPH_FILE);
    let valid_bytes = fs::read(&cache_path).unwrap();

    // 1. Corrupted checksum trailer.
    let mut bad_crc = valid_bytes.clone();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 0xff;
    fs::write(&cache_path, &bad_crc).unwrap();
    assert!(CommitGraphCache::load(&f.repo).is_empty());
    assert_eq!(
        strict_descendants_for_repo(&f.repo, f.repo.store(), &view, &c1, None).unwrap(),
        HashSet::from([c2.clone()])
    );

    // 2. Truncated file.
    fs::write(&cache_path, &valid_bytes[..12]).unwrap();
    assert!(CommitGraphCache::load(&f.repo).is_empty());

    // 3. Wrong magic/version.
    let mut bad_magic = valid_bytes.clone();
    bad_magic[7] = 99;
    let body_len = bad_magic.len() - 4;
    let crc = pqvcs_kernel::crc32c(&bad_magic[..body_len]);
    bad_magic[body_len..].copy_from_slice(&crc.to_le_bytes());
    fs::write(&cache_path, &bad_magic).unwrap();
    assert!(CommitGraphCache::load(&f.repo).is_empty());

    // 4. Wrong repository UUID.
    let mut bad_repo = valid_bytes;
    bad_repo[8] ^= 0x01;
    let body_len = bad_repo.len() - 4;
    let crc = pqvcs_kernel::crc32c(&bad_repo[..body_len]);
    bad_repo[body_len..].copy_from_slice(&crc.to_le_bytes());
    fs::write(&cache_path, &bad_repo).unwrap();
    assert!(CommitGraphCache::load(&f.repo).is_empty());

    // 5. Missing file -> transparent fallback + rebuild on persist_for_view.
    fs::remove_file(&cache_path).unwrap();
    assert_eq!(
        strict_descendants_for_repo(&f.repo, f.repo.store(), &view, &c1, None).unwrap(),
        HashSet::from([c2])
    );
    assert!(
        !cache_path.exists(),
        "read-only query must not recreate deleted .ord/commit-graph.cache"
    );
    CommitGraphCache::persist_for_view(&f.repo, &view, &[]);
    assert!(cache_path.is_file());
    assert!(!CommitGraphCache::load(&f.repo).is_empty());
}
