use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use pqvcs_cli_core::commit_graph::CommitGraphCache;
use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::edit::is_in_place_revision;

struct CountingStore<'a, S: ObjectStore + ?Sized> {
    inner: &'a S,
    gets: AtomicUsize,
    read_ids: Mutex<Vec<ObjectId>>,
}

impl<'a, S: ObjectStore + ?Sized> CountingStore<'a, S> {
    fn new(inner: &'a S) -> Self {
        Self {
            inner,
            gets: AtomicUsize::new(0),
            read_ids: Mutex::new(Vec::new()),
        }
    }

    fn get_count(&self) -> usize {
        self.gets.load(Ordering::Relaxed)
    }

    fn reset(&self) {
        self.gets.store(0, Ordering::Relaxed);
        self.read_ids.lock().unwrap().clear();
    }
}

impl<S: ObjectStore + ?Sized> ObjectStore for CountingStore<'_, S> {
    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.gets.fetch_add(1, Ordering::Relaxed);
        self.read_ids.lock().unwrap().push(id.clone());
        self.inner.get(id)
    }

    fn put(&self, bytes: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

#[test]
fn is_in_place_revision_never_walks_older_branches_or_tags_on_warm_cache() {
    let mut f = fixture();
    let init_rev = init(&mut f);
    let tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();

    let mut prev = init_rev;
    let mut historical_ids = HashSet::new();
    let mut branches = Vec::new();
    let mut tags = Vec::new();
    let mut mid_rev = None;

    for seq in 1..=1_500u64 {
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![prev],
            predecessors: Vec::new(),
            tree: tree.clone(),
            description: format!("commit {seq}").into_bytes(),
            time: seq,
        };
        prev = f.repo.store().put(&change.encode().unwrap()).unwrap();
        historical_ids.insert(prev.clone());
        if seq == 1_495 {
            mid_rev = Some(prev.clone());
        }
        if seq % 250 == 0 {
            tags.push((format!("v{seq}").into_bytes(), prev.clone()));
            let side = Change {
                id: ChangeId::random().unwrap(),
                parents: vec![prev.clone()],
                predecessors: Vec::new(),
                tree: tree.clone(),
                description: format!("side {seq}").into_bytes(),
                time: seq + 10_000,
            };
            let side_id = f.repo.store().put(&side.encode().unwrap()).unwrap();
            historical_ids.insert(side_id.clone());
            branches.push((format!("branch-{seq}").into_bytes(), side_id));
        }
    }

    let trunk_tip = prev;
    let leaf_wc = f
        .repo
        .store()
        .put(
            &Change {
                id: ChangeId::random().unwrap(),
                parents: vec![trunk_tip.clone()],
                predecessors: Vec::new(),
                tree,
                description: Vec::new(),
                time: 99_999,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    branches.push((b"main".to_vec(), trunk_tip));
    branches.sort_by(|a, b| a.0.cmp(&b.0));
    tags.sort_by(|a, b| a.0.cmp(&b.0));

    let leaf_view =
        View::new_with_workspaces(leaf_wc.clone(), branches.clone(), tags.clone(), Vec::new())
            .unwrap();
    CommitGraphCache::persist_for_view(&f.repo, &leaf_view, &[]);

    // 1. Leaf `@` check must return false with 0 store reads.
    let counting = CountingStore::new(f.repo.store());
    assert!(
        !is_in_place_revision(&f.repo, &counting, &leaf_view, &leaf_wc).unwrap(),
        "unanchored leaf @ must not be classified as in-place"
    );
    assert_eq!(
        counting.get_count(),
        0,
        "is_in_place_revision on leaf @ must perform 0 store reads with warm commit-graph cache"
    );

    // 2. Mid-stack `@` check must return true with early exit and 0 store reads.
    let mid = mid_rev.unwrap();
    let mid_view = View::new_with_workspaces(mid.clone(), branches, tags, Vec::new()).unwrap();
    counting.reset();
    assert!(
        is_in_place_revision(&f.repo, &counting, &mid_view, &mid).unwrap(),
        "mid-stack revision with descendants must be classified as in-place"
    );
    assert_eq!(
        counting.get_count(),
        0,
        "is_in_place_revision on mid-stack @ must perform 0 store reads with warm commit-graph cache"
    );
}
