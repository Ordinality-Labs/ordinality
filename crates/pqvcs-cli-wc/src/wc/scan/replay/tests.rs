use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::commit_graph::CommitGraphCache;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::tree::TreeCache;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_test_support::CountingStore;

use super::{empty_tree_id, find_strict_descendants, load_change, store_changed_view_with_replay};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestRepoDir(PathBuf);

impl TestRepoDir {
    fn new(label: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = pqvcs_cli_core::test_tmp::temp_root()
            .join(format!("ord-{label}-{}-{seq}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestRepoDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn put_change(
    store: &dyn ObjectStore,
    tree: &ObjectId,
    parents: Vec<ObjectId>,
    seq: u64,
) -> (ObjectId, Change) {
    let mut id_bytes = [0u8; 16];
    id_bytes[..8].copy_from_slice(&seq.to_le_bytes());
    let change = Change {
        id: ChangeId(id_bytes),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: format!("commit-{seq}").into_bytes(),
        time: seq,
    };
    let id = store.put(&change.encode().unwrap()).unwrap();
    (id, change)
}

#[test]
fn leaf_dirty_scan_performs_zero_historical_change_reads_with_warm_commit_graph() {
    const HISTORY: usize = 2_000;
    let dir = TestRepoDir::new("wc-replay-leaf");
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let batch = repo.store().batch();
    let tree = empty_tree_id(&batch).unwrap();

    let (mut prev_id, mut prev_change) = put_change(&batch, &tree, vec![], 1);
    let mut chain = vec![prev_id.clone()];
    for seq in 2..=(HISTORY as u64) {
        let (id, ch) = put_change(&batch, &tree, vec![prev_id], seq);
        prev_id = id;
        prev_change = ch;
        chain.push(prev_id.clone());
    }
    batch.finish().unwrap();
    let counting = CountingStore::new(repo.store());
    let leaf_ws = prev_id;
    let leaf_change = prev_change;
    let mid_rev = chain[HISTORY - 5].clone();
    let mid_change = load_change(&counting, &mid_rev).unwrap();

    let multi_ref_view = View::new_with_workspaces(
        leaf_ws.clone(),
        vec![
            (b"main".to_vec(), chain[HISTORY - 2].clone()),
            (b"release-1".to_vec(), chain[400].clone()),
            (b"release-2".to_vec(), chain[1200].clone()),
        ],
        vec![
            (b"v1.0".to_vec(), chain[100].clone()),
            (b"v2.0".to_vec(), chain[1500].clone()),
        ],
        vec![(b"ws-old".to_vec(), chain[200].clone())],
    )
    .unwrap();

    // Warm `.ord/commit-graph.cache` as mutating operations do.
    CommitGraphCache::persist_view(&repo, repo.store(), &multi_ref_view);
    assert!(CommitGraphCache::path(&repo).is_file());

    // Leaf `@` dirty scan must perform ZERO store.get reads!
    counting.reset();
    let mut changes = HashMap::new();
    let desc = find_strict_descendants(
        &repo,
        &counting,
        &multi_ref_view,
        &leaf_ws,
        &leaf_change,
        &mut changes,
    )
    .unwrap();
    assert!(desc.is_empty());
    assert_eq!(
        counting.get_count(),
        0,
        "leaf @ dirty scan must perform 0 historical Change::decode reads with warm cache"
    );

    // Full `store_changed_view_with_replay` on leaf `@` also performs 0 store.get reads.
    counting.reset();
    let mut tree_cache = TreeCache::new(&counting);
    let stored = store_changed_view_with_replay(
        &repo,
        &mut tree_cache,
        &multi_ref_view,
        &leaf_ws,
        &leaf_change,
        tree.clone(),
        Some(9999),
    )
    .unwrap();
    assert_eq!(stored.created.len(), 1);
    assert_eq!(
        counting.get_count(),
        0,
        "store_changed_view_with_replay on leaf @ must perform 0 store reads"
    );

    // Mid-stack `@` finds exact 4 strict descendants with 0 store.get reads.
    let mid_view = View::new_with_workspaces(
        mid_rev.clone(),
        vec![
            (b"main".to_vec(), leaf_ws.clone()),
            (b"release-1".to_vec(), chain[400].clone()),
        ],
        vec![(b"v1.0".to_vec(), chain[100].clone())],
        vec![],
    )
    .unwrap();
    counting.reset();
    let mut mid_changes = HashMap::new();
    let mid_desc = find_strict_descendants(
        &repo,
        &counting,
        &mid_view,
        &mid_rev,
        &mid_change,
        &mut mid_changes,
    )
    .unwrap();
    assert_eq!(mid_desc.len(), 4);
    assert_eq!(counting.get_count(), 0);

    // Corrupting `.ord/commit-graph.cache` degrades cleanly to ObjectStore fallback.
    fs::write(CommitGraphCache::path(&repo), b"corrupt-bytes").unwrap();
    let mut fallback_changes = HashMap::new();
    let fallback_desc = find_strict_descendants(
        &repo,
        &counting,
        &mid_view,
        &mid_rev,
        &mid_change,
        &mut fallback_changes,
    )
    .unwrap();
    assert_eq!(fallback_desc, mid_desc);

    // Deleting `.ord/commit-graph.cache` also degrades cleanly.
    fs::remove_file(CommitGraphCache::path(&repo)).unwrap();
    let mut missing_changes = HashMap::new();
    let missing_desc = find_strict_descendants(
        &repo,
        &counting,
        &multi_ref_view,
        &leaf_ws,
        &leaf_change,
        &mut missing_changes,
    )
    .unwrap();
    assert!(missing_desc.is_empty());
}
