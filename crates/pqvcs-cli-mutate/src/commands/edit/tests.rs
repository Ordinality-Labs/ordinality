use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::commit_graph::CommitGraphCache;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_test_support::CountingStore;

use super::is_in_place_revision;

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
) -> ObjectId {
    let mut id_bytes = [0u8; 16];
    id_bytes[..8].copy_from_slice(&seq.to_le_bytes());
    let change = Change {
        id: ChangeId(id_bytes),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: format!("rev-{seq}").into_bytes(),
        time: seq,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

#[test]
fn is_in_place_revision_avoids_historical_reads_and_never_mutates_cache_on_overlay() {
    const HISTORY: usize = 1_500;
    let dir = TestRepoDir::new("edit-in-place-cache");
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let batch = repo.store().batch();
    let tree = batch.put(&Tree::empty().encode().unwrap()).unwrap();

    let mut prev = put_change(&batch, &tree, vec![], 1);
    let mut chain = vec![prev.clone()];
    for seq in 2..=(HISTORY as u64) {
        prev = put_change(&batch, &tree, vec![prev], seq);
        chain.push(prev.clone());
    }
    batch.finish().unwrap();
    let counting = CountingStore::new(repo.store());
    let leaf_wc = chain.last().unwrap().clone();
    let mid_rev = chain[HISTORY - 5].clone();

    let view = View::new_with_workspaces(
        leaf_wc.clone(),
        vec![
            (b"main".to_vec(), chain[HISTORY - 2].clone()),
            (b"old-branch".to_vec(), chain[300].clone()),
        ],
        vec![(b"v1.0".to_vec(), chain[100].clone())],
        vec![],
    )
    .unwrap();

    CommitGraphCache::persist_view(&repo, repo.store(), &view);
    let cache_path = CommitGraphCache::path(&repo);
    let before_cache_bytes = fs::read(&cache_path).unwrap();

    // 1. Leaf `@` check with warm cache does 0 store reads.
    counting.reset();
    assert!(!is_in_place_revision(&repo, &counting, &view, &leaf_wc).unwrap());
    assert_eq!(
        counting.get_count(),
        0,
        "is_in_place_revision on leaf @ must perform 0 store reads"
    );

    // 2. Ephemeral leaf `@` in ScanOverlayStore does 0 backing store reads
    //    and leaves `.ord/commit-graph.cache` completely untouched.
    counting.reset();
    let overlay = ScanOverlayStore::new(&counting, HashAlgorithm::Sha384);
    let ephemeral_wc = put_change(&overlay, &tree, vec![chain[HISTORY - 2].clone()], 9999);
    let overlay_view = View::new_with_workspaces(
        ephemeral_wc.clone(),
        view.branches().to_vec(),
        view.tags().to_vec(),
        vec![],
    )
    .unwrap();
    assert!(!is_in_place_revision(&repo, &overlay, &overlay_view, &ephemeral_wc).unwrap());
    assert_eq!(
        counting.get_count(),
        0,
        "ephemeral overlay check must perform 0 backing store reads"
    );
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        before_cache_bytes,
        "overlay check must never mutate .ord/commit-graph.cache"
    );

    // 3. Mid-stack `@` exits early with 0 store reads.
    let mid_view = View::new_with_workspaces(
        mid_rev.clone(),
        vec![
            (b"main".to_vec(), leaf_wc),
            (b"old-branch".to_vec(), chain[300].clone()),
        ],
        vec![(b"v1.0".to_vec(), chain[100].clone())],
        vec![],
    )
    .unwrap();
    counting.reset();
    assert!(is_in_place_revision(&repo, &counting, &mid_view, &mid_rev).unwrap());
    assert_eq!(counting.get_count(), 0);
}
