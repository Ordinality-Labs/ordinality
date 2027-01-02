//! Unit tests verifying `ord fix` seeds `TreeCache` from `.ord/tree-stats.cache`
//! to take the `O(depth)` `patch_level_delta` fast path and persists newly
//! computed stats only on non-dry-run executions.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::prefs::{local_preferences_path, PrefKey, Preferences};
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::{build_tree, TreeCache, TreeStatsIndex};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_test_support::CountingStore;

use crate::ops::OpIndex;
use crate::repo::Repo;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = crate::test_tmp::temp_root().join(format!(
            "ord-fix-cache-unit-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn compute_fix_hits_patch_level_delta_on_warm_trees_and_persists_stats() {
    let dir = TempDir::new("patch-delta-warm");
    let repo = Repo::init(dir.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();

    // Configure a portable formatter that uppercases `target.txt`.
    let mut local_prefs = Preferences::new();
    #[cfg(unix)]
    let fmt_cmd = "tr a-z A-Z";
    #[cfg(windows)]
    let fmt_cmd =
        "python -c \"import sys; sys.stdout.buffer.write(sys.stdin.buffer.read().upper())\"";
    local_prefs
        .set(
            PrefKey::parse("fix.tool.upper.command").unwrap(),
            fmt_cmd.to_owned(),
        )
        .unwrap();
    local_prefs
        .set(
            PrefKey::parse("fix.tool.upper.patterns").unwrap(),
            "target.txt".to_owned(),
        )
        .unwrap();
    fs::write(local_preferences_path(repo.dir()), local_prefs.render()).unwrap();

    let hash_alg = repo.config().hash;
    let keep_blob = store_file(
        repo.store(),
        hash_alg,
        b"unchanged sibling\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let target_blob = store_file(
        repo.store(),
        hash_alg,
        b"hello world\n",
        &ChunkerParams::default(),
    )
    .unwrap();

    let mut parent_flat = BTreeMap::new();
    let mut wc_flat = BTreeMap::new();
    for i in 0..20usize {
        let path = format!("sib{i:02}/keep.txt").into_bytes();
        let entry = Entry {
            kind: EntryKind::File,
            target: keep_blob.clone(),
        };
        parent_flat.insert(path.clone(), entry.clone());
        wc_flat.insert(path, entry);
    }
    wc_flat.insert(
        b"target.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: target_blob,
        },
    );

    let parent_tree = build_tree(repo.store(), &parent_flat).unwrap();
    let wc_tree = build_tree(repo.store(), &wc_flat).unwrap();

    // Collect the 20 unchanged sibling subtree IDs from wc_tree.
    let wc_root = Tree::decode(&repo.store().get(&wc_tree).unwrap()).unwrap();
    let sibling_subtree_ids: Vec<_> = wc_root
        .entries()
        .iter()
        .filter(|e| e.kind == EntryKind::Directory)
        .map(|e| e.target.clone())
        .collect();
    assert_eq!(sibling_subtree_ids.len(), 20);

    let parent_change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: parent_tree,
        description: b"base".to_vec(),
        time: SystemClock.now(),
    };
    let parent_id = repo.store().put(&parent_change.encode().unwrap()).unwrap();
    let wc_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![parent_id],
        predecessors: Vec::new(),
        tree: wc_tree.clone(),
        description: b"edit target".to_vec(),
        time: SystemClock.now(),
    };
    let wc_id = repo.store().put(&wc_change.encode().unwrap()).unwrap();
    let view = View::new(wc_id, Vec::new()).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();

    let args = super::FixArgs {
        source: Vec::new(),
        revset: vec!["@".to_owned()],
        include_unchanged_files: false,
        tool: Vec::new(),
        dry_run: false,
        force: false,
    };

    // 1. Cold dry-run: falls back to patch_level_full (reads all 20 sibling
    // subtrees) and must NOT create `.ord/tree-stats.cache`.
    let cache_path = TreeStatsIndex::path(&repo);
    assert!(!cache_path.exists());
    let cold_counting = CountingStore::new(repo.store());
    let (dry_plan, _) =
        super::compute_fix(&repo, &cold_counting, &idx, &view, &args, true).unwrap();
    assert!(dry_plan.is_some());
    assert!(
        !cache_path.exists(),
        "fix --dry-run must not create .ord/tree-stats.cache"
    );
    for sib_id in &sibling_subtree_ids {
        assert!(
            cold_counting.get_count_for(sib_id) >= 1,
            "cold fix should walk unchanged sibling subtree via patch_level_full"
        );
    }

    // 2. Warm non-dry-run: seed `.ord/tree-stats.cache` for wc_tree, then run
    // compute_fix and verify zero unchanged sibling subtrees are read
    // (proving `patch_level_delta` fast path) and new tree stats are persisted.
    let mut seed_cache = TreeCache::new(repo.store());
    assert!(!seed_cache.has_conflict(&wc_tree).unwrap());
    seed_cache.persist_local_stats(&repo);
    assert!(cache_path.exists());

    let warm_counting = CountingStore::new(repo.store());
    let (warm_plan, _) =
        super::compute_fix(&repo, &warm_counting, &idx, &view, &args, false).unwrap();
    let warm_plan = warm_plan.expect("fix should rewrite formatted revision");
    for sib_id in &sibling_subtree_ids {
        assert_eq!(
            warm_counting.get_count_for(sib_id),
            0,
            "warm fix must take patch_level_delta and skip unchanged sibling subtrees"
        );
    }

    let mut persisted = TreeStatsIndex::load_from(&cache_path, 65_536);
    assert!(
        persisted.get(&warm_plan.new_wc_tree).is_some(),
        "non-dry-run fix must persist newly formatted tree stats into .ord/tree-stats.cache"
    );
}
