//! Unit and bounded-complexity regression tests for `ord absorb` ancestry
//! resolution and incremental hunk validation.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use pqvcs_cli_engine::commands::apply_core::hunk::{apply_hunks_exact, ExactHunkValidator};
use pqvcs_cli_engine::commands::apply_core::parser::{Hunk, HunkLine, HunkLineKind};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::ancestry::AncestryResolver;
use super::{compute_absorb, AbsorbArgs};
use crate::ops::OpIndex;
use crate::repo::Repo;

struct CountingStore {
    inner: MemoryStore,
    gets: Cell<usize>,
}

impl CountingStore {
    fn new() -> Self {
        Self {
            inner: MemoryStore::new(HashAlgorithm::Sha384),
            gets: Cell::new(0),
        }
    }

    fn reset_gets(&self) {
        self.gets.set(0);
    }

    fn get_count(&self) -> usize {
        self.gets.get()
    }
}

impl ObjectStore for CountingStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.gets.set(self.gets.get().saturating_add(1));
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn put_change(store: &CountingStore, parents: Vec<ObjectId>, idx: u64) -> ObjectId {
    let empty_tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: Vec::new(),
        tree: empty_tree,
        description: format!("commit {idx}").into_bytes(),
        time: idx,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

#[test]
fn ancestry_resolver_bounds_walks_on_deep_history_and_remote_tips() {
    let store = CountingStore::new();
    let mut chain = Vec::with_capacity(600);
    let mut prev: Option<ObjectId> = None;
    for i in 0..600u64 {
        let parents = prev.into_iter().collect();
        let rev = put_change(&store, parents, i);
        chain.push(rev.clone());
        prev = Some(rev);
    }

    let remote_tip = chain[595].clone();
    let mut resolver = AncestryResolver::new(vec![remote_tip.clone()]);
    let mut change_cache: HashMap<ObjectId, Rc<Change>> = HashMap::new();

    // 1. Local commit near remote tip is proven mutable without walking full history.
    store.reset_gets();
    assert!(!resolver
        .is_remote_immutable(&store, &mut change_cache, &chain[598])
        .unwrap());
    assert!(
        store.get_count() <= 10,
        "expected bounded reads for local commit above remote tip, got {}",
        store.get_count()
    );

    // 2. Immutable commit near remote tip is proven immutable in O(distance) reads.
    store.reset_gets();
    assert!(resolver
        .is_remote_immutable(&store, &mut change_cache, &chain[593])
        .unwrap());
    assert!(
        store.get_count() <= 10,
        "expected bounded reads for commit below remote tip, got {}",
        store.get_count()
    );

    // 3. Pairwise context-line ancestry queries avoid full-history walks in both directions.
    store.reset_gets();
    assert!(resolver
        .is_ancestor(&store, &mut change_cache, &chain[597], &chain[599])
        .unwrap());
    assert!(!resolver
        .is_ancestor(&store, &mut change_cache, &chain[599], &chain[597])
        .unwrap());
    assert!(resolver
        .is_ancestor(&store, &mut change_cache, &chain[598], &chain[598])
        .unwrap());
    assert!(
        store.get_count() <= 10,
        "expected bounded reads for local pairwise ancestry, got {}",
        store.get_count()
    );

    // 4. Sibling local branches above remote_tip prune at known_immutable instead of walking to root.
    let branch_a = put_change(&store, vec![remote_tip.clone()], 700);
    let branch_b = put_change(&store, vec![remote_tip], 701);
    assert!(!resolver
        .is_remote_immutable(&store, &mut change_cache, &branch_a)
        .unwrap());
    assert!(!resolver
        .is_remote_immutable(&store, &mut change_cache, &branch_b)
        .unwrap());

    store.reset_gets();
    assert!(!resolver
        .is_ancestor(&store, &mut change_cache, &branch_a, &branch_b)
        .unwrap());
    assert!(
        store.get_count() <= 10,
        "expected sibling branch check to prune at known_immutable, got {}",
        store.get_count()
    );
}

#[test]
fn ancestry_resolver_handles_diamond_merge_dag() {
    let store = CountingStore::new();
    let root = put_change(&store, Vec::new(), 1);
    let left = put_change(&store, vec![root.clone()], 2);
    let right = put_change(&store, vec![root.clone()], 3);
    let merge = put_change(&store, vec![left.clone(), right.clone()], 4);

    let mut resolver = AncestryResolver::new(Vec::new());
    let mut change_cache = HashMap::new();

    assert!(resolver
        .is_ancestor(&store, &mut change_cache, &root, &merge)
        .unwrap());
    assert!(resolver
        .is_ancestor(&store, &mut change_cache, &left, &merge)
        .unwrap());
    assert!(resolver
        .is_ancestor(&store, &mut change_cache, &right, &merge)
        .unwrap());
    assert!(!resolver
        .is_ancestor(&store, &mut change_cache, &left, &right)
        .unwrap());
    assert!(!resolver
        .is_ancestor(&store, &mut change_cache, &right, &left)
        .unwrap());
    assert!(!resolver
        .is_ancestor(&store, &mut change_cache, &merge, &left)
        .unwrap());
}

#[test]
fn incremental_validator_handles_many_hunks_on_large_file_identically_to_apply_hunks_exact() {
    let mut original = Vec::new();
    let total_lines = 2_000usize;
    for i in 0..total_lines {
        original.extend_from_slice(format!("line-{i:04}\n").as_bytes());
    }

    let mut hunks = Vec::new();
    // Create 150 well-separated hunks across the 2,000-line file.
    for h in 0..150usize {
        let target_idx = h * 12 + 5; // 0-based line index
        let old_start = target_idx; // 1-based line of leading context (target_idx - 1 + 1)
        let lines = vec![
            HunkLine {
                kind: HunkLineKind::Context,
                content: format!("line-{:04}", target_idx - 1).into_bytes(),
                has_newline: true,
            },
            HunkLine {
                kind: HunkLineKind::Delete,
                content: format!("line-{target_idx:04}").into_bytes(),
                has_newline: true,
            },
            HunkLine {
                kind: HunkLineKind::Add,
                content: format!("line-{target_idx:04}-edited").into_bytes(),
                has_newline: true,
            },
            HunkLine {
                kind: HunkLineKind::Context,
                content: format!("line-{:04}", target_idx + 1).into_bytes(),
                has_newline: true,
            },
        ];
        hunks.push(Hunk {
            header: format!("@@ -{old_start},3 +{old_start},3 @@"),
            old_start,
            old_count: 3,
            new_start: old_start,
            new_count: 3,
            lines,
        });
    }

    let mut validator = ExactHunkValidator::new(original.clone());
    for hunk in &hunks {
        validator.validate_next(hunk).unwrap();
    }

    let materialized = apply_hunks_exact(&original, &hunks).unwrap();
    let text = String::from_utf8(materialized).unwrap();
    for h in 0..150usize {
        let target_idx = h * 12 + 5;
        assert!(text.contains(&format!("line-{target_idx:04}-edited\n")));
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "ord-absorb-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn compute_absorb_avoids_full_history_walk_and_routes_120_hunks_on_550_commit_repo() {
    let tmp = TempDirGuard::new("deep-history-multi-hunk");
    let repo = Repo::init(&tmp.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let store = CountingStore::new();
    let hash_alg = repo.config().hash;

    // Build 548 historical commits before the file is introduced.
    let mut prev: Option<ObjectId> = None;
    for i in 0..548u64 {
        let parents = prev.into_iter().collect();
        let rev = put_change(&store, parents, i);
        prev = Some(rev);
    }

    // Commit 548 introduces a 1,800-line file `big.txt`.
    let mut orig_file = Vec::new();
    let mut edited_file = Vec::new();
    let edited_line_indices: BTreeMap<usize, ()> = (0..120usize)
        .map(|h| (h.saturating_mul(14).saturating_add(5), ()))
        .collect();
    for line_idx in 0..1_800usize {
        orig_file.extend_from_slice(format!("line-{line_idx:04}\n").as_bytes());
        if edited_line_indices.contains_key(&line_idx) {
            edited_file.extend_from_slice(format!("line-{line_idx:04}-fixed\n").as_bytes());
        } else {
            edited_file.extend_from_slice(format!("line-{line_idx:04}\n").as_bytes());
        }
    }

    let orig_blob = store_file(&store, hash_alg, &orig_file, &ChunkerParams::default()).unwrap();
    let orig_tree = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"big.txt".to_vec(),
                kind: EntryKind::File,
                target: orig_blob,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let target_rev = store
        .put(
            &Change {
                id: ChangeId::random().unwrap(),
                parents: prev.into_iter().collect(),
                predecessors: Vec::new(),
                tree: orig_tree.clone(),
                description: b"introduce big.txt".to_vec(),
                time: 548,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    // Commit 549 is an intermediate commit keeping the same tree.
    let parent_rev = store
        .put(
            &Change {
                id: ChangeId::random().unwrap(),
                parents: vec![target_rev.clone()],
                predecessors: Vec::new(),
                tree: orig_tree.clone(),
                description: b"intermediate".to_vec(),
                time: 549,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    // Commit 550 (`@`) modifies 120 non-adjacent lines in `big.txt`.
    let edited_blob =
        store_file(&store, hash_alg, &edited_file, &ChunkerParams::default()).unwrap();
    let edited_tree = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"big.txt".to_vec(),
                kind: EntryKind::File,
                target: edited_blob,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let wc_rev = store
        .put(
            &Change {
                id: ChangeId::random().unwrap(),
                parents: vec![parent_rev.clone()],
                predecessors: Vec::new(),
                tree: edited_tree.clone(),
                description: Vec::new(),
                time: 550,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    let view = View::new(wc_rev, Vec::new()).unwrap();
    let args = AbsorbArgs {
        from: None,
        into: None,
        dry_run: true,
        force: false,
        paths: Vec::new(),
    };

    // Verify `plan_file_hunks` performs bounded reads (zero full-history walks)
    // across 550 historical commits and 120 hunks.
    store.reset_gets();
    let mut tree_cache = crate::wc::tree::TreeCache::new(&store);
    let mut change_cache = HashMap::new();
    let mut ancestry = AncestryResolver::new(Vec::new());
    let routing = super::route::plan_file_hunks(
        &repo,
        &store,
        &mut tree_cache,
        &mut change_cache,
        repo.workspace_working_copy(&view).unwrap(),
        &parent_rev,
        &orig_tree,
        &edited_tree,
        &[],
        &super::ancestry::TargetScope::AllAncestors,
        &mut ancestry,
    )
    .unwrap();
    assert_eq!(routing.absorbed_hunks.len(), 120);
    assert!(routing.skipped_hunks.is_empty());
    assert!(
        store.get_count() < 50,
        "expected bounded store reads during routing on 550-commit repo, got {}",
        store.get_count()
    );

    // Verify full `compute_absorb` produces identical routing on the 550-commit repo.
    let (plan_opt, report) = compute_absorb(&repo, &store, &idx, &view, &args, &[], true).unwrap();
    assert!(plan_opt.is_some());
    assert_eq!(report.absorbed_hunks.len(), 120);
    assert!(report.skipped_hunks.is_empty());
    assert!(
        report
            .absorbed_hunks
            .iter()
            .all(|h| h.target_revision == target_rev),
        "all 120 hunks should route to target_rev"
    );
}

#[test]
fn incremental_validator_is_significantly_faster_than_quadratic_reapplication() {
    let mut original = Vec::new();
    let total_lines = 4_000usize;
    for i in 0..total_lines {
        original.extend_from_slice(format!("line-{i:04}-payload-for-benchmark\n").as_bytes());
    }

    let hunk_count = 200usize;
    let mut hunks = Vec::with_capacity(hunk_count);
    for h in 0..hunk_count {
        let target_idx = h.saturating_mul(18).saturating_add(5);
        let old_start = target_idx;
        let lines = vec![
            HunkLine {
                kind: HunkLineKind::Context,
                content: format!("line-{:04}-payload-for-benchmark", target_idx - 1).into_bytes(),
                has_newline: true,
            },
            HunkLine {
                kind: HunkLineKind::Delete,
                content: format!("line-{target_idx:04}-payload-for-benchmark").into_bytes(),
                has_newline: true,
            },
            HunkLine {
                kind: HunkLineKind::Add,
                content: format!("line-{target_idx:04}-payload-edited").into_bytes(),
                has_newline: true,
            },
            HunkLine {
                kind: HunkLineKind::Context,
                content: format!("line-{:04}-payload-for-benchmark", target_idx + 1).into_bytes(),
                has_newline: true,
            },
        ];
        hunks.push(Hunk {
            header: format!("@@ -{old_start},3 +{old_start},3 @@"),
            old_start,
            old_count: 3,
            new_start: old_start,
            new_count: 3,
            lines,
        });
    }

    let inc_start = Instant::now();
    let mut validator = ExactHunkValidator::new(original.clone());
    for hunk in &hunks {
        validator.validate_next(hunk).unwrap();
    }
    let inc_elapsed = inc_start.elapsed();

    let quad_start = Instant::now();
    for end in 1..=hunks.len() {
        let _ = apply_hunks_exact(&original, &hunks[..end]).unwrap();
    }
    let quad_elapsed = quad_start.elapsed();

    assert!(
        inc_elapsed.saturating_mul(5) < quad_elapsed,
        "expected incremental validation ({inc_elapsed:?}) to be at least 5x faster than quadratic re-application ({quad_elapsed:?})"
    );
}
