use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use pqvcs_cli_engine::revset::ancestors_of_with;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::merge::{failing_checks, slice_stack_up_to};
use super::stack::{
    build_stack_links, collect_ordered_stack_from_view, plan_stack_nav_edits, remove_stack_section,
    sync_stack_section, upsert_stack_section, StackEntry, StackPrSnapshot,
};
use super::sync::plan_branch_replay;
use crate::forge::CheckStatus;

struct CountingStore {
    inner: MemoryStore,
    reads: Mutex<HashMap<ObjectId, usize>>,
}

impl CountingStore {
    fn new() -> Self {
        Self {
            inner: MemoryStore::new(HashAlgorithm::Sha384),
            reads: Mutex::new(HashMap::new()),
        }
    }

    fn reset_counts(&self) {
        self.reads.lock().expect("lock").clear();
    }

    fn total_reads(&self) -> usize {
        self.reads.lock().expect("lock").values().sum()
    }

    fn reads_for(&self, id: &ObjectId) -> usize {
        self.reads
            .lock()
            .expect("lock")
            .get(id)
            .copied()
            .unwrap_or(0)
    }

    fn max_reads_per_object(&self) -> usize {
        self.reads
            .lock()
            .expect("lock")
            .values()
            .copied()
            .max()
            .unwrap_or(0)
    }
}

impl ObjectStore for CountingStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        let mut reads = self.reads.lock().expect("lock");
        let entry = reads.entry(id.clone()).or_insert(0);
        *entry = entry.saturating_add(1);
        drop(reads);
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn empty_tree(store: &CountingStore) -> ObjectId {
    let tree = Tree::new(Vec::new()).expect("empty tree");
    store
        .put(&tree.encode().expect("encode tree"))
        .expect("put tree")
}

fn commit(
    store: &CountingStore,
    tree: &ObjectId,
    parents: Vec<ObjectId>,
    desc: &str,
    time: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId::random().expect("change id"),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: desc.as_bytes().to_vec(),
        time,
    };
    store
        .put(&change.encode().expect("encode change"))
        .expect("put change")
}

#[test]
fn collect_ordered_stack_from_view_handles_linear_diamond_and_unrelated_branches() {
    let store = CountingStore::new();
    let tree = empty_tree(&store);

    let mut trunk = commit(&store, &tree, Vec::new(), "root", 1);
    for i in 2..=180u64 {
        trunk = commit(&store, &tree, vec![trunk], &format!("trunk-{i}"), i);
    }

    let mut branches = vec![(b"main".to_vec(), trunk.clone())];
    for b in 0..12u64 {
        let mut tip = trunk.clone();
        for step in 0..3u64 {
            tip = commit(
                &store,
                &tree,
                vec![tip],
                &format!("unrelated-{b}-{step}"),
                2000 + b * 10 + step,
            );
        }
        branches.push((format!("unrelated/{b}").into_bytes(), tip));
    }

    // Diamond stack: trunk -> base -> {b-left, a-right} -> merge.
    let base = commit(&store, &tree, vec![trunk.clone()], "Base commit", 500);
    let b_left = commit(&store, &tree, vec![base.clone()], "Left branch", 501);
    let a_right = commit(&store, &tree, vec![base.clone()], "Right branch", 502);
    let merge = commit(
        &store,
        &tree,
        vec![b_left.clone(), a_right.clone()],
        "Merge tip",
        503,
    );
    let wc = commit(&store, &tree, vec![merge.clone()], "wc", 504);

    branches.push((b"feat/base".to_vec(), base));
    branches.push((b"feat/b-left".to_vec(), b_left));
    branches.push((b"feat/a-right".to_vec(), a_right));
    branches.push((b"feat/merge".to_vec(), merge));

    let view = View::new(wc.clone(), branches).expect("view");
    store.reset_counts();

    let entries =
        collect_ordered_stack_from_view(&store, &view, &wc, &[trunk], Some("main"), "main", None)
            .expect("collect stack");

    let pairs: Vec<(&str, &str, &str)> = entries
        .iter()
        .map(|e| {
            (
                e.head_ref.as_str(),
                e.base_ref.as_str(),
                e.description.as_str(),
            )
        })
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("feat/base", "main", "Base commit"),
            ("feat/a-right", "feat/base", "Right branch"),
            ("feat/b-left", "feat/base", "Left branch"),
            // `merge` has depth 3; both `a-right` and `b-left` have depth 1, and
            // `max_by_key` picks the later equal-depth item (`feat/b-left`).
            ("feat/merge", "feat/b-left", "Merge tip"),
        ]
    );
    // 180 trunk + 36 unrelated + 4 stack + 1 wc = 221 reachable Changes.
    // Every Change must be read at most once (zero re-decodes during ordering or descriptions).
    assert_eq!(store.total_reads(), 221);
    assert_eq!(store.max_reads_per_object(), 1);
}

#[test]
fn plan_branch_replay_skips_unrelated_branches_and_matches_full_walk() {
    let store = CountingStore::new();
    let tree = empty_tree(&store);

    // Build a 200-commit trunk history.
    let mut t0 = commit(&store, &tree, Vec::new(), "root", 1);
    for i in 2..=200u64 {
        t0 = commit(&store, &tree, vec![t0], &format!("trunk-{i}"), i);
    }
    // Updated trunk advances one commit past t0.
    let t1 = commit(&store, &tree, vec![t0.clone()], "trunk-new", 201);

    // 25 unrelated branches off t0 that are NOT in the sync plan.
    let mut unrelated_commits = Vec::new();
    for b in 0..25u64 {
        let mut tip = t0.clone();
        for step in 0..5u64 {
            tip = commit(
                &store,
                &tree,
                vec![tip],
                &format!("unrelated-{b}-{step}"),
                1000 + b * 10 + step,
            );
            unrelated_commits.push(tip.clone());
        }
    }

    // Stack above t0:
    //   feat/1: t0 -> a1 -> a2 (merged into t1)
    //   feat/2: a2 -> b1 -> b2 (needs rebase onto t1)
    //   feat/3: merge(b2, t0) -> c1 (multi-parent commit with parent in old_base)
    //   feat/up-to-date: t1 -> u1 (already descends from t1)
    let a1 = commit(&store, &tree, vec![t0.clone()], "a1", 300);
    let a2 = commit(&store, &tree, vec![a1.clone()], "a2", 301);
    let b1 = commit(&store, &tree, vec![a2.clone()], "b1", 302);
    let b2 = commit(&store, &tree, vec![b1.clone()], "b2", 303);
    let m1 = commit(&store, &tree, vec![b2.clone(), t0.clone()], "m1", 304);
    let c1 = commit(&store, &tree, vec![m1.clone()], "c1", 305);
    let u1 = commit(&store, &tree, vec![t1.clone()], "u1", 306);

    // Reference helper computing exact full-history result for equivalence checks.
    let reference_replay = |old_tip: &ObjectId,
                            old_base: &ObjectId,
                            new_base: &ObjectId,
                            old_base_merged: bool|
     -> Option<HashSet<ObjectId>> {
        let old_anc = ancestors_of_with(&store, [old_tip.clone()]).expect("ref old");
        if old_anc.contains(new_base) && !old_base_merged {
            return None;
        }
        let excluded = ancestors_of_with(&store, [old_base.clone()]).expect("ref base");
        let to_replay: HashSet<ObjectId> = old_anc
            .into_iter()
            .filter(|id| !excluded.contains(id))
            .collect();
        if to_replay.is_empty() {
            None
        } else {
            Some(to_replay)
        }
    };

    let expected_feat2 = reference_replay(&b2, &a2, &t1, true);
    let expected_feat3 = reference_replay(&c1, &b2, &t1, false);
    let expected_up_to_date = reference_replay(&u1, &t1, &t1, false);

    // Now run the optimized `plan_branch_replay` with a fresh counting baseline.
    store.reset_counts();
    let mut orig_base_ancestors = HashMap::new();
    let mut change_cache = HashMap::new();

    let actual_feat2 = plan_branch_replay(
        &store,
        &b2,
        Some(&a2),
        &t1,
        true,
        &mut orig_base_ancestors,
        &mut change_cache,
    )
    .expect("feat2");
    let actual_feat3 = plan_branch_replay(
        &store,
        &c1,
        Some(&b2),
        &t1,
        false,
        &mut orig_base_ancestors,
        &mut change_cache,
    )
    .expect("feat3");
    let actual_up_to_date = plan_branch_replay(
        &store,
        &u1,
        Some(&t1),
        &t1,
        false,
        &mut orig_base_ancestors,
        &mut change_cache,
    )
    .expect("up to date");

    assert_eq!(actual_feat2, expected_feat2);
    assert_eq!(actual_feat3, expected_feat3);
    assert_eq!(actual_up_to_date, expected_up_to_date);
    assert_eq!(actual_feat2, Some(HashSet::from([b1, b2])));
    assert_eq!(actual_feat3, Some(HashSet::from([m1, c1])));
    assert_eq!(actual_up_to_date, None);

    // None of the 125 unrelated-branch commits may ever be read.
    for id in &unrelated_commits {
        assert_eq!(
            store.reads_for(id),
            0,
            "unrelated branch commits outside plan must never be decoded"
        );
    }
    // Each commit in trunk + plan (200 t0 + t1 + a1 + a2 + b1 + b2 + m1 + c1 + u1 = 208)
    // must be read at most once across all plan branches.
    assert_eq!(store.max_reads_per_object(), 1);
    assert!(
        store.total_reads() <= 208,
        "expected <= 208 total reads with shared cache, got {}",
        store.total_reads()
    );
}

#[test]
fn benchmark_bounded_sync_and_stack_ordering_vs_unbounded_full_walks() {
    use std::time::Instant;

    let store = CountingStore::new();
    let tree = empty_tree(&store);

    // Synthetic repo: 500 trunk commits, 25 unrelated branches (5 commits each), 8-branch stack.
    let mut trunk = commit(&store, &tree, Vec::new(), "root", 1);
    for i in 2..=500u64 {
        trunk = commit(&store, &tree, vec![trunk], &format!("trunk-{i}"), i);
    }
    let trunk_new = commit(&store, &tree, vec![trunk.clone()], "trunk-new", 501);

    let mut all_branches: Vec<(Vec<u8>, ObjectId)> = vec![(b"main".to_vec(), trunk_new.clone())];
    for b in 0..25u64 {
        let mut tip = trunk.clone();
        for step in 0..5u64 {
            tip = commit(
                &store,
                &tree,
                vec![tip],
                &format!("other-{b}-{step}"),
                10_000 + b * 10 + step,
            );
        }
        all_branches.push((format!("other/{b}").into_bytes(), tip));
    }

    let mut stack_tips = Vec::new();
    let mut prev = trunk.clone();
    for s in 0..8u64 {
        prev = commit(&store, &tree, vec![prev], &format!("stack-{s}"), 2000 + s);
        all_branches.push((format!("stack/{s}").into_bytes(), prev.clone()));
        stack_tips.push(prev.clone());
    }
    let wc = commit(&store, &tree, vec![prev], "wc", 3000);
    let view = View::new(wc.clone(), all_branches.clone()).expect("view");

    // Baseline (before): uncached full-history ancestor walk per branch for all branches.
    store.reset_counts();
    let t_before = Instant::now();
    for (_, tip) in &all_branches {
        let _ = ancestors_of_with(&store, [tip.clone()]).expect("unbounded sync walk");
    }
    let before_sync_elapsed = t_before.elapsed();
    let before_sync_reads = store.total_reads();

    // Optimized (after): bounded plan_branch_replay for the 8 stack branches with shared cache.
    store.reset_counts();
    let t_after = Instant::now();
    let mut orig_base_ancestors = HashMap::new();
    let mut change_cache = HashMap::new();
    for (idx, tip) in stack_tips.iter().enumerate() {
        let old_base = if idx == 0 {
            &trunk_new
        } else {
            &stack_tips[idx - 1]
        };
        let _ = plan_branch_replay(
            &store,
            tip,
            Some(old_base),
            &trunk_new,
            false,
            &mut orig_base_ancestors,
            &mut change_cache,
        )
        .expect("bounded sync replay");
    }
    let after_sync_elapsed = t_after.elapsed();
    let after_sync_reads = store.total_reads();

    // Stack ordering with shared cache and bounded per-branch walks.
    store.reset_counts();
    let t_stack = Instant::now();
    let entries = collect_ordered_stack_from_view(
        &store,
        &view,
        &wc,
        &[trunk_new],
        Some("main"),
        "main",
        None,
    )
    .expect("ordered stack");
    let stack_elapsed = t_stack.elapsed();
    let stack_reads = store.total_reads();

    assert_eq!(entries.len(), 8);
    assert!(
        after_sync_reads * 10 < before_sync_reads,
        "expected >10x drop in sync store reads (before={before_sync_reads}, after={after_sync_reads})"
    );
    assert_eq!(
        store.max_reads_per_object(),
        1,
        "stack ordering must decode each reachable Change at most once"
    );
    eprintln!(
        "benchmark (H=500, 25 unrelated, 8 stack): sync reads {before_sync_reads} -> {after_sync_reads} ({before_sync_elapsed:?} -> {after_sync_elapsed:?}), stack ordering reads={stack_reads} ({stack_elapsed:?})"
    );
}

#[test]
fn remove_stack_section_preserves_surrounding_user_text() {
    let links = build_stack_links([
        (10, "feat/a", "main", "https://github.com/acme/repo/pull/10"),
        (
            11,
            "feat/b",
            "feat/a",
            "https://github.com/acme/repo/pull/11",
        ),
    ]);

    let mut trailing = "User summary".to_owned();
    upsert_stack_section(&mut trailing, &links, "feat/b");
    remove_stack_section(&mut trailing);
    assert_eq!(trailing, "User summary");

    let mut only_nav = String::new();
    upsert_stack_section(&mut only_nav, &links, "feat/b");
    remove_stack_section(&mut only_nav);
    assert_eq!(only_nav, "");

    let mut middle = "Intro".to_owned();
    upsert_stack_section(&mut middle, &links, "feat/b");
    middle.push_str("\n\nFooter notes");
    remove_stack_section(&mut middle);
    assert_eq!(middle, "Intro\n\nFooter notes");

    let mut untouched = "Plain body without markers".to_owned();
    remove_stack_section(&mut untouched);
    assert_eq!(untouched, "Plain body without markers");
}

#[test]
fn plan_stack_nav_edits_combines_retarget_and_body_skips_unchanged_and_removes_single() {
    let initial_links = build_stack_links([
        (10, "feat/a", "main", "https://github.com/acme/repo/pull/10"),
        (
            11,
            "feat/b",
            "feat/a",
            "https://github.com/acme/repo/pull/11",
        ),
        (
            12,
            "feat/c",
            "feat/b",
            "https://github.com/acme/repo/pull/12",
        ),
    ]);
    let mut b_body = "Layer B".to_owned();
    upsert_stack_section(&mut b_body, &initial_links, "feat/b");
    let mut c_body = "Layer C".to_owned();
    upsert_stack_section(&mut c_body, &initial_links, "feat/c");

    // After PR #10 merges, PR #11 retargets to `main` and both #11 and #12 refresh nav links.
    let surviving_two = vec![
        StackPrSnapshot {
            number: 11,
            head_ref: "feat/b".to_owned(),
            base_ref: "main".to_owned(),
            current_base_ref: "feat/a".to_owned(),
            url: "https://github.com/acme/repo/pull/11".to_owned(),
            body: Some(b_body),
        },
        StackPrSnapshot {
            number: 12,
            head_ref: "feat/c".to_owned(),
            base_ref: "feat/b".to_owned(),
            current_base_ref: "feat/b".to_owned(),
            url: "https://github.com/acme/repo/pull/12".to_owned(),
            body: Some(c_body),
        },
    ];
    let edits = plan_stack_nav_edits(&surviving_two);
    assert_eq!(edits.len(), 2);
    assert_eq!(edits[0].number, 11);
    assert!(edits[0].base_changed);
    assert!(edits[0].body_changed);
    assert!(!edits[0].nav_removed);
    assert_eq!(edits[0].request.base_ref.as_deref(), Some("main"));
    let updated_b_body = edits[0].request.body.as_ref().expect("b body updated");
    assert!(!updated_b_body.contains("#10"), "{updated_b_body}");
    assert!(
        updated_b_body
            .contains("**[#11](https://github.com/acme/repo/pull/11) `feat/b`** <- `main`"),
        "{updated_b_body}"
    );

    assert_eq!(edits[1].number, 12);
    assert!(!edits[1].base_changed);
    assert!(edits[1].body_changed);
    assert!(edits[1].request.base_ref.is_none());
    let updated_c_body = edits[1].request.body.as_ref().expect("c body updated");
    assert!(!updated_c_body.contains("#10"), "{updated_c_body}");

    // Second pass with updated state produces zero edits.
    let synced_two = vec![
        StackPrSnapshot {
            current_base_ref: "main".to_owned(),
            body: Some(updated_b_body.clone()),
            ..surviving_two[0].clone()
        },
        StackPrSnapshot {
            body: Some(updated_c_body.clone()),
            ..surviving_two[1].clone()
        },
    ];
    assert!(
        plan_stack_nav_edits(&synced_two).is_empty(),
        "idempotent second sync must emit zero edits"
    );

    // After PR #11 merges too, only PR #12 survives: retarget to `main` and remove stack block.
    let surviving_one = vec![StackPrSnapshot {
        base_ref: "main".to_owned(),
        current_base_ref: "feat/b".to_owned(),
        body: Some(updated_c_body.clone()),
        ..surviving_two[1].clone()
    }];
    let final_edits = plan_stack_nav_edits(&surviving_one);
    assert_eq!(final_edits.len(), 1);
    assert!(final_edits[0].base_changed);
    assert!(final_edits[0].body_changed);
    assert!(final_edits[0].nav_removed);
    assert_eq!(final_edits[0].request.base_ref.as_deref(), Some("main"));
    assert_eq!(final_edits[0].request.body.as_deref(), Some("Layer C"));

    // sync_stack_section removes markers when <= 1 link remains.
    let mut single_body = updated_c_body.clone();
    sync_stack_section(&mut single_body, &initial_links[..1], "feat/c");
    assert_eq!(single_body, "Layer C");
}

#[test]
fn failing_checks_and_slice_stack_up_to_behave_as_expected() {
    let checks = vec![
        CheckStatus {
            name: "build".to_owned(),
            state: "SUCCESS".to_owned(),
            bucket: "pass".to_owned(),
            url: String::new(),
        },
        CheckStatus {
            name: "lint".to_owned(),
            state: "FAILURE".to_owned(),
            bucket: "fail".to_owned(),
            url: String::new(),
        },
        CheckStatus {
            name: "docs".to_owned(),
            state: "PENDING".to_owned(),
            bucket: "pending".to_owned(),
            url: String::new(),
        },
        CheckStatus {
            name: "e2e".to_owned(),
            state: "CANCELLED".to_owned(),
            bucket: "cancel".to_owned(),
            url: String::new(),
        },
    ];
    let failed = failing_checks(&checks);
    let names: Vec<&str> = failed.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, vec!["lint", "e2e"]);

    let rev = ObjectId::from_digest(HashAlgorithm::Sha384, &[7u8; 48]).unwrap();
    let mk = |head: &str, base: &str| StackEntry {
        head_ref: head.to_owned(),
        base_ref: base.to_owned(),
        revision: rev.clone(),
        description: String::new(),
        git_head: None,
    };
    let stack = vec![
        mk("feat/a", "main"),
        mk("feat/b", "feat/a"),
        mk("feat/c", "feat/b"),
    ];
    let (targeted, upper) = slice_stack_up_to(&stack, Some("feat/b")).expect("slice up-to");
    assert_eq!(targeted.len(), 2);
    assert_eq!(upper.len(), 1);
    assert_eq!(upper[0].head_ref, "feat/c");

    let err = slice_stack_up_to(&stack, Some("feat/missing")).unwrap_err();
    assert!(err.to_string().contains("feat/missing"));
}
