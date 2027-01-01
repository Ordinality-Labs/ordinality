use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Instant;

use pqvcs_cli_core::commit_graph::CommitGraphCache;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::record;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{
    branch_revision, change, commit_empty, commit_tree, current_view, git, git_stdin, import_now,
    root, start_repo, text,
};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config;
use pqvcs_cli_git::git::import::lazy::take_latest_revisions_loads;
use pqvcs_cli_git::git::import::{prepare_import, store};
use pqvcs_cli_git::git::mapping;
use pqvcs_cli_git::git::refs;

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: Mutex<Vec<ObjectId>>,
    change_gets: Mutex<Vec<ObjectId>>,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: Mutex::new(Vec::new()),
            change_gets: Mutex::new(Vec::new()),
        }
    }

    fn take_change_gets(&self) -> Vec<ObjectId> {
        std::mem::take(&mut *self.change_gets.lock().unwrap())
    }

    fn reset(&self) {
        self.gets.lock().unwrap().clear();
        self.change_gets.lock().unwrap().clear();
    }
}

impl ObjectStore for CountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        let bytes = self.inner.get(id)?;
        self.gets.lock().unwrap().push(id.clone());
        if Change::decode(&bytes).is_ok() {
            self.change_gets.lock().unwrap().push(id.clone());
        }
        Ok(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

/// Builds a linear chain of `count` commits on `refs/heads/main` using
/// `git fast-import` (optionally starting from `parent_hex`) and returns the
/// hex commit IDs from oldest (`0`) to newest (`count - 1`).
fn build_linear_git_history(
    root: &std::path::Path,
    parent_hex: Option<&str>,
    count: usize,
) -> Vec<String> {
    assert!(count > 0);
    let mut stream = String::with_capacity(count * 128 + 128);
    for i in 1..=count {
        let msg = format!("commit-{i}\n");
        let ts = 1_700_000_000_u64.saturating_add(u64::try_from(i).unwrap_or(0));
        stream.push_str(&format!(
            "commit refs/heads/main\n\
             mark :{i}\n\
             committer Test <test@example.com> {ts} +0000\n\
             data {}\n\
             {msg}",
            msg.len()
        ));
        if i == 1 {
            if let Some(parent) = parent_hex {
                stream.push_str(&format!("from {parent}\n"));
            }
        } else {
            let prev = i.saturating_sub(1);
            stream.push_str(&format!("from :{prev}\n"));
        }
    }
    for i in 1..=count {
        stream.push_str(&format!("get-mark :{i}\n"));
    }
    stream.push_str("done\n");
    let out = text(&git_stdin(
        root,
        &["fast-import", "--quiet", "--done"],
        stream.as_bytes(),
    ));
    out.lines().map(|line| line.trim().to_string()).collect()
}

/// Colocates `f` with a root commit imported first (establishing a sync point
/// so `tips_only` is `false`), then imports `count` linear Git commits into
/// `ord` history.
fn seed_colocated_history(
    f: &mut pqvcs_cli_core::ops::test_support::Fixture,
    count: usize,
) -> Vec<String> {
    let root = root(f);
    let base = commit_empty(f, "base-0");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(f);
    let commits = build_linear_git_history(&root, Some(&base), count);
    import_now(f);
    assert!(
        f.idx.revisions().len() >= count,
        "expected at least {count} imported revisions, got {}",
        f.idx.revisions().len()
    );
    commits
}

fn commit_with_ord_change(
    f: &pqvcs_cli_core::ops::test_support::Fixture,
    parent: &str,
    message: &str,
    change_id: ChangeId,
) -> String {
    let root = root(f);
    let tree = text(&git(&root, &["rev-parse", &format!("{parent}^{{tree}}")]));
    let body = format!(
        "tree {tree}\n\
         parent {parent}\n\
         author Test <test@example.com> 1700000000 +0000\n\
         committer Test <test@example.com> 1700000000 +0000\n\
         ord-change {}\n\
         \n\
         {message}\n",
        change_id.render()
    );
    text(&git_stdin(
        &root,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        body.as_bytes(),
    ))
}

fn time_prepare_import(
    f: &pqvcs_cli_core::ops::test_support::Fixture,
    object_store: &dyn ObjectStore,
) -> (pqvcs_cli_git::git::import::Prepared, std::time::Duration) {
    let git_bin = Git::find(f.repo.root()).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let map = mapping::load(&f.repo, &f.idx).unwrap();
    let state = refs::read_state(git_bin.git_dir(), &cfg, &git_bin).unwrap();
    let t0 = Instant::now();
    let prepared = prepare_import(
        &f.repo,
        object_store,
        &f.idx,
        &map,
        &git_bin,
        &cfg,
        &state,
        None,
    )
    .unwrap();
    (prepared, t0.elapsed())
}

fn reference_latest_revisions(
    f: &pqvcs_cli_core::ops::test_support::Fixture,
) -> HashMap<ChangeId, ObjectId> {
    let mut latest = HashMap::new();
    for rev in f.idx.revisions() {
        let c = change(f, rev);
        latest.insert(c.id, rev.clone());
    }
    latest
}

#[test]
fn predecessor_selection_matches_reference_across_all_four_cases() {
    let (mut f, _env) = start_repo("pred-four-cases");
    let root = root(&f);
    let c1 = commit_empty(&f, "c1");
    let c2 = commit_empty(&f, "c2");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    // Record a SAVE op so old_working is in idx.revisions(), with parent = c2.
    let c2_rev = branch_revision(&f, b"main");
    let empty_tree = store(f.repo.store(), &Tree::empty()).unwrap();
    let wc_id = ChangeId::random().unwrap();
    let wc_rev = store(
        f.repo.store(),
        &Change {
            id: wc_id,
            parents: vec![c2_rev.clone()],
            predecessors: Vec::new(),
            tree: empty_tree.clone(),
            description: Vec::new(),
            time: SystemClock.now(),
        },
    )
    .unwrap();
    let view_with_wc = View::new_with_workspaces(
        wc_rev.clone(),
        vec![(b"main".to_vec(), c2_rev.clone())],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    store(f.repo.store(), &view_with_wc).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device.resolve().unwrap(),
        op_type::SNAPSHOT,
        &view_with_wc,
        std::slice::from_ref(&wc_rev),
        None,
    )
    .unwrap();

    // Create two revisions for an existing ChangeId, then undo the second op so
    // the undone revision still remains the latest in idx.revisions().
    let trailer_change_id = ChangeId::random().unwrap();
    let r_old = store(
        f.repo.store(),
        &Change {
            id: trailer_change_id,
            parents: vec![c2_rev.clone()],
            predecessors: Vec::new(),
            tree: empty_tree.clone(),
            description: b"v1".to_vec(),
            time: SystemClock.now(),
        },
    )
    .unwrap();
    let r_new = store(
        f.repo.store(),
        &Change {
            id: trailer_change_id,
            parents: vec![c2_rev.clone()],
            predecessors: vec![r_old.clone()],
            tree: empty_tree.clone(),
            description: b"v2".to_vec(),
            time: SystemClock.now(),
        },
    )
    .unwrap();
    let v1 = View::new_with_workspaces(
        wc_rev.clone(),
        vec![(b"main".to_vec(), c2_rev.clone())],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    store(f.repo.store(), &v1).unwrap();
    let op_r_old = record(
        &f.repo,
        &mut f.idx,
        f.device.resolve().unwrap(),
        op_type::SAVE,
        &v1,
        &[r_old.clone(), wc_rev.clone()],
        None,
    )
    .unwrap();
    let op_r_new = record(
        &f.repo,
        &mut f.idx,
        f.device.resolve().unwrap(),
        op_type::SAVE,
        &v1,
        &[r_new.clone(), wc_rev.clone()],
        None,
    )
    .unwrap();
    // Re-list r_old in a later op to verify tie-breaking uses r_old's FIRST
    // creator position (so r_new must still win over r_old!).
    let _op_relist_old = record(
        &f.repo,
        &mut f.idx,
        f.device.resolve().unwrap(),
        op_type::SAVE,
        &v1,
        &[r_old.clone(), wc_rev.clone()],
        None,
    )
    .unwrap();
    // Undo back to op_r_new (marking op_r_new and _op_relist_old undone).
    let _ = op_r_old;
    record(
        &f.repo,
        &mut f.idx,
        f.device.resolve().unwrap(),
        op_type::UNDO,
        &v1,
        &[],
        Some(&op_r_new),
    )
    .unwrap();

    let expected_latest = reference_latest_revisions(&f);
    assert_eq!(expected_latest.get(&trailer_change_id), Some(&r_new));
    assert_eq!(expected_latest.get(&wc_id), Some(&wc_rev));

    // Case 1: commit without trailer, parent != wc_first_git (parent = c1).
    let no_trailer = commit_tree(&f, &c1, "case-1-no-trailer");
    git(&root, &["update-ref", "refs/heads/case1", &no_trailer]);
    // Case 2: commit taking old_working.id (parent = c2 == wc_first_git, no trailer).
    let takes_wc = commit_tree(&f, &c2, "case-2-takes-wc");
    git(&root, &["update-ref", "refs/heads/main", &takes_wc]);
    // Case 3: commit with existing ord-change header (after undo + duplicate relist).
    let existing_trailer = commit_with_ord_change(&f, &c1, "case-3-existing", trailer_change_id);
    git(
        &root,
        &["update-ref", "refs/heads/case3", &existing_trailer],
    );
    // Case 4: commit with unseen ord-change header.
    let unseen_id = ChangeId::random().unwrap();
    let unseen_trailer = commit_with_ord_change(&f, &c1, "case-4-unseen", unseen_id);
    git(&root, &["update-ref", "refs/heads/case4", &unseen_trailer]);

    import_now(&mut f);

    // Verify all 4 cases!
    let rev1 = branch_revision(&f, b"case1");
    let ch1 = change(&f, &rev1);
    assert!(ch1.predecessors.is_empty());
    assert_ne!(ch1.id, wc_id);

    let rev2 = branch_revision(&f, b"main");
    let ch2 = change(&f, &rev2);
    assert_eq!(ch2.id, wc_id);
    assert_eq!(ch2.predecessors, vec![wc_rev]);

    let rev3 = branch_revision(&f, b"case3");
    let ch3 = change(&f, &rev3);
    assert_eq!(ch3.id, trailer_change_id);
    assert_eq!(ch3.predecessors, vec![r_new]);

    let rev4 = branch_revision(&f, b"case4");
    let ch4 = change(&f, &rev4);
    assert_eq!(ch4.id, unseen_id);
    assert!(ch4.predecessors.is_empty());
}

#[test]
fn incremental_import_with_500_ops_skips_or_bounds_latest_revisions_loads() {
    let (mut f, _env) = start_repo("reg-500-ops");
    let root = root(&f);
    let commits = seed_colocated_history(&mut f, 505);

    // Record a recent SNAPSHOT op so old_working is in the newest op's created list.
    let tip_rev = branch_revision(&f, b"main");
    let empty_tree = store(f.repo.store(), &Tree::empty()).unwrap();
    let wc_rev = store(
        f.repo.store(),
        &Change {
            id: ChangeId::random().unwrap(),
            parents: vec![tip_rev.clone()],
            predecessors: Vec::new(),
            tree: empty_tree,
            description: Vec::new(),
            time: SystemClock.now(),
        },
    )
    .unwrap();
    let snap_view = View::new_with_workspaces(
        wc_rev.clone(),
        vec![(b"main".to_vec(), tip_rev)],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    store(f.repo.store(), &snap_view).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device.resolve().unwrap(),
        op_type::SNAPSHOT,
        &snap_view,
        std::slice::from_ref(&wc_rev),
        None,
    )
    .unwrap();

    // Subcase A: new commit on another branch (parent != wc_first_git), no trailer.
    let side_commit = commit_tree(&f, &commits[0], "side-no-trailer");
    git(&root, &["update-ref", "refs/heads/side", &side_commit]);
    let _ = take_latest_revisions_loads();
    import_now(&mut f);
    assert_eq!(
        take_latest_revisions_loads(),
        0,
        "non-matching commit without trailers must load 0 historical Changes"
    );

    // Subcase B: new commit on top of wc_first_git (matches old_working.id), no trailer.
    let tip_commit = commit_tree(&f, commits.last().unwrap(), "tip-matches-wc");
    git(&root, &["update-ref", "refs/heads/main", &tip_commit]);
    let _ = take_latest_revisions_loads();
    import_now(&mut f);
    let loads = take_latest_revisions_loads();
    assert!(
        loads <= 2,
        "matching old_working.id should stay bounded by recent ops, got {loads}"
    );
}

#[test]
fn drift_uses_warm_commit_graph_cache_with_zero_ancestor_cas_reads() {
    let (mut f, _env) = start_repo("reg-drift-commit-graph");
    let root = root(&f);
    let commits = seed_colocated_history(&mut f, 120);
    // Create 20+ branches across the history.
    for i in 0..22 {
        let target = &commits[i * 5];
        git(&root, &["branch", &format!("b{i}"), target]);
    }
    import_now(&mut f);

    // Advance ord-side main, b0, and working_copy so main, b0, and HEAD will drift.
    let old_view = current_view(&f);
    let empty_tree = store(f.repo.store(), &Tree::empty()).unwrap();
    let main_rev = branch_revision(&f, b"main");
    let b0_rev = branch_revision(&f, b"b0");
    let ord_main = store(
        f.repo.store(),
        &Change {
            id: ChangeId::random().unwrap(),
            parents: vec![main_rev],
            predecessors: Vec::new(),
            tree: empty_tree.clone(),
            description: b"ord-main".to_vec(),
            time: SystemClock.now(),
        },
    )
    .unwrap();
    let ord_b0 = store(
        f.repo.store(),
        &Change {
            id: ChangeId::random().unwrap(),
            parents: vec![b0_rev],
            predecessors: Vec::new(),
            tree: empty_tree.clone(),
            description: b"ord-b0".to_vec(),
            time: SystemClock.now(),
        },
    )
    .unwrap();
    let ord_wc = store(
        f.repo.store(),
        &Change {
            id: ChangeId::random().unwrap(),
            parents: vec![ord_main.clone()],
            predecessors: Vec::new(),
            tree: empty_tree,
            description: Vec::new(),
            time: SystemClock.now(),
        },
    )
    .unwrap();
    let mut new_branches: Vec<(Vec<u8>, ObjectId)> = old_view
        .branches()
        .iter()
        .map(|(name, rev)| {
            if name == b"main" {
                (name.clone(), ord_main.clone())
            } else if name == b"b0" {
                (name.clone(), ord_b0.clone())
            } else {
                (name.clone(), rev.clone())
            }
        })
        .collect();
    new_branches.sort_by(|a, b| a.0.cmp(&b.0));
    let drifted_view =
        View::new_with_workspaces(ord_wc.clone(), new_branches, Vec::new(), Vec::new()).unwrap();
    store(f.repo.store(), &drifted_view).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device.resolve().unwrap(),
        op_type::SAVE,
        &drifted_view,
        &[ord_main, ord_b0, ord_wc.clone()],
        None,
    )
    .unwrap();

    // Verify commit-graph cache is warm on disk and capture its exact bytes.
    let cache_path = CommitGraphCache::path(&f.repo);
    let cache_before = std::fs::read(&cache_path).expect("commit-graph.cache should exist");
    let warm_graph = CommitGraphCache::load(&f.repo);
    assert!(warm_graph.len() >= 120);

    // Move Git refs to already-indexed commits (so no new commits are walked,
    // isolating drift ancestry checks) and detach HEAD to an already-indexed commit.
    git(&root, &["update-ref", "refs/heads/main", &commits[100]]);
    git(&root, &["update-ref", "refs/heads/b0", &commits[50]]);
    git(&root, &["checkout", "-q", "--detach", &commits[60]]);

    // Collect the set of already-indexed historical revisions (excluding ord_wc
    // which prepare_import loads directly as old_working).
    let mut indexed_ancestors: HashSet<ObjectId> = f.idx.revisions().iter().cloned().collect();
    indexed_ancestors.remove(&ord_wc);

    let counting = CountingStore::new(f.repo.store());
    counting.reset();
    let (_prepared, _) = time_prepare_import(&f, &counting);
    let change_reads = counting.take_change_gets();
    let ancestor_reads: Vec<&ObjectId> = change_reads
        .iter()
        .filter(|id| indexed_ancestors.contains(*id))
        .collect();
    assert_eq!(
        ancestor_reads.len(),
        0,
        "drift checks must perform 0 CAS reads for already-indexed ancestors, got {}",
        ancestor_reads.len()
    );

    // Verify .ord/commit-graph.cache was not mutated on disk during prepare_import.
    let cache_after = std::fs::read(&cache_path).unwrap();
    assert_eq!(
        cache_before, cache_after,
        "prepare_import must not mutate .ord/commit-graph.cache on disk"
    );
}

#[test]
#[ignore = "benchmark measurement; run with -- --ignored --nocapture"]
fn benchmark_incremental_and_drift_scaling() {
    for &history_len in &[500_usize, 2_000_usize] {
        // 1. 1-commit incremental import (no trailer, non-matching working copy).
        {
            let (mut f, _env) = start_repo("bench-inc");
            let root = root(&f);
            let commits = seed_colocated_history(&mut f, history_len);

            let side_commit = commit_tree(&f, &commits[0], "bench-incremental");
            git(&root, &["update-ref", "refs/heads/side", &side_commit]);

            let counting = CountingStore::new(f.repo.store());
            let _ = take_latest_revisions_loads();
            let (_prepared, elapsed) = time_prepare_import(&f, &counting);
            let latest_loads = take_latest_revisions_loads();
            let change_reads = counting.take_change_gets().len();
            eprintln!(
                "BENCH incremental_1commit history={history_len}: elapsed_ms={:.2} latest_loads={latest_loads} cas_change_reads={change_reads}",
                elapsed.as_secs_f64() * 1000.0
            );
        }

        // 2. 10-branch drift import with warm commit-graph cache.
        {
            let (mut f, _env) = start_repo("bench-drift");
            let root = root(&f);
            let commits = seed_colocated_history(&mut f, history_len);
            let stride = history_len / 12;
            for i in 0..10 {
                git(
                    &root,
                    &["branch", &format!("b{i}"), &commits[(i + 1) * stride]],
                );
            }
            import_now(&mut f);

            let old_view = current_view(&f);
            let empty_tree = store(f.repo.store(), &Tree::empty()).unwrap();
            let mut created = Vec::new();
            let mut new_branches = Vec::new();
            for (name, rev) in old_view.branches() {
                if name.starts_with(b"b") {
                    let ord_rev = store(
                        f.repo.store(),
                        &Change {
                            id: ChangeId::random().unwrap(),
                            parents: vec![rev.clone()],
                            predecessors: Vec::new(),
                            tree: empty_tree.clone(),
                            description: b"ord-drift".to_vec(),
                            time: SystemClock.now(),
                        },
                    )
                    .unwrap();
                    created.push(ord_rev.clone());
                    new_branches.push((name.clone(), ord_rev));
                } else {
                    new_branches.push((name.clone(), rev.clone()));
                }
            }
            let ord_wc = store(
                f.repo.store(),
                &Change {
                    id: ChangeId::random().unwrap(),
                    parents: vec![created[0].clone()],
                    predecessors: Vec::new(),
                    tree: empty_tree,
                    description: Vec::new(),
                    time: SystemClock.now(),
                },
            )
            .unwrap();
            created.push(ord_wc.clone());
            new_branches.sort_by(|a, b| a.0.cmp(&b.0));
            let drifted_view =
                View::new_with_workspaces(ord_wc, new_branches, Vec::new(), Vec::new()).unwrap();
            store(f.repo.store(), &drifted_view).unwrap();
            record(
                &f.repo,
                &mut f.idx,
                f.device.resolve().unwrap(),
                op_type::SAVE,
                &drifted_view,
                &created,
                None,
            )
            .unwrap();

            for i in 0..10 {
                let git_commit = commit_tree(&f, &commits[i * stride], &format!("git-drift-{i}"));
                git(
                    &root,
                    &["update-ref", &format!("refs/heads/b{i}"), &git_commit],
                );
            }
            git(
                &root,
                &["checkout", "-q", "--detach", &commits[history_len / 2]],
            );

            let counting = CountingStore::new(f.repo.store());
            let _ = take_latest_revisions_loads();
            let (_prepared, elapsed) = time_prepare_import(&f, &counting);
            let latest_loads = take_latest_revisions_loads();
            let change_reads = counting.take_change_gets().len();
            eprintln!(
                "BENCH drift_10branch history={history_len}: elapsed_ms={:.2} latest_loads={latest_loads} cas_change_reads={change_reads}",
                elapsed.as_secs_f64() * 1000.0
            );
        }
    }
}
