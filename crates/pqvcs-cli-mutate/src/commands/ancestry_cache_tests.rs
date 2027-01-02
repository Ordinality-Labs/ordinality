//! CountingStore regression tests, cold-cache/overlay equivalence tests, and
//! H=5,000 / D=10 before-and-after benchmark verification for commit-graph-backed
//! ancestry checks in `ord merge`, `ord rebase`, and `ord git pull`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use pqvcs_cli_core::commit_graph::{AncestorFrontier, CommitGraphCache};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_engine::commands::integrate::is_ancestor_in_repo;
use pqvcs_cli_engine::revset;
use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_test_support::CountingStore;

use super::merge::{compute_merge, MergeArgs, MergeOutcomePlan};
use super::message::MessageArgs;
use super::rebase::{compute_rebase, RebaseArgs};

const HISTORY: usize = 5_000;
const DIVERGENCE: usize = 10;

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

struct SyntheticHistory {
    _dir: TestRepoDir,
    repo: Repo,
    idx: OpIndex,
    empty_tree: ObjectId,
    fork_point: ObjectId,
    main_tip: ObjectId,
    ff_tip: ObjectId,
    feat_tip: ObjectId,
    wc_on_fork: ObjectId,
    wc_on_feat: ObjectId,
    view_for_merge_ff: View,
    view_for_rebase: View,
}

fn build_h5000_d10_repo(label: &str) -> SyntheticHistory {
    let dir = TestRepoDir::new(label);
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let batch = repo.store().batch();
    let empty_tree = batch.put(&Tree::empty().encode().unwrap()).unwrap();

    // Linear base history of H = 5,000 commits.
    let mut prev = put_change(&batch, &empty_tree, Vec::new(), 1);
    for seq in 2..=(HISTORY as u64) {
        prev = put_change(&batch, &empty_tree, vec![prev], seq);
    }
    let fork_point = prev.clone();

    // Advance `main` by D = 10 commits past `fork_point` (also used as FF target).
    let mut main_tip = fork_point.clone();
    for step in 1..=(DIVERGENCE as u64) {
        main_tip = put_change(&batch, &empty_tree, vec![main_tip], 10_000 + step);
    }
    let ff_tip = main_tip.clone();

    // Divergent `feat` branch of D = 10 commits off `fork_point`.
    let mut feat_tip = fork_point.clone();
    for step in 1..=(DIVERGENCE as u64) {
        feat_tip = put_change(&batch, &empty_tree, vec![feat_tip], 20_000 + step);
    }

    // Clean working-copy commit on `fork_point` (for merge FF) and on `feat_tip` (for rebase -b).
    let wc_on_fork = Change {
        id: ChangeId([0xA1; 16]),
        parents: vec![fork_point.clone()],
        predecessors: Vec::new(),
        tree: empty_tree.clone(),
        description: Vec::new(),
        time: 30_001,
    };
    let wc_on_fork = batch.put(&wc_on_fork.encode().unwrap()).unwrap();

    let wc_on_feat = Change {
        id: ChangeId([0xA2; 16]),
        parents: vec![feat_tip.clone()],
        predecessors: Vec::new(),
        tree: empty_tree.clone(),
        description: Vec::new(),
        time: 30_002,
    };
    let wc_on_feat = batch.put(&wc_on_feat.encode().unwrap()).unwrap();
    batch.finish().unwrap();

    let view_for_merge_ff = View::new(
        wc_on_fork.clone(),
        vec![
            (b"main".to_vec(), fork_point.clone()),
            (b"upstream".to_vec(), ff_tip.clone()),
            (b"feat".to_vec(), feat_tip.clone()),
        ],
    )
    .unwrap();
    let view_for_rebase = View::new(
        wc_on_feat.clone(),
        vec![
            (b"main".to_vec(), main_tip.clone()),
            (b"feat".to_vec(), feat_tip.clone()),
        ],
    )
    .unwrap();

    // Persist a warm commit graph covering all branches and working copies.
    let warm_view = View::new(
        wc_on_fork.clone(),
        vec![
            (b"main".to_vec(), main_tip.clone()),
            (b"feat".to_vec(), feat_tip.clone()),
            (b"wc-feat".to_vec(), wc_on_feat.clone()),
        ],
    )
    .unwrap();
    CommitGraphCache::persist_view(&repo, repo.store(), &warm_view);

    let (idx, _) = OpIndex::open(&repo).unwrap();
    SyntheticHistory {
        _dir: dir,
        repo,
        idx,
        empty_tree,
        fork_point,
        main_tip,
        ff_tip,
        feat_tip,
        wc_on_fork,
        wc_on_feat,
        view_for_merge_ff,
        view_for_rebase,
    }
}

fn merge_ff_args(rev: &str) -> MergeArgs {
    MergeArgs {
        revisions: vec![rev.to_owned()],
        from_rehearsal: None,
        wave: None,
        strict_all_candidates: false,
        message: MessageArgs {
            message: None,
            file: None,
            trailer: Vec::new(),
            signoff: false,
        },
        no_ff: false,
        force: false,
        dry_run: true,
        no_reuse_resolutions: true,
    }
}

#[test]
fn merge_rebase_pull_h5000_d10_warm_cache_bounded_reads_and_cold_overlay_parity() {
    let h = build_h5000_d10_repo("ancestry-h5000-d10");
    let cache_path = CommitGraphCache::path(&h.repo);
    let before_cache_bytes = fs::read(&cache_path).unwrap();
    let counting = CountingStore::new(h.repo.store());

    // -------------------------------------------------------------------------
    // 1. `ord merge` fast-forward: before (full ancestors_of_with) vs after
    // -------------------------------------------------------------------------
    counting.reset();
    let t_merge_before = Instant::now();
    let ours_anc = revset::ancestors_of_with(&counting, [h.fork_point.clone()]).unwrap();
    let theirs_anc = revset::ancestors_of_with(&counting, [h.ff_tip.clone()]).unwrap();
    let baseline_merge_ff = !ours_anc.contains(&h.ff_tip) && theirs_anc.contains(&h.fork_point);
    let merge_before_time = t_merge_before.elapsed();
    let merge_before_gets = counting.get_count();
    assert!(baseline_merge_ff);
    assert!(
        merge_before_gets >= HISTORY * 2,
        "baseline merge should walk full history twice, got {merge_before_gets}"
    );

    let merge_args = merge_ff_args("upstream");
    counting.reset();
    let overlay_merge = ScanOverlayStore::new(&counting, HashAlgorithm::Sha384);
    let t_merge_after = Instant::now();
    let warm_merge = compute_merge(
        &h.repo,
        &overlay_merge,
        &h.idx,
        &h.view_for_merge_ff,
        &merge_args,
        None,
        true,
    )
    .unwrap();
    let merge_after_time = t_merge_after.elapsed();
    let merge_after_gets = counting.get_count();
    assert!(
        matches!(warm_merge, MergeOutcomePlan::Apply { ref summary, .. } if summary.contains("would fast-forward")),
        "expected fast-forward merge plan"
    );
    assert!(
        merge_after_gets <= DIVERGENCE + 20,
        "warm-cache merge FF must stay O(D), got {merge_after_gets} gets"
    );

    // -------------------------------------------------------------------------
    // 2. `ord rebase -b`: before (full ancestors_of_with diff) vs after
    // -------------------------------------------------------------------------
    counting.reset();
    let t_rebase_before = Instant::now();
    let dest_anc = revset::ancestors_of_with(&counting, [h.main_tip.clone()]).unwrap();
    let feat_anc = revset::ancestors_of_with(&counting, [h.feat_tip.clone()]).unwrap();
    let baseline_branch_only_len = feat_anc.difference(&dest_anc).count();
    let rebase_before_time = t_rebase_before.elapsed();
    let rebase_before_gets = counting.get_count();
    assert_eq!(baseline_branch_only_len, DIVERGENCE);
    assert!(
        rebase_before_gets >= HISTORY * 2,
        "baseline rebase -b should walk full history twice, got {rebase_before_gets}"
    );

    let rebase_args = RebaseArgs {
        branch: Some("feat".to_owned()),
        destination: vec!["main".to_owned()],
        dry_run: true,
        no_reuse_resolutions: true,
        ..RebaseArgs::default()
    };
    counting.reset();
    let overlay_rebase = ScanOverlayStore::new(&counting, HashAlgorithm::Sha384);
    let t_rebase_after = Instant::now();
    let warm_rebase = compute_rebase(
        &h.repo,
        &overlay_rebase,
        &h.idx,
        &h.view_for_rebase,
        &rebase_args,
    )
    .unwrap()
    .unwrap();
    let rebase_after_time = t_rebase_after.elapsed();
    let rebase_after_gets = counting.get_count();
    // D=10 branch commits + 1 clean working-copy commit above `feat_tip`.
    assert_eq!(warm_rebase.rebased_count, DIVERGENCE + 1);
    assert!(
        rebase_after_gets <= DIVERGENCE * 4 + 20,
        "warm-cache rebase -b must stay O(D), got {rebase_after_gets} gets"
    );

    // -------------------------------------------------------------------------
    // 3. `ord git pull` fast-forward & `AncestorFrontier` pruning: before vs after
    // -------------------------------------------------------------------------
    counting.reset();
    let t_pull_before = Instant::now();
    let up_anc = revset::ancestors_of_with(&counting, [h.ff_tip.clone()]).unwrap();
    let loc_anc = revset::ancestors_of_with(&counting, [h.fork_point.clone()]).unwrap();
    let baseline_pull_ff = up_anc.contains(&h.fork_point) && !loc_anc.contains(&h.ff_tip);
    let pull_before_time = t_pull_before.elapsed();
    let pull_before_gets = counting.get_count();
    assert!(baseline_pull_ff);
    assert!(
        pull_before_gets >= HISTORY * 2,
        "baseline git pull FF should walk full history twice, got {pull_before_gets}"
    );

    counting.reset();
    let t_pull_after = Instant::now();
    let mut pull_graph = CommitGraphCache::load(&h.repo);
    let can_ff = pull_graph
        .is_ancestor_of_any(&counting, &h.fork_point, [&h.ff_tip], None)
        .unwrap();
    let is_up_to_date = pull_graph
        .is_ancestor_of_any(&counting, &h.ff_tip, [&h.fork_point], None)
        .unwrap();
    let mut frontier =
        AncestorFrontier::new(pull_graph, &counting, [h.ff_tip.clone()], None).unwrap();
    let prunable_fork = frontier.contains(&h.fork_point);
    let prunable_feat = frontier.contains(&h.feat_tip);
    let pull_after_time = t_pull_after.elapsed();
    let pull_after_gets = counting.get_count();
    assert!(can_ff);
    assert!(!is_up_to_date);
    assert!(prunable_fork);
    assert!(!prunable_feat);
    assert_eq!(
        pull_after_gets, 0,
        "warm-cache git pull FF + AncestorFrontier must perform 0 store reads"
    );

    // -------------------------------------------------------------------------
    // 4. Overlay store (unpersisted commits) must not mutate `.ord/commit-graph.cache`
    // -------------------------------------------------------------------------
    counting.reset();
    let overlay_pull = ScanOverlayStore::new(&counting, HashAlgorithm::Sha384);
    let unpersisted_upstream =
        put_change(&overlay_pull, &h.empty_tree, vec![h.ff_tip.clone()], 99_001);
    assert!(is_ancestor_in_repo(
        &h.repo,
        &overlay_pull,
        &h.fork_point,
        [&unpersisted_upstream]
    )
    .unwrap());
    assert!(
        !is_ancestor_in_repo(&h.repo, &overlay_pull, &h.feat_tip, [&unpersisted_upstream]).unwrap()
    );
    assert_eq!(
        counting.get_count(),
        0,
        "dry-run overlay pull FF check above warm cache must perform 0 backing store reads"
    );
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        before_cache_bytes,
        "ancestry queries must never mutate .ord/commit-graph.cache"
    );

    // -------------------------------------------------------------------------
    // 5. Cold cache (`.ord/commit-graph.cache` deleted): identical results & read-only
    // -------------------------------------------------------------------------
    fs::remove_file(&cache_path).unwrap();

    let cold_overlay_merge = ScanOverlayStore::new(h.repo.store(), HashAlgorithm::Sha384);
    let cold_merge = compute_merge(
        &h.repo,
        &cold_overlay_merge,
        &h.idx,
        &h.view_for_merge_ff,
        &merge_args,
        None,
        true,
    )
    .unwrap();
    assert!(matches!(
        cold_merge,
        MergeOutcomePlan::Apply { ref summary, .. } if summary.contains("would fast-forward")
    ));

    let cold_overlay_rebase = ScanOverlayStore::new(h.repo.store(), HashAlgorithm::Sha384);
    let cold_rebase = compute_rebase(
        &h.repo,
        &cold_overlay_rebase,
        &h.idx,
        &h.view_for_rebase,
        &rebase_args,
    )
    .unwrap()
    .unwrap();
    assert_eq!(cold_rebase.rebased_count, warm_rebase.rebased_count);

    let cold_pull_ff =
        is_ancestor_in_repo(&h.repo, h.repo.store(), &h.fork_point, [&h.ff_tip]).unwrap();
    let cold_pull_up_to_date =
        is_ancestor_in_repo(&h.repo, h.repo.store(), &h.ff_tip, [&h.fork_point]).unwrap();
    let legacy_anc = revset::ancestors_of(&h.repo, [h.ff_tip.clone()]).unwrap();
    assert_eq!(cold_pull_ff, legacy_anc.contains(&h.fork_point));
    assert!(cold_pull_ff);
    assert!(!cold_pull_up_to_date);
    assert!(
        !cache_path.exists(),
        "cold-cache queries must never create .ord/commit-graph.cache"
    );

    let _ = (&h.wc_on_fork, &h.wc_on_feat);
    eprintln!(
        "H={HISTORY}, D={DIVERGENCE} benchmark:\n  \
         merge FF:    before=({merge_before_gets} gets, {merge_before_time:?}) -> after=({merge_after_gets} gets, {merge_after_time:?})\n  \
         rebase -b:   before=({rebase_before_gets} gets, {rebase_before_time:?}) -> after=({rebase_after_gets} gets, {rebase_after_time:?})\n  \
         git pull FF: before=({pull_before_gets} gets, {pull_before_time:?}) -> after=({pull_after_gets} gets, {pull_after_time:?})"
    );
}
