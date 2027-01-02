use std::collections::{BTreeMap, HashMap, HashSet};

use pqvcs_cli_core::commit_graph::CommitGraphCache;
use pqvcs_cli_core::prefs::{local_preferences_path, write_preferences, PrefKey, Preferences};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_test_support::CountingStore;

use crate::ops::record;
use crate::ops::test_support::{fixture, init};
use crate::repo::Repo;

use super::{
    make_topo_key, plan_log_stream, resolve_log_set_cached, resolve_set_with_cached, LogStreamPlan,
    NoAuthorContext, StreamStep, TopoKey,
};

fn empty_tree(repo: &Repo) -> ObjectId {
    repo.store().put(&Tree::empty().encode().unwrap()).unwrap()
}

fn put_rev(
    repo: &Repo,
    tree: &ObjectId,
    parents: Vec<ObjectId>,
    description: &[u8],
    time: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: description.to_vec(),
        time,
    };
    repo.store().put(&change.encode().unwrap()).unwrap()
}

fn drain_lazy_stream(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &crate::ops::OpIndex,
    view: &View,
    expr: &str,
) -> Vec<ObjectId> {
    let mut changes = HashMap::new();
    let aliases = BTreeMap::new();
    let mut ctx = NoAuthorContext;
    let plan = plan_log_stream(
        repo,
        store,
        idx,
        Some(view),
        false,
        Some(expr),
        &aliases,
        &mut ctx,
        &mut changes,
    )
    .unwrap();
    let LogStreamPlan::Lazy(mut stream) = plan else {
        panic!("expected LogStreamPlan::Lazy for `{expr}`, got Eager");
    };
    let mut out = Vec::new();
    while let Some(step) = stream.next_step(&mut ctx, &mut changes).unwrap() {
        if let StreamStep::Matched(id) = step {
            out.push(id);
        }
    }
    out
}

fn eager_sorted_by_topo_key(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    view: &View,
    expr: &str,
) -> Vec<ObjectId> {
    let mut changes = HashMap::new();
    let aliases = BTreeMap::new();
    let mut ctx = NoAuthorContext;
    let set = resolve_log_set_cached(
        repo,
        repo.store(),
        idx,
        expr,
        &aliases,
        &mut ctx,
        &mut changes,
    )
    .unwrap();
    let wc = repo.workspace_working_copy(view).ok();
    for id in &set {
        let _ = super::load_change_cached(repo.store(), id, &mut changes).unwrap();
    }
    let mut keys: Vec<TopoKey> = set
        .iter()
        .map(|id| make_topo_key(id, &changes, idx, wc))
        .collect();
    keys.sort_by(|a, b| b.cmp(a));
    keys.into_iter().map(|k| k.id).collect()
}

#[test]
fn plan_log_stream_returns_lazy_for_all_five_predicates_and_combinations() {
    let mut f = fixture();
    init(&mut f);
    let tree = empty_tree(&f.repo);

    let r0 = put_rev(&f.repo, &tree, vec![], b"root", 1_000);
    let r1 = put_rev(&f.repo, &tree, vec![r0.clone()], b"base main", 2_000);
    let r2 = put_rev(&f.repo, &tree, vec![r1.clone()], b"feat one", 3_000);
    let r3 = put_rev(&f.repo, &tree, vec![r2.clone()], b"feat two match", 4_000);

    let v = View::new_with_workspaces(
        r3.clone(),
        vec![
            (b"main".to_vec(), r1.clone()),
            (b"feature".to_vec(), r2.clone()),
        ],
        vec![(b"v0.1".to_vec(), r0.clone())],
        vec![(b"ws2".to_vec(), r2.clone())],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        &[r0.clone(), r1.clone(), r2.clone(), r3.clone()],
        None,
    )
    .unwrap();

    for expr in [
        "working_copies()",
        "bookmarks()",
        "bookmarks(\"feat*\")",
        "trunk()",
        "immutable()",
        "mutable()",
        "trunk()..@",
        "mutable() & description(\"match\")",
    ] {
        let lazy = drain_lazy_stream(&f.repo, f.repo.store(), &f.idx, &v, expr);
        let eager = eager_sorted_by_topo_key(&f.repo, &f.idx, &v, expr);
        assert_eq!(lazy, eager, "lazy vs eager parity mismatch for `{expr}`");
    }

    // Reverse-graph predicates must still fall back to Eager.
    let mut changes = HashMap::new();
    let aliases = BTreeMap::new();
    let mut ctx = NoAuthorContext;
    for eager_expr in [
        "descendants(main)",
        "children(main)",
        "heads()",
        "roots(all())",
    ] {
        let plan = plan_log_stream(
            &f.repo,
            f.repo.store(),
            &f.idx,
            Some(&v),
            false,
            Some(eager_expr),
            &aliases,
            &mut ctx,
            &mut changes,
        )
        .unwrap();
        assert!(
            matches!(plan, LogStreamPlan::Eager(_)),
            "expected Eager fallback for `{eager_expr}`"
        );
    }
}

#[test]
fn plan_log_stream_handles_custom_revset_prefs_and_depth_limit() {
    let mut f = fixture();
    init(&mut f);
    let tree = empty_tree(&f.repo);

    let r0 = put_rev(&f.repo, &tree, vec![], b"root", 1_000);
    let r1 = put_rev(&f.repo, &tree, vec![r0.clone()], b"dev base", 2_000);
    let r2 = put_rev(&f.repo, &tree, vec![r1.clone()], b"local work", 3_000);

    let v = View::new(r2.clone(), vec![(b"dev".to_vec(), r1.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        &[r0.clone(), r1.clone(), r2.clone()],
        None,
    )
    .unwrap();

    // Custom plannable revset.trunk and revset.immutable_heads -> Lazy.
    let mut prefs = Preferences::new();
    prefs.set(PrefKey::RevsetTrunk, "dev".to_owned()).unwrap();
    prefs
        .set(PrefKey::RevsetImmutableHeads, "trunk()".to_owned())
        .unwrap();
    write_preferences(&local_preferences_path(f.repo.dir()), &prefs).unwrap();
    for expr in ["trunk()", "immutable()", "mutable()", "trunk()..@"] {
        let lazy = drain_lazy_stream(&f.repo, f.repo.store(), &f.idx, &v, expr);
        let eager = eager_sorted_by_topo_key(&f.repo, &f.idx, &v, expr);
        assert_eq!(lazy, eager, "custom prefs mismatch for `{expr}`");
    }

    // Unplannable custom revset.immutable_heads (uses heads()) -> falls back to Eager.
    let mut prefs = Preferences::new();
    prefs
        .set(PrefKey::RevsetImmutableHeads, "heads(dev)".to_owned())
        .unwrap();
    write_preferences(&local_preferences_path(f.repo.dir()), &prefs).unwrap();
    let mut changes = HashMap::new();
    let aliases = BTreeMap::new();
    let mut ctx = NoAuthorContext;
    let plan = plan_log_stream(
        &f.repo,
        f.repo.store(),
        &f.idx,
        Some(&v),
        false,
        Some("mutable()"),
        &aliases,
        &mut ctx,
        &mut changes,
    )
    .unwrap();
    assert!(matches!(plan, LogStreamPlan::Eager(_)));

    // Recursive revset.trunk must error with max depth exceeded.
    let mut prefs = Preferences::new();
    prefs
        .set(PrefKey::RevsetTrunk, "trunk()".to_owned())
        .unwrap();
    write_preferences(&local_preferences_path(f.repo.dir()), &prefs).unwrap();
    let err = plan_log_stream(
        &f.repo,
        f.repo.store(),
        &f.idx,
        Some(&v),
        false,
        Some("trunk()"),
        &aliases,
        &mut ctx,
        &mut changes,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("maximum depth"),
        "expected depth error, got {err}"
    );
}

#[test]
fn lazy_stream_and_eager_range_exact_under_clock_skew_and_merges() {
    let mut f = fixture();
    init(&mut f);
    let tree = empty_tree(&f.repo);

    // Parent has a NEWER timestamp than its excluded child (clock skew).
    // Without generation-ordered exclusion, a timestamp-ordered frontier would
    // pop `shared` (t=9000) before `main_tip` (t=1000) and wrongly emit `shared`.
    let shared = put_rev(&f.repo, &tree, vec![], b"shared ancestor", 9_000);
    let main_tip = put_rev(&f.repo, &tree, vec![shared.clone()], b"main tip", 1_000);
    let feat_a = put_rev(&f.repo, &tree, vec![shared.clone()], b"feat a", 5_000);
    let feat_b = put_rev(&f.repo, &tree, vec![main_tip.clone()], b"feat b", 6_000);
    let merge = put_rev(
        &f.repo,
        &tree,
        vec![feat_a.clone(), feat_b.clone()],
        b"merge",
        7_000,
    );

    let v = View::new(merge.clone(), vec![(b"main".to_vec(), main_tip.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        &[
            shared.clone(),
            main_tip.clone(),
            feat_a.clone(),
            feat_b.clone(),
            merge.clone(),
        ],
        None,
    )
    .unwrap();

    for expr in ["trunk()..@", "mutable()"] {
        let lazy = drain_lazy_stream(&f.repo, f.repo.store(), &f.idx, &v, expr);
        let eager = eager_sorted_by_topo_key(&f.repo, &f.idx, &v, expr);
        assert_eq!(lazy, eager, "clock-skew parity mismatch for `{expr}`");
        let expected_set: HashSet<ObjectId> = [merge.clone(), feat_b.clone(), feat_a.clone()]
            .into_iter()
            .collect();
        let actual_set: HashSet<ObjectId> = lazy.into_iter().collect();
        assert_eq!(actual_set, expected_set);
    }
}

#[test]
fn warm_cache_avoids_historical_reads_for_bounded_mutable_and_eager_range() {
    const HISTORY: usize = 300;
    let mut f = fixture();
    init(&mut f);
    let tree = empty_tree(&f.repo);

    let mut prev = put_rev(&f.repo, &tree, vec![], b"rev-0", 1);
    let mut chain = vec![prev.clone()];
    for seq in 1..HISTORY {
        prev = put_rev(
            &f.repo,
            &tree,
            vec![prev],
            format!("rev-{seq}").as_bytes(),
            (seq as u64).saturating_add(1),
        );
        chain.push(prev.clone());
    }
    let trunk = chain[HISTORY - 6].clone();
    let tip = chain[HISTORY - 1].clone();

    let v = View::new(tip.clone(), vec![(b"main".to_vec(), trunk.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&tip),
        None,
    )
    .unwrap();
    CommitGraphCache::persist_view(&f.repo, f.repo.store(), &v);

    let counting = CountingStore::new(f.repo.store());

    // 1. Eager `trunk()..@` should decode zero Change objects when warm.
    counting.reset();
    let mut changes = HashMap::new();
    let mut ctx = NoAuthorContext;
    let eager_range = resolve_set_with_cached(
        &f.repo,
        &counting,
        &f.idx,
        Some(&v),
        "trunk()..@",
        &mut ctx,
        &mut changes,
    )
    .unwrap();
    assert_eq!(eager_range.len(), 5);
    assert_eq!(
        counting.get_count(),
        0,
        "eager trunk()..@ decoded historical Change objects despite warm commit-graph.cache"
    );

    // 2. Eager `mutable()` should decode zero Change objects when warm.
    counting.reset();
    let mut changes = HashMap::new();
    let eager_mutable = resolve_set_with_cached(
        &f.repo,
        &counting,
        &f.idx,
        Some(&v),
        "mutable()",
        &mut ctx,
        &mut changes,
    )
    .unwrap();
    assert_eq!(eager_mutable.len(), 5);
    assert_eq!(
        counting.get_count(),
        0,
        "eager mutable() decoded historical Change objects despite warm commit-graph.cache"
    );

    // 3. Lazy bounded `mutable()` should only decode the 5 mutable commits, never the 295 historical ones.
    counting.reset();
    let lazy_mutable = drain_lazy_stream(&f.repo, &counting, &f.idx, &v, "mutable()");
    assert_eq!(lazy_mutable.len(), 5);
    assert!(
        counting.get_count() <= 10,
        "lazy mutable() read {} objects (expected <= 10 for 5 mutable commits)",
        counting.get_count()
    );
}

#[test]
fn lazy_revset_stream_skips_stats_load_without_conflicts_and_uses_warm_cache_for_conflicts() {
    use pqvcs_kernel::history::{EntryKind, TreeEntry};

    let mut f = fixture();
    init(&mut f);

    let file_target = ObjectId::of_encoded(f.repo.config().hash, b"clean-file");
    let clean_sub = f
        .repo
        .store()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: file_target,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let clean_root = f
        .repo
        .store()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"dir".to_vec(),
                kind: EntryKind::Directory,
                target: clean_sub.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let conflict_root = f
        .repo
        .store()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"boom.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: ObjectId::of_encoded(f.repo.config().hash, b"conflict-obj"),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let r_clean = put_rev(&f.repo, &clean_root, vec![], b"clean rev", 1_000);
    let r_conflict = put_rev(
        &f.repo,
        &conflict_root,
        vec![r_clean.clone()],
        b"conflicted rev",
        2_000,
    );
    let v = View::new(r_conflict.clone(), vec![]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        &[r_clean.clone(), r_conflict.clone()],
        None,
    )
    .unwrap();

    // Warm `.ord/tree-stats.cache` with the clean tree summary.
    let mut warmer = crate::wc::tree::TreeCache::new(f.repo.store());
    assert!(!warmer.has_conflict(&clean_root).unwrap());
    warmer.persist_local_stats(&f.repo);

    let aliases = BTreeMap::new();
    let mut ctx = NoAuthorContext;

    // 1. Non-conflict revsets must skip loading `.ord/tree-stats.cache`.
    for expr in ["all()", "description(\"clean\")"] {
        let mut changes = HashMap::new();
        let plan = plan_log_stream(
            &f.repo,
            f.repo.store(),
            &f.idx,
            Some(&v),
            false,
            Some(expr),
            &aliases,
            &mut ctx,
            &mut changes,
        )
        .unwrap();
        let LogStreamPlan::Lazy(mut stream) = plan else {
            panic!("expected LogStreamPlan::Lazy for `{expr}`");
        };
        assert!(
            !stream.has_cached_clean_tree(&clean_root),
            "non-conflict revset `{expr}` should not load .ord/tree-stats.cache"
        );
        while stream.next_step(&mut ctx, &mut changes).unwrap().is_some() {}
        assert!(
            !stream.has_cached_clean_tree(&clean_root),
            "non-conflict revset `{expr}` should keep tree_cache unseeded after draining"
        );
    }

    // 2. Conflict revsets seed from `.ord/tree-stats.cache` and avoid loading warm clean trees.
    let counting = CountingStore::new(f.repo.store());
    counting.reset();
    let mut changes = HashMap::new();
    let plan = plan_log_stream(
        &f.repo,
        &counting,
        &f.idx,
        Some(&v),
        false,
        Some("conflicts()"),
        &aliases,
        &mut ctx,
        &mut changes,
    )
    .unwrap();
    let LogStreamPlan::Lazy(mut stream) = plan else {
        panic!("expected LogStreamPlan::Lazy for `conflicts()`");
    };
    assert!(
        stream.has_cached_clean_tree(&clean_root),
        "conflicts() stream should seed tree_cache from .ord/tree-stats.cache"
    );
    let mut matched = Vec::new();
    while let Some(step) = stream.next_step(&mut ctx, &mut changes).unwrap() {
        if let StreamStep::Matched(id) = step {
            matched.push(id);
        }
    }
    assert_eq!(matched, vec![r_conflict]);
    let loaded = counting.get_ids();
    assert!(
        !loaded.contains(&clean_root) && !loaded.contains(&clean_sub),
        "conflicts() stream should not load warm clean tree objects from store"
    );
}
