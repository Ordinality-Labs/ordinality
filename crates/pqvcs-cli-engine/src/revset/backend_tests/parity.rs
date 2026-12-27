use std::collections::{BTreeMap, HashSet};

use pqvcs_kernel::history::EntryKind;

use super::{
    fixture, init, op_type, record, resolve, resolve_set, rev_with_tree, tree_with_entries,
    NoAuthorContext, ObjectId, View,
};
use crate::prefs::{local_preferences_path, write_preferences, PrefKey, Preferences};

fn set_of(ids: &[&ObjectId]) -> HashSet<ObjectId> {
    ids.iter().map(|id| (*id).clone()).collect()
}

#[test]
fn resolves_workspace_at_dag_operators_and_parity_functions() {
    let mut f = fixture();
    init(&mut f);
    let t0 = tree_with_entries(&f.repo, &[(b"a.txt", EntryKind::File, b"v0")]);
    let t1 = tree_with_entries(&f.repo, &[(b"a.txt", EntryKind::File, b"v1")]);
    let t2 = tree_with_entries(&f.repo, &[(b"a.txt", EntryKind::File, b"v2")]);
    let t3 = tree_with_entries(&f.repo, &[(b"b.txt", EntryKind::File, b"side")]);
    let t4 = tree_with_entries(
        &f.repo,
        &[
            (b"a.txt", EntryKind::File, b"v2"),
            (b"b.txt", EntryKind::File, b"side"),
        ],
    );

    // Graph:
    //   r0 (tag v1) -> r1 (branch main) -> r2 (default@, branch feat/a)
    //               \-> r3 (ws2@, branch feat/b)
    //   r2 + r3 -> r4 (branch merge-tip)
    let r0 = rev_with_tree(&f.repo, vec![], t0, b"root", 10);
    let r1 = rev_with_tree(&f.repo, vec![r0.clone()], t1, b"trunk commit", 20);
    let r2 = rev_with_tree(&f.repo, vec![r1.clone()], t2, b"default work", 30);
    let r3 = rev_with_tree(&f.repo, vec![r0.clone()], t3, b"side work", 40);
    let r4 = rev_with_tree(&f.repo, vec![r2.clone(), r3.clone()], t4, b"merge", 50);

    for rev in [&r0, &r1, &r2, &r3, &r4] {
        let snap = View::new(rev.clone(), vec![]).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &snap,
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }

    let view = View::new_with_workspaces(
        r2.clone(),
        vec![
            (b"main".to_vec(), r1.clone()),
            (b"feat/a".to_vec(), r2.clone()),
            (b"feat/b".to_vec(), r3.clone()),
            (b"merge-tip".to_vec(), r4.clone()),
            (b"exact::branch".to_vec(), r3.clone()),
        ],
        vec![(b"v1".to_vec(), r0.clone())],
        vec![(b"ws2".to_vec(), r3.clone())],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::BRANCH,
        &view,
        &[],
        None,
    )
    .unwrap();

    let mut ctx = NoAuthorContext;

    // 1. <workspace>@ resolution for default and secondary workspaces + offsets.
    assert_eq!(resolve(&f.repo, &f.idx, "default@").unwrap(), r2);
    assert_eq!(resolve(&f.repo, &f.idx, "ws2@").unwrap(), r3);
    assert_eq!(resolve(&f.repo, &f.idx, "default@-").unwrap(), r1);
    assert_eq!(resolve(&f.repo, &f.idx, "ws2@-").unwrap(), r0);

    // 2. Inclusive DAG operators: ::x, x::, x::y, and exact branch precedence.
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "::default@", &mut ctx).unwrap(),
        set_of(&[&r0, &r1, &r2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "main::", &mut ctx).unwrap(),
        set_of(&[&r1, &r2, &r4])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "main::default@", &mut ctx).unwrap(),
        set_of(&[&r1, &r2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "tag:v1::main", &mut ctx).unwrap(),
        set_of(&[&r0, &r1])
    );
    // Exact branch containing `::` wins over operator splitting.
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "exact::branch", &mut ctx).unwrap(),
        set_of(&[&r3])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "exact::branch | main", &mut ctx).unwrap(),
        set_of(&[&r1, &r3])
    );
    // Bare and chained `::` return structured caret diagnostics.
    for bad in ["::", "a::b::c", "::a::b", "a..b::c"] {
        let err = resolve_set(&f.repo, &f.idx, bad, &mut ctx).unwrap_err();
        assert_eq!(err.stable_kind(), "invalid_revset", "bad={bad} err={err}");
        assert!(err.to_string().contains('^'), "bad={bad} err={err}");
    }

    // 3. working_copies(), trunk(), immutable(), mutable().
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "working_copies()", &mut ctx).unwrap(),
        set_of(&[&r2, &r3])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "trunk()", &mut ctx).unwrap(),
        set_of(&[&r1])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "trunk()..@", &mut ctx).unwrap(),
        set_of(&[&r2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "immutable()", &mut ctx).unwrap(),
        set_of(&[&r0, &r1])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "mutable()", &mut ctx).unwrap(),
        set_of(&[&r2, &r3, &r4])
    );

    // 4. bookmarks([pattern]), roots(x), fork_point(x).
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "bookmarks()", &mut ctx).unwrap(),
        set_of(&[&r1, &r2, &r3, &r4])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "bookmarks(feat)", &mut ctx).unwrap(),
        set_of(&[&r2, &r3])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, r#"bookmarks("feat/*a")"#, &mut ctx).unwrap(),
        set_of(&[&r2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "roots(mutable())", &mut ctx).unwrap(),
        set_of(&[&r2, &r3])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "fork_point(default@ | ws2@)", &mut ctx).unwrap(),
        set_of(&[&r0])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "fork_point(main | default@)", &mut ctx).unwrap(),
        set_of(&[&r1])
    );

    // 5. Configurable revset.trunk and revset.immutable_heads overrides.
    let mut prefs = Preferences::new();
    prefs
        .set(PrefKey::RevsetTrunk, "feat/a".to_owned())
        .unwrap();
    prefs
        .set(PrefKey::RevsetImmutableHeads, "tag:v1".to_owned())
        .unwrap();
    write_preferences(&local_preferences_path(f.repo.dir()), &prefs).unwrap();

    assert_eq!(
        resolve_set(&f.repo, &f.idx, "trunk()", &mut ctx).unwrap(),
        set_of(&[&r2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "immutable()", &mut ctx).unwrap(),
        set_of(&[&r0])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "mutable()", &mut ctx).unwrap(),
        set_of(&[&r1, &r2, &r3, &r4])
    );

    // 6. Unknown workspace suggestion.
    let ws_err = super::unknown_revision_with_suggestion(
        "defualt@",
        "defualt@",
        Some(&view),
        &BTreeMap::new(),
        &BTreeMap::new(),
    );
    assert!(
        ws_err.to_string().contains("did you mean 'default@'?"),
        "{ws_err}"
    );
}
