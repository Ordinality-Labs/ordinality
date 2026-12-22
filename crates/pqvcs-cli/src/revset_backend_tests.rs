use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;

use super::*;
use crate::ops::record;
use crate::ops::test_support::*;

fn change_with_prefix(first: u8) -> ChangeId {
    let mut id = ChangeId::random().unwrap();
    id.0[0] = first;
    id
}

#[test]
fn at_at_minus_and_main() {
    let mut f = fixture();
    init(&mut f);
    let parent = revision(&f.repo, ChangeId::random().unwrap(), None, b"p");
    let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&parent), b"wc");
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &view(&wc, Some(&parent)),
        &[parent.clone(), wc.clone()],
        None,
    )
    .unwrap();
    assert_eq!(resolve(&f.repo, &f.idx, "@").unwrap(), wc);
    assert_eq!(resolve(&f.repo, &f.idx, "@-").unwrap(), parent);
    assert_eq!(resolve(&f.repo, &f.idx, "main").unwrap(), parent);
}

#[test]
fn at_minus_and_main_unset_are_unknown() {
    let mut f = fixture();
    init(&mut f);
    for expr in ["@-", "main"] {
        let err = resolve(&f.repo, &f.idx, expr).unwrap_err();
        assert!(matches!(err, CliError::UnknownRevision(e) if e == expr));
    }
}

#[test]
fn change_prefix_names_the_latest_revision_including_rescues() {
    let mut f = fixture();
    init(&mut f);
    let c = change_with_prefix(0x12);
    let (_, first) = snapshot(&mut f, c, b"1");
    let (_, second) = snapshot(&mut f, c, b"2");
    assert_ne!(first, second);
    let prefix = &c.render()[..6];
    assert_eq!(resolve(&f.repo, &f.idx, prefix).unwrap(), second);

    // A Rescue_Revision has its own Change_ID and resolves by it.
    let rescued = change_with_prefix(0x34);
    let rescue = revision(&f.repo, rescued, Some(&second), b"rescued");
    let v = f.idx.current_view().cloned().unwrap();
    let v = View::decode(&f.repo.store().get(&v).unwrap()).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::RESCUE,
        &v,
        std::slice::from_ref(&rescue),
        None,
    )
    .unwrap();
    assert_eq!(resolve(&f.repo, &f.idx, &rescued.render()).unwrap(), rescue);
}

#[test]
fn ambiguous_change_prefix_lists_candidates() {
    let mut f = fixture();
    init(&mut f);
    let a = change_with_prefix(0xab);
    let mut b = change_with_prefix(0xab);
    b.0[1] = a.0[1];
    snapshot(&mut f, a, b"a");
    snapshot(&mut f, b, b"b");
    let prefix = &a.render()[..4];
    match resolve(&f.repo, &f.idx, prefix).unwrap_err() {
        CliError::AmbiguousRevision {
            prefix: p,
            candidates,
        } => {
            assert_eq!(p, prefix);
            assert!(candidates.contains(&a.render()));
            assert!(candidates.contains(&b.render()));
        }
        other => panic!("expected ambiguity, got {other}"),
    }
}

#[test]
fn revision_prefix_with_and_without_the_hash_name() {
    let mut f = fixture();
    init(&mut f);
    let (_, rev) = snapshot(&mut f, ChangeId::random().unwrap(), b"r");
    let hex = hex::encode(rev.digest());
    assert_eq!(resolve(&f.repo, &f.idx, &hex[..8]).unwrap(), rev);
    let named = format!("sha384:{}", &hex[..8]);
    assert_eq!(resolve(&f.repo, &f.idx, &named).unwrap(), rev);
    assert_eq!(resolve(&f.repo, &f.idx, &rev.render()).unwrap(), rev);
    for bad in [&hex[..5], "sha512:abcdef12", "ABCDEF12"] {
        let err = resolve(&f.repo, &f.idx, bad).unwrap_err();
        assert!(matches!(err, CliError::UnknownRevision(_)), "{bad}: {err}");
    }
}

#[test]
fn ambiguous_revision_prefix_lists_at_most_five_candidates() {
    let mut f = fixture();
    init(&mut f);
    for i in 0..6u8 {
        snapshot(&mut f, ChangeId::random().unwrap(), &[i]);
    }
    assert_eq!(f.idx.revisions().len(), 7);
    // The empty prefix (below the minimum, so asked of the matcher
    // directly) matches all seven Revisions.
    match by_revision_prefix(&f.idx, "x", "x", "").unwrap_err() {
        CliError::AmbiguousRevision { prefix, candidates } => {
            assert_eq!(prefix, "x");
            let first: Vec<String> = f.idx.revisions()[..5].iter().map(|r| r.render()).collect();
            assert_eq!(candidates, first);
        }
        other => panic!("expected ambiguity, got {other}"),
    }
}

#[test]
fn short_or_unknown_prefixes_are_unknown() {
    let mut f = fixture();
    init(&mut f);
    let c = change_with_prefix(0x56);
    snapshot(&mut f, c, b"x");
    for expr in [&c.render()[..3], "kkkkkkkk", "@@", ""] {
        let err = resolve(&f.repo, &f.idx, expr).unwrap_err();
        assert!(matches!(err, CliError::UnknownRevision(_)), "{expr}: {err}");
    }
}

#[test]
fn resolves_non_main_hyphenated_parked_and_kz_branch_names() {
    let mut f = fixture();
    init(&mut f);
    let r0 = revision(&f.repo, ChangeId::random().unwrap(), None, b"r0");
    let r1 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"r1");
    let r2 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r1), b"r2");
    let r3 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r2), b"r3");
    // A Change_ID whose rendered prefix starts with "work".
    let nibbles = ChangeId::parse_prefix("work").unwrap();
    let mut work_change = ChangeId::random().unwrap();
    work_change.0[0] = (nibbles[0] << 4) | nibbles[1];
    work_change.0[1] = (nibbles[2] << 4) | nibbles[3];
    assert!(work_change.render().starts_with("work"));
    let r_collision = revision(&f.repo, work_change, Some(&r0), b"collision");
    let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r3), b"wc");

    for rev in [&r0, &r1, &r2, &r_collision] {
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(rev, None),
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }
    let v = View::new(
        wc.clone(),
        vec![
            (b"main".to_vec(), r1.clone()),
            (b"topic".to_vec(), r2.clone()),
            (b"fix-auth".to_vec(), r3.clone()),
            (b"parked:HEAD:1".to_vec(), r2.clone()),
            (b"release/v1~rc1".to_vec(), r1.clone()),
            (b"work".to_vec(), r3.clone()),
        ],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &v,
        &[r3.clone(), wc.clone()],
        None,
    )
    .unwrap();

    assert_eq!(resolve(&f.repo, &f.idx, "main").unwrap(), r1);
    assert_eq!(resolve(&f.repo, &f.idx, "topic").unwrap(), r2);
    assert_eq!(resolve(&f.repo, &f.idx, "fix-auth").unwrap(), r3);
    assert_eq!(resolve(&f.repo, &f.idx, "parked:HEAD:1").unwrap(), r2);
    assert_eq!(resolve(&f.repo, &f.idx, "release/v1~rc1").unwrap(), r1);
    // Exact branch "work" beats Change_ID prefix "work" (k-z collision).
    assert_eq!(resolve(&f.repo, &f.idx, "work").unwrap(), r3);
    // Full Change_ID still resolves the colliding revision.
    assert_eq!(
        resolve(&f.repo, &f.idx, &work_change.render()).unwrap(),
        r_collision
    );
}

#[test]
fn resolves_chained_parent_and_tilde_offsets_and_rejects_invalid_ones() {
    let mut f = fixture();
    init(&mut f);
    let r0 = revision(&f.repo, ChangeId::random().unwrap(), None, b"r0");
    let r1 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"r1");
    let r2 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r1), b"r2");
    let r3 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r2), b"r3");
    let c3 = Change::decode(&f.repo.store().get(&r3).unwrap())
        .unwrap()
        .id;
    let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r3), b"wc");

    for rev in [&r0, &r1, &r2] {
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(rev, None),
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }
    let v = View::new(
        wc.clone(),
        vec![
            (b"main".to_vec(), r3.clone()),
            (b"fix-auth".to_vec(), r3.clone()),
            (b"parked:HEAD:1".to_vec(), r2.clone()),
        ],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &v,
        &[r3.clone(), wc.clone()],
        None,
    )
    .unwrap();

    assert_eq!(resolve(&f.repo, &f.idx, "@-").unwrap(), r3);
    assert_eq!(resolve(&f.repo, &f.idx, "@--").unwrap(), r2);
    assert_eq!(resolve(&f.repo, &f.idx, "@---").unwrap(), r1);
    assert_eq!(resolve(&f.repo, &f.idx, "@----").unwrap(), r0);
    assert_eq!(resolve(&f.repo, &f.idx, "@~1").unwrap(), r3);
    assert_eq!(resolve(&f.repo, &f.idx, "@~2").unwrap(), r2);
    assert_eq!(resolve(&f.repo, &f.idx, "@~4").unwrap(), r0);
    assert_eq!(resolve(&f.repo, &f.idx, "@-~2").unwrap(), r1);
    assert_eq!(resolve(&f.repo, &f.idx, "@~2-").unwrap(), r1);

    assert_eq!(resolve(&f.repo, &f.idx, "main-").unwrap(), r2);
    assert_eq!(resolve(&f.repo, &f.idx, "main~3").unwrap(), r0);
    assert_eq!(resolve(&f.repo, &f.idx, "fix-auth-").unwrap(), r2);
    assert_eq!(resolve(&f.repo, &f.idx, "fix-auth--").unwrap(), r1);
    assert_eq!(resolve(&f.repo, &f.idx, "fix-auth~2").unwrap(), r1);
    assert_eq!(resolve(&f.repo, &f.idx, "parked:HEAD:1~2").unwrap(), r0);

    // Change_ID and Revision prefixes also accept offsets.
    let change_expr = format!("{}~2", &c3.render()[..6]);
    assert_eq!(resolve(&f.repo, &f.idx, &change_expr).unwrap(), r1);
    let rev_expr = format!("{}~2", &hex::encode(r3.digest())[..8]);
    assert_eq!(resolve(&f.repo, &f.idx, &rev_expr).unwrap(), r1);

    // Walking past root and invalid suffixes fail cleanly with UnknownRevision.
    for bad in [
        "@-----",
        "@~5",
        "main~4",
        "parked:HEAD:1~3",
        "@~0",
        "main~0",
        "@~",
        "@~abc",
        "@~-1",
        "@~+1",
        "@~999999999999999999999999999999",
        "~1",
        "-",
        "--",
    ] {
        let err = resolve(&f.repo, &f.idx, bad).unwrap_err();
        assert!(
            matches!(err, CliError::UnknownRevision(ref e) if e == bad),
            "{bad}: {err}"
        );
    }
}

fn merge_revision(repo: &Repo, parents: Vec<ObjectId>, description: &[u8], time: u64) -> ObjectId {
    let empty = repo
        .store()
        .put(
            &pqvcs_kernel::history::Tree::new(vec![])
                .unwrap()
                .encode()
                .unwrap(),
        )
        .unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: vec![],
        tree: empty,
        description: description.to_vec(),
        time,
    };
    repo.store().put(&change.encode().unwrap()).unwrap()
}

struct MapAuthorContext(std::collections::HashMap<ObjectId, Vec<String>>);

impl RevsetContext for MapAuthorContext {
    fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError> {
        Ok(self.0.get(id).cloned().unwrap_or_default())
    }
}

#[test]
fn resolve_set_evaluates_ranges_merges_functions_and_operators() {
    let mut f = fixture();
    init(&mut f);
    // DAG:
    //   r0 (root)
    //   ├─ a1 (desc: "base main")
    //   │   └─ a2 (desc: "fix auth")
    //   └─ b1 (desc: "feature work")
    //   m (parents: [a2, b1], desc: "merge feature fix")
    //   c1 (parent: r0, desc: "side branch")
    let r0 = merge_revision(&f.repo, vec![], b"root", 100);
    let a1 = merge_revision(&f.repo, vec![r0.clone()], b"base main", 200);
    let a2 = merge_revision(&f.repo, vec![a1.clone()], b"fix auth", 300);
    let b1 = merge_revision(&f.repo, vec![r0.clone()], b"feature work", 250);
    let m = merge_revision(
        &f.repo,
        vec![a2.clone(), b1.clone()],
        b"merge feature fix",
        400,
    );
    let c1 = merge_revision(&f.repo, vec![r0.clone()], b"side branch", 350);

    for rev in [&r0, &a1, &a2, &b1, &c1] {
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(rev, None),
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }
    let v = View::new(
        m.clone(),
        vec![
            (b"main".to_vec(), a1.clone()),
            (b"release/v1~rc1".to_vec(), c1.clone()),
            (b"fix-auth".to_vec(), a2.clone()),
        ],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&m),
        None,
    )
    .unwrap();

    let mut author_map = std::collections::HashMap::new();
    author_map.insert(r0.clone(), vec!["you 111111111111".to_owned()]);
    author_map.insert(a1.clone(), vec!["you 111111111111".to_owned()]);
    author_map.insert(a2.clone(), vec!["agent a1a1a1a1 ci-bot".to_owned()]);
    author_map.insert(
        b1.clone(),
        vec![
            "other device 222222222222".to_owned(),
            "Alice <alice@example.com>".to_owned(),
        ],
    );
    author_map.insert(m.clone(), vec!["you 111111111111".to_owned()]);
    author_map.insert(c1.clone(), vec!["agent b2b2b2b2 reviewer".to_owned()]);
    let mut ctx = MapAuthorContext(author_map);

    let set =
        |revs: &[&ObjectId]| -> HashSet<ObjectId> { revs.iter().map(|r| (*r).clone()).collect() };

    // all() includes everything reachable from @ and all View::branches, including non-first merge parent b1.
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "all()", &mut ctx).unwrap(),
        set(&[&r0, &a1, &a2, &b1, &m, &c1])
    );

    // heads() returns maximal nodes: m and c1 (a1 and a2 are ancestors of m).
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "heads()", &mut ctx).unwrap(),
        set(&[&m, &c1])
    );

    // main..@ includes a2, b1 (non-first merge parent!), and m, excluding a1 and r0.
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "main..@", &mut ctx).unwrap(),
        set(&[&a2, &b1, &m])
    );

    // ancestors(main) = {a1, r0}.
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "ancestors(main)", &mut ctx).unwrap(),
        set(&[&a1, &r0])
    );

    // description(fix) matches a2 and m (case-insensitive).
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "description(FIX)", &mut ctx).unwrap(),
        set(&[&a2, &m])
    );

    // Quoted description with spaces.
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "description(\"feature work\")", &mut ctx).unwrap(),
        set(&[&b1])
    );

    // author(agent) matches a2 and c1; author(alice) matches unverified git author on b1.
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "author(agent)", &mut ctx).unwrap(),
        set(&[&a2, &c1])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "author(alice)", &mut ctx).unwrap(),
        set(&[&b1])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "author(\"other device\")", &mut ctx).unwrap(),
        set(&[&b1])
    );

    // Set operators: &, |, ~, and parentheses.
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "main..@ & description(fix)", &mut ctx).unwrap(),
        set(&[&a2, &m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "main..@ & author(agent)", &mut ctx).unwrap(),
        set(&[&a2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "main | fix-auth", &mut ctx).unwrap(),
        set(&[&a1, &a2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "all() ~ ancestors(@)", &mut ctx).unwrap(),
        set(&[&c1])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "(main | fix-auth) ~ main", &mut ctx).unwrap(),
        set(&[&a2])
    );

    // Exact branch names containing `~`, `-`, `/` resolve cleanly alone and inside expressions.
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "release/v1~rc1", &mut ctx).unwrap(),
        set(&[&c1])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "release/v1~rc1..@", &mut ctx).unwrap(),
        set(&[&a1, &a2, &b1, &m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "fix-auth~1..fix-auth", &mut ctx).unwrap(),
        set(&[&a2])
    );

    // resolve_log_set expands bare symbols to ancestors(symbol), while keeping compound sets exact.
    assert_eq!(
        resolve_log_set(&f.repo, &f.idx, "main", &mut ctx).unwrap(),
        set(&[&a1, &r0])
    );
    assert_eq!(
        resolve_log_set(&f.repo, &f.idx, "heads()", &mut ctx).unwrap(),
        set(&[&m, &c1])
    );
}

#[test]
fn resolve_set_rejects_invalid_syntax_cleanly() {
    let mut f = fixture();
    init(&mut f);
    let mut ctx = NoAuthorContext;
    for bad in [
        "",
        "   ",
        "..",
        "@..",
        "| @",
        "@ |",
        "@ &",
        "@ ~",
        "(@",
        "@)",
        "a..b..c",
        "all(@)",
        "ancestors()",
        "description()",
        "author()",
        "description(\"unterminated",
        "author('unterminated",
        "description(abc",
        "unknown_fn(@)",
        "@ @",
    ] {
        // Note: `@..` is valid unary range-from; skip it from invalid list below.
        if bad == "@.." {
            assert!(resolve_set(&f.repo, &f.idx, bad, &mut ctx).is_ok());
            continue;
        }
        let err = resolve_set(&f.repo, &f.idx, bad, &mut ctx).unwrap_err();
        assert!(
            matches!(err, CliError::InvalidRevset(_)),
            "expected InvalidRevset for {bad:?}, got {err:?}"
        );
    }
}

#[test]
fn revset_aliases_expand_preserve_branch_priority_and_bound_recursion() {
    let mut f = fixture();
    init(&mut f);
    let r0 = merge_revision(&f.repo, vec![], b"root", 100);
    let r1 = merge_revision(&f.repo, vec![r0.clone()], b"one", 200);
    let r2 = merge_revision(&f.repo, vec![r1.clone()], b"two", 300);
    for rev in [&r0, &r1] {
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(rev, None),
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }
    let v = View::new(r2.clone(), vec![(b"main".to_vec(), r1.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&r2),
        None,
    )
    .unwrap();

    // Isolate global preferences and configure local revset aliases.
    let mut env = crate::env::EnvGuard::new();
    env.set(
        crate::prefs::CONFIG_HOME_ENV,
        f.repo.root().join("isolated-config-home"),
    );
    let mut prefs = crate::prefs::Preferences::new();
    prefs
        .set(
            crate::prefs::PrefKey::RevsetAlias("prev".to_owned()),
            "@-".to_owned(),
        )
        .unwrap();
    // Alias with same name as branch `main` must NOT shadow the branch.
    prefs
        .set(
            crate::prefs::PrefKey::RevsetAlias("main".to_owned()),
            "@".to_owned(),
        )
        .unwrap();
    prefs
        .set(
            crate::prefs::PrefKey::RevsetAlias("cyc1".to_owned()),
            "cyc2".to_owned(),
        )
        .unwrap();
    prefs
        .set(
            crate::prefs::PrefKey::RevsetAlias("cyc2".to_owned()),
            "cyc1".to_owned(),
        )
        .unwrap();
    crate::prefs::write_preferences(&crate::prefs::local_preferences_path(f.repo.dir()), &prefs)
        .unwrap();

    // Bare alias and offset on alias resolve cleanly.
    assert_eq!(resolve(&f.repo, &f.idx, "prev").unwrap(), r1);
    assert_eq!(resolve(&f.repo, &f.idx, "prev-").unwrap(), r0);

    // Exact branch `main` takes precedence over `revset-alias.main`.
    assert_eq!(resolve(&f.repo, &f.idx, "main").unwrap(), r1);
    let mut ctx = NoAuthorContext;
    let main_set = resolve_set(&f.repo, &f.idx, "main", &mut ctx).unwrap();
    assert_eq!(main_set, HashSet::from([r1.clone()]));

    // Recursive revset alias fails cleanly without stack overflow.
    let err = resolve(&f.repo, &f.idx, "cyc1").unwrap_err();
    assert!(matches!(err, CliError::InvalidRevset(_)), "{err:?}");
    let set_err = resolve_set(&f.repo, &f.idx, "cyc1", &mut ctx).unwrap_err();
    assert!(matches!(set_err, CliError::InvalidRevset(_)), "{set_err:?}");
}

#[test]
fn resolves_caret_parent_selection_and_preserves_exact_branch_priority() {
    let mut f = fixture();
    init(&mut f);
    let r0 = merge_revision(&f.repo, vec![], b"root", 100);
    let a1 = merge_revision(&f.repo, vec![r0.clone()], b"a1", 200);
    let a2 = merge_revision(&f.repo, vec![a1.clone()], b"a2", 300);
    let b1 = merge_revision(&f.repo, vec![r0.clone()], b"b1", 250);
    let b2 = merge_revision(&f.repo, vec![b1.clone()], b"b2", 350);
    let m = merge_revision(&f.repo, vec![a2.clone(), b2.clone()], b"merge", 400);
    let top = merge_revision(&f.repo, vec![m.clone()], b"top", 500);

    for rev in [&r0, &a1, &a2, &b1, &b2, &m] {
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(rev, None),
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }
    let v = View::new(
        top.clone(),
        vec![
            (b"main".to_vec(), m.clone()),
            (b"feat^1".to_vec(), b2.clone()),
        ],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&top),
        None,
    )
    .unwrap();

    // Caret parent selection on merge and chained with `-` / `~N`.
    assert_eq!(resolve(&f.repo, &f.idx, "@^").unwrap(), m);
    assert_eq!(resolve(&f.repo, &f.idx, "@^1").unwrap(), m);
    assert_eq!(resolve(&f.repo, &f.idx, "main^").unwrap(), a2);
    assert_eq!(resolve(&f.repo, &f.idx, "main^1").unwrap(), a2);
    assert_eq!(resolve(&f.repo, &f.idx, "main^2").unwrap(), b2);
    assert_eq!(resolve(&f.repo, &f.idx, "main^2-").unwrap(), b1);
    assert_eq!(resolve(&f.repo, &f.idx, "main^2~2").unwrap(), r0);
    assert_eq!(resolve(&f.repo, &f.idx, "@-^2").unwrap(), b2);
    assert_eq!(resolve(&f.repo, &f.idx, "@~1^2").unwrap(), b2);
    assert_eq!(resolve(&f.repo, &f.idx, "@~1^2-").unwrap(), b1);

    // Exact branch containing `^` resolves directly and accepts trailing offsets.
    assert_eq!(resolve(&f.repo, &f.idx, "feat^1").unwrap(), b2);
    assert_eq!(resolve(&f.repo, &f.idx, "feat^1^").unwrap(), b1);
    assert_eq!(resolve(&f.repo, &f.idx, "feat^1-").unwrap(), b1);

    // `resolve_log_set` expands `@-^2` to ancestors(b2) = {b2, b1, r0}.
    let mut ctx = NoAuthorContext;
    let expected: HashSet<ObjectId> = [b2.clone(), b1.clone(), r0.clone()].into_iter().collect();
    assert_eq!(
        resolve_log_set(&f.repo, &f.idx, "@-^2", &mut ctx).unwrap(),
        expected
    );
    // `@~1^2` inside compound expressions is not split at `~`.
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "@~1^2 | main^1", &mut ctx).unwrap(),
        [b2, a2].into_iter().collect()
    );

    // Invalid or out-of-bounds caret selectors fail with UnknownRevision.
    for bad in [
        "@^2",
        "main^3",
        "main^0",
        "@^0",
        "^",
        "^1",
        "@^abc",
        "@^-1",
        "@^999999999999999999999999999",
    ] {
        let err = resolve(&f.repo, &f.idx, bad).unwrap_err();
        assert!(
            matches!(err, CliError::UnknownRevision(ref e) if e == bad),
            "expected UnknownRevision for {bad:?}, got {err:?}"
        );
    }
}

struct FullTestContext {
    authors: HashMap<ObjectId, Vec<String>>,
    mine: HashSet<ObjectId>,
    agents: HashMap<ObjectId, Vec<String>>,
}

impl RevsetContext for FullTestContext {
    fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError> {
        Ok(self.authors.get(id).cloned().unwrap_or_default())
    }

    fn is_mine(&mut self, id: &ObjectId) -> Result<bool, CliError> {
        Ok(self.mine.contains(id))
    }

    fn agent_fields(&mut self, id: &ObjectId) -> Result<Option<Vec<String>>, CliError> {
        Ok(self.agents.get(id).cloned())
    }
}

fn tree_with_entries(
    repo: &Repo,
    entries: &[(&[u8], pqvcs_kernel::history::EntryKind, &[u8])],
) -> ObjectId {
    let mut flat = std::collections::BTreeMap::new();
    for &(path, kind, content) in entries {
        let target = if kind == pqvcs_kernel::history::EntryKind::Conflict {
            let conflict = pqvcs_kernel::history::Conflict {
                origin: pqvcs_kernel::history::ConflictOrigin::Merge,
                base: pqvcs_kernel::history::ConflictSide::absent(),
                current: pqvcs_kernel::history::ConflictSide::absent(),
                other: pqvcs_kernel::history::ConflictSide::absent(),
            };
            repo.store().put(&conflict.encode().unwrap()).unwrap()
        } else {
            pqvcs_kernel::chunk::store_file(
                repo.store(),
                repo.config().hash,
                content,
                &pqvcs_kernel::chunk::ChunkerParams::default(),
            )
            .unwrap()
        };
        flat.insert(path.to_vec(), crate::wc::state::Entry { kind, target });
    }
    crate::wc::build_tree(repo.store(), &flat).unwrap()
}

fn rev_with_tree(
    repo: &Repo,
    parents: Vec<ObjectId>,
    tree: ObjectId,
    description: &[u8],
    time: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: vec![],
        tree,
        description: description.to_vec(),
        time,
    };
    repo.store().put(&change.encode().unwrap()).unwrap()
}

#[test]
fn evaluates_new_revset_predicates_and_rejects_bad_args() {
    use pqvcs_kernel::history::EntryKind;

    let mut f = fixture();
    init(&mut f);

    // Timestamps:
    // 2026-11-01T00:00:00Z = 1_793_491_200_000
    // 2026-12-01T00:00:00Z = 1_796_083_200_000
    // 2026-12-10T12:00:00Z = 1_796_904_000_000
    // 2026-12-15T00:00:00Z = 1_797_292_800_000
    let t_nov = parse_date_spec("2026-11-01T00:00:00Z")
        .unwrap()
        .to_millis(0, DateBound::Start);
    let t_dec1 = parse_date_spec("2026-12-01T00:00:00Z")
        .unwrap()
        .to_millis(0, DateBound::Start);
    let t_dec10 = parse_date_spec("2026-12-10T12:00:00Z")
        .unwrap()
        .to_millis(0, DateBound::Start);
    let t_dec15 = parse_date_spec("2026-12-15T00:00:00Z")
        .unwrap()
        .to_millis(0, DateBound::Start);

    let empty_t = tree_with_entries(&f.repo, &[]);
    let t_a = tree_with_entries(&f.repo, &[(b"src/a.txt", EntryKind::File, b"a1\n")]);
    let t_b = tree_with_entries(
        &f.repo,
        &[
            (b"src/a.txt", EntryKind::File, b"a1\n"),
            (b"docs/b.txt", EntryKind::File, b"b1\n"),
        ],
    );
    let t_conflict = tree_with_entries(
        &f.repo,
        &[
            (b"src/a.txt", EntryKind::Conflict, b""),
            (b"docs/b.txt", EntryKind::File, b"b1\n"),
        ],
    );

    let r0 = rev_with_tree(&f.repo, vec![], empty_t.clone(), b"empty root", t_nov);
    let a1 = rev_with_tree(&f.repo, vec![r0.clone()], t_a.clone(), b"add a", t_dec1);
    let a2 = rev_with_tree(
        &f.repo,
        vec![a1.clone()],
        t_a.clone(),
        b"empty child",
        t_dec10,
    );
    let b1 = rev_with_tree(&f.repo, vec![a1.clone()], t_b.clone(), b"add b", t_dec10);
    let m = rev_with_tree(
        &f.repo,
        vec![a2.clone(), b1.clone()],
        t_conflict,
        b"merge conflict",
        t_dec15,
    );

    for rev in [&r0, &a1, &a2, &b1] {
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(rev, None),
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }
    let v = View::new(m.clone(), vec![(b"main".to_vec(), a1.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&m),
        None,
    )
    .unwrap();

    let mut ctx = FullTestContext {
        authors: HashMap::from([
            (r0.clone(), vec!["you 111111111111".to_owned()]),
            (a1.clone(), vec!["you 111111111111".to_owned()]),
            (a2.clone(), vec!["agent a1a1a1a1 run1".to_owned()]),
            (
                b1.clone(),
                vec![
                    "other device 222222222222".to_owned(),
                    "agent spoof <agent@example.com>".to_owned(),
                ],
            ),
            (m.clone(), vec!["you 111111111111".to_owned()]),
        ]),
        mine: [r0.clone(), a1.clone(), m.clone()].into_iter().collect(),
        agents: HashMap::from([(
            a2.clone(),
            vec![
                "a1a1a1a1".to_owned(),
                "run1".to_owned(),
                "agent a1a1a1a1 run1".to_owned(),
            ],
        )]),
    };

    let set =
        |revs: &[&ObjectId]| -> HashSet<ObjectId> { revs.iter().map(|r| (*r).clone()).collect() };

    // descendants, children, parents
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "descendants(main)", &mut ctx).unwrap(),
        set(&[&a1, &a2, &b1, &m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "children(main)", &mut ctx).unwrap(),
        set(&[&a2, &b1])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "parents(@)", &mut ctx).unwrap(),
        set(&[&a2, &b1])
    );

    // conflicts, empty, merges
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "conflicts()", &mut ctx).unwrap(),
        set(&[&m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "empty()", &mut ctx).unwrap(),
        set(&[&r0, &a2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "merges()", &mut ctx).unwrap(),
        set(&[&m])
    );

    // files(path) matches both file and directory paths.
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "files(\"src/a.txt\")", &mut ctx).unwrap(),
        set(&[&a1, &m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "files(docs)", &mut ctx).unwrap(),
        set(&[&b1])
    );

    // mine() and agent([query]) strictly respect verified signer metadata (never spoofed Git author).
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "mine()", &mut ctx).unwrap(),
        set(&[&r0, &a1, &m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "agent()", &mut ctx).unwrap(),
        set(&[&a2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "agent(run1)", &mut ctx).unwrap(),
        set(&[&a2])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "agent(spoof)", &mut ctx).unwrap(),
        set(&[])
    );

    // after(date) and before(date)
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "after(2026-12-01)", &mut ctx).unwrap(),
        set(&[&a1, &a2, &b1, &m])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "before(2026-12-01)", &mut ctx).unwrap(),
        set(&[&r0])
    );
    assert_eq!(
        resolve_set(
            &f.repo,
            &f.idx,
            "after(2026-12-02) & before(2026-12-15)",
            &mut ctx
        )
        .unwrap(),
        set(&[&a2, &b1])
    );
    assert_eq!(
        resolve_set(&f.repo, &f.idx, "after(2026-12-10T12:00:00Z)", &mut ctx).unwrap(),
        set(&[&a2, &b1, &m])
    );

    // Relative durations parse and resolve cleanly.
    assert!(parse_date_spec("7d").is_ok());
    assert!(parse_date_spec("24h ago").is_ok());
    assert!(parse_date_spec("30m").is_ok());
    assert!(parse_date_spec("2w").is_ok());
    assert!(parse_date_spec("now").is_ok());
    assert!(parse_date_spec("today").is_ok());
    assert!(parse_date_spec("yesterday").is_ok());
    assert_eq!(
        parse_date_spec("2026-12-01")
            .unwrap()
            .to_millis(0, DateBound::End)
            - parse_date_spec("2026-12-01")
                .unwrap()
                .to_millis(0, DateBound::Start),
        86_399_999
    );

    // Invalid arguments for all new functions return InvalidRevset.
    for bad in [
        "descendants()",
        "children()",
        "parents()",
        "conflicts(@)",
        "empty(@)",
        "merges(@)",
        "mine(@)",
        "files()",
        "files(\"\")",
        "files(\"../escape\")",
        "files(\"/abs/path\")",
        "agent(\"\")",
        "after()",
        "before()",
        "after(not-a-date)",
        "before(2026-02-30)",
        "after(2026-13-01)",
        "after(2026)",
    ] {
        let err = resolve_set(&f.repo, &f.idx, bad, &mut ctx).unwrap_err();
        assert!(
            matches!(err, CliError::InvalidRevset(_)),
            "expected InvalidRevset for {bad:?}, got {err:?}"
        );
    }
}

#[test]
fn resolves_remote_tracking_refs_with_local_precedence_and_explicit_disambiguation() {
    use pqvcs_kernel::git::{
        git_object_id, GitCommitRecord, GitObjectType, GitSyncRecord, HeadState, ObjectFormat,
        Origin,
    };

    let mut f = fixture();
    init(&mut f);
    let r0 = revision(&f.repo, ChangeId::random().unwrap(), None, b"r0");
    let r_remote = revision(
        &f.repo,
        ChangeId::random().unwrap(),
        Some(&r0),
        b"remote main",
    );
    let r_local_collision = revision(
        &f.repo,
        ChangeId::random().unwrap(),
        Some(&r0),
        b"local collision",
    );
    let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r_remote), b"wc");

    for rev in [&r0, &r_remote, &r_local_collision] {
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(rev, None),
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }
    let v = View::new(
        wc.clone(),
        vec![
            (b"main".to_vec(), r0.clone()),
            (b"origin/clash".to_vec(), r_local_collision.clone()),
        ],
    )
    .unwrap();
    let body_r0 = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
        author Test <test@example.invalid> 0 +0000\n\
        committer Test <test@example.invalid> 0 +0000\n\n\
        r0\n"
        .to_vec();
    let git_r0 = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body_r0);
    let rec_r0 = f
        .repo
        .store()
        .put(
            &GitCommitRecord::new(
                git_r0.clone(),
                body_r0,
                r0.clone(),
                Origin::Observed,
                Vec::new(),
            )
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let body_remote = format!(
        "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
         parent {}\n\
         author Test <test@example.invalid> 0 +0000\n\
         committer Test <test@example.invalid> 0 +0000\n\n\
         remote main\n",
        hex::encode(git_r0.bytes())
    )
    .into_bytes();
    let remote_main_git = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body_remote);
    let rec_main = f
        .repo
        .store()
        .put(
            &GitCommitRecord::new(
                remote_main_git.clone(),
                body_remote,
                r_remote.clone(),
                Origin::Observed,
                Vec::new(),
            )
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let sync = f
        .repo
        .store()
        .put(
            &GitSyncRecord::new(
                ObjectFormat::Sha1,
                HeadState::Attached(b"refs/heads/main".to_vec()),
                vec![
                    (
                        b"refs/remotes/origin/clash".to_vec(),
                        remote_main_git.clone(),
                    ),
                    (b"refs/remotes/origin/main".to_vec(), remote_main_git),
                ],
                vec![rec_r0, rec_main],
                vec![r0.clone(), r_remote.clone()],
            )
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&wc),
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::GIT_IMPORT,
        &v,
        &[sync],
        None,
    )
    .unwrap();

    assert_eq!(resolve(&f.repo, &f.idx, "origin/main").unwrap(), r_remote);
    assert_eq!(resolve(&f.repo, &f.idx, "origin/main~1").unwrap(), r0);
    assert_eq!(
        resolve(&f.repo, &f.idx, "remote:origin/main").unwrap(),
        r_remote
    );
    assert_eq!(
        resolve(&f.repo, &f.idx, "refs/remotes/origin/main").unwrap(),
        r_remote
    );

    // Local branch wins on bare collision; explicit remote prefixes disambiguate.
    assert_eq!(
        resolve(&f.repo, &f.idx, "origin/clash").unwrap(),
        r_local_collision
    );
    assert_eq!(
        resolve(&f.repo, &f.idx, "remote:origin/clash").unwrap(),
        r_remote
    );
    assert_eq!(
        resolve(&f.repo, &f.idx, "refs/remotes/origin/clash").unwrap(),
        r_remote
    );

    let mut ctx = NoAuthorContext;
    let range = resolve_set(&f.repo, &f.idx, "origin/main..@", &mut ctx).unwrap();
    assert_eq!(range, [wc].into_iter().collect());
}
