use super::*;
use crate::ops::record;
use crate::ops::test_support::*;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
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
