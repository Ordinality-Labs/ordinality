use super::{
    blob, config, entry, export_with_config, load, mapping, plan_refs, tree, BTreeMap, Change,
    EntryKind, ExportReport, GitId, GitState, HashMap, HeadState, RefStorage, Scratch, View,
    FORMAT, MAIN_REF,
};

#[test]
fn plan_refs_skips_case_colliding_branches_on_ignorecase_files_backend() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let tree1 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
    );
    let tree2 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"two\n"))],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"Feature", &rev1), (b"feature", &rev2)]);

    let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    cfg.ref_storage = RefStorage::Files;
    cfg.ignorecase = true;
    let mapping = mapping::Mapping::empty();
    let report = export_with_config(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &mapping,
        &scratch.git,
        &cfg,
        None,
    )
    .unwrap();

    // Exactly one of the two colliding branches is planned; the other is
    // skipped with a case-collision warning.
    assert_eq!(report.updates.len(), 1, "{:?}", report.updates);
    assert_eq!(report.updates[0].name, b"refs/heads/Feature");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("refs/heads/feature") && w.contains("case collision")),
        "{:?}",
        report.warnings
    );

    // Reftable stores ref names case-sensitively even when ignorecase is true.
    cfg.ref_storage = RefStorage::Reftable;
    let mut reftable_report = ExportReport {
        observed: GitState {
            head: HeadState::Unborn(MAIN_REF.to_vec()),
            head_commit: None,
            refs: BTreeMap::new(),
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        updates: Vec::new(),
        peeled_targets: BTreeMap::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats: None,
    };
    let view: View = load(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap();
    let wc: Change = load(&scratch.fixture.repo, &view.working_copy).unwrap();
    let mut resolved = HashMap::new();
    resolved.insert(rev1.clone(), Ok(GitId::new(FORMAT, &[1; 20]).unwrap()));
    resolved.insert(rev2.clone(), Ok(GitId::new(FORMAT, &[2; 20]).unwrap()));
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &mapping,
        &cfg,
        &view,
        wc.parents.first(),
        &resolved,
        None,
        &mut reftable_report,
    )
    .unwrap();
    assert_eq!(reftable_report.updates.len(), 2);
    assert!(reftable_report.warnings.is_empty());
}

#[test]
fn plan_refs_skips_new_branch_colliding_with_existing_ref_on_ignorecase_files() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let tree1 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    scratch.save(&rev1, &[(b"Main", &rev1)]);

    let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    cfg.ref_storage = RefStorage::Files;
    cfg.ignorecase = true;
    let mapping = mapping::Mapping::empty();
    let view: View = load(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap();
    let wc: Change = load(&scratch.fixture.repo, &view.working_copy).unwrap();
    let mut observed_refs = BTreeMap::new();
    observed_refs.insert(
        b"refs/heads/main".to_vec(),
        GitId::new(FORMAT, &[9; 20]).unwrap(),
    );
    let mut report = ExportReport {
        observed: GitState {
            head: HeadState::Attached(b"refs/heads/main".to_vec()),
            head_commit: None,
            refs: observed_refs,
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        updates: Vec::new(),
        peeled_targets: BTreeMap::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats: None,
    };
    let mut resolved = HashMap::new();
    resolved.insert(rev1.clone(), Ok(GitId::new(FORMAT, &[1; 20]).unwrap()));
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &mapping,
        &cfg,
        &view,
        wc.parents.first(),
        &resolved,
        None,
        &mut report,
    )
    .unwrap();

    assert!(report.updates.is_empty(), "{:?}", report.updates);
    assert!(
        report.warnings.iter().any(|w| {
            w.contains("refs/heads/Main")
                && w.contains("refs/heads/main")
                && w.contains("case collision")
        }),
        "{:?}",
        report.warnings
    );
}
