//! Case-fold parity regressions for `plan_refs`: earliest-winner selection and
//! exact-descendant handling, split out to keep test modules under the file-size
//! ratchet.

use std::collections::{BTreeMap, HashMap};

use super::{blob, entry, load, record, store, tree, Scratch, FORMAT};
use pqvcs_cli_git::git::config::{self, RefStorage};
use pqvcs_cli_git::git::export::{plan_refs, ExportReport};
use pqvcs_cli_git::git::mapping;
use pqvcs_cli_git::git::refs::GitState;
use pqvcs_kernel::git::{GitId, HeadState};
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;

#[test]
fn plan_refs_case_fold_exact_descendant_does_not_mask_case_only_sibling() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let tree1 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let empty = store(repo, &Tree::empty()).unwrap();
    let wc1 = scratch.revision(91, &empty, std::slice::from_ref(&rev1));
    let view = View::new_with_workspaces(
        wc1.clone(),
        vec![(b"main".to_vec(), rev1.clone())],
        vec![
            (b"v1".to_vec(), rev1.clone()),
            (b"v1/a".to_vec(), rev1.clone()),
            (b"V1/b".to_vec(), rev1.clone()),
        ],
        Vec::new(),
    )
    .unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::SAVE,
        &view,
        &[rev1.clone(), wc1],
        None,
    )
    .unwrap();

    let mapping = mapping::Mapping::empty();
    let wc: Change = load(&scratch.fixture.repo, &view.working_copy).unwrap();
    let git1 = GitId::new(FORMAT, &[1; 20]).unwrap();
    let mut resolved = HashMap::new();
    resolved.insert(rev1.clone(), Ok(git1.clone()));

    let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    cfg.ref_storage = RefStorage::Files;
    cfg.ignorecase = true;

    // 1. Existing exact-case descendant `refs/tags/v1/a` plus case-only sibling
    //    `refs/tags/V1/b` in observed refs must still block new `refs/tags/v1`.
    let mut observed = BTreeMap::new();
    observed.insert(b"refs/heads/main".to_vec(), git1.clone());
    observed.insert(b"refs/tags/v1/a".to_vec(), git1.clone());
    observed.insert(b"refs/tags/V1/b".to_vec(), git1.clone());
    let mut obs_report = ExportReport {
        observed: GitState {
            head: HeadState::Attached(b"refs/heads/main".to_vec()),
            head_commit: Some(git1.clone()),
            refs: observed,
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
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &mapping,
        &cfg,
        &view,
        wc.parents.first(),
        &resolved,
        None,
        &mut obs_report,
    )
    .unwrap();
    assert!(
        obs_report.updates.is_empty(),
        "refs/tags/v1 should be skipped due to refs/tags/V1/b: {:?}",
        obs_report.updates
    );
    assert!(
        obs_report.warnings.iter().any(|w| {
            w.contains("refs/tags/v1")
                && w.contains("refs/tags/V1/b")
                && w.contains("case collision")
        }),
        "{:?}",
        obs_report.warnings
    );

    // 2. Simultaneous new refs: `refs/tags/V1/b` sorts before `refs/tags/v1`
    //    and `refs/tags/v1/a`, so `refs/tags/v1` must collide with `refs/tags/V1/b`
    //    even though `refs/tags/v1/a` is also under folded prefix `REFS/TAGS/V1/`.
    let mut observed_only_main = BTreeMap::new();
    observed_only_main.insert(b"refs/heads/main".to_vec(), git1.clone());
    let mut sim_report = ExportReport {
        observed: GitState {
            head: HeadState::Attached(b"refs/heads/main".to_vec()),
            head_commit: Some(git1.clone()),
            refs: observed_only_main,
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
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &mapping,
        &cfg,
        &view,
        wc.parents.first(),
        &resolved,
        None,
        &mut sim_report,
    )
    .unwrap();
    assert!(
        !sim_report.updates.iter().any(|u| u.name == b"refs/tags/v1"),
        "refs/tags/v1 should be skipped: {:?}",
        sim_report.updates
    );
    assert!(
        sim_report.warnings.iter().any(|w| {
            w.contains("refs/tags/v1")
                && w.contains("refs/tags/V1/b")
                && w.contains("case collision")
        }),
        "{:?}",
        sim_report.warnings
    );
}

#[test]
fn plan_refs_case_fold_preserves_earliest_winner_and_high_ref_count_parity() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let tree1 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let empty = store(repo, &Tree::empty()).unwrap();
    let wc1 = scratch.revision(91, &empty, std::slice::from_ref(&rev1));

    let mut tags = Vec::with_capacity(2_010);
    let mut observed_refs = BTreeMap::new();
    let git1 = GitId::new(FORMAT, &[1; 20]).unwrap();
    observed_refs.insert(b"refs/heads/main".to_vec(), git1.clone());

    for i in 0..2_000usize {
        let name = format!("tag-{i:04}").into_bytes();
        let full = format!("refs/tags/tag-{i:04}").into_bytes();
        tags.push((name, rev1.clone()));
        observed_refs.insert(full, git1.clone());
    }
    // Add existing ancestor + descendant refs to verify earliest-winner selection:
    // `refs/tags/Alpha` < `refs/tags/alpha/beta/Gamma` in byte order.
    observed_refs.insert(b"refs/tags/Alpha".to_vec(), git1.clone());
    observed_refs.insert(b"refs/tags/alpha/beta/Gamma".to_vec(), git1.clone());
    tags.push((b"Alpha".to_vec(), rev1.clone()));
    tags.push((b"alpha/beta/Gamma".to_vec(), rev1.clone()));
    // Collides with both `refs/tags/Alpha` (ancestor) and `refs/tags/alpha/beta/Gamma` (descendant).
    // Deterministic earliest winner in observed.refs is `refs/tags/Alpha`.
    tags.push((b"alpha/Beta".to_vec(), rev1.clone()));
    // Exact case collision with existing tag-0500.
    tags.push((b"TAG-0500".to_vec(), rev1.clone()));
    // Ancestor case-only D/F collision with existing tag-1000.
    tags.push((b"TAG-1000/child".to_vec(), rev1.clone()));
    // Simultaneous colliding new pair (`Fresh` < `fresh/sub`).
    tags.push((b"Fresh".to_vec(), rev1.clone()));
    tags.push((b"fresh/sub".to_vec(), rev1.clone()));
    // Clean new tag that must pass through.
    tags.push((b"tag-2000".to_vec(), rev1.clone()));

    let view = View::new_with_workspaces(
        wc1.clone(),
        vec![(b"main".to_vec(), rev1.clone())],
        tags,
        Vec::new(),
    )
    .unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::SAVE,
        &view,
        &[rev1.clone(), wc1],
        None,
    )
    .unwrap();

    let mapping = mapping::Mapping::empty();
    let wc: Change = load(&scratch.fixture.repo, &view.working_copy).unwrap();
    let mut resolved = HashMap::new();
    resolved.insert(rev1.clone(), Ok(git1.clone()));

    let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    cfg.ref_storage = RefStorage::Files;
    cfg.ignorecase = true;

    let mut report = ExportReport {
        observed: GitState {
            head: HeadState::Attached(b"refs/heads/main".to_vec()),
            head_commit: Some(git1.clone()),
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

    let mut planned: Vec<Vec<u8>> = report.updates.iter().map(|u| u.name.clone()).collect();
    planned.sort();
    assert_eq!(
        planned,
        vec![b"refs/tags/Fresh".to_vec(), b"refs/tags/tag-2000".to_vec()],
        "unexpected planned updates: {:?}",
        report.updates
    );
    assert!(
        report.warnings.iter().any(|w| {
            w.contains("refs/tags/alpha/Beta") && w.contains("existing ref refs/tags/Alpha")
        }),
        "expected earliest winner refs/tags/Alpha for refs/tags/alpha/Beta: {:?}",
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("refs/tags/TAG-0500") && w.contains("refs/tags/tag-0500")),
        "{:?}",
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("refs/tags/TAG-1000/child") && w.contains("refs/tags/tag-1000")),
        "{:?}",
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("refs/tags/fresh/sub") && w.contains("refs/tags/Fresh")),
        "{:?}",
        report.warnings
    );
}
