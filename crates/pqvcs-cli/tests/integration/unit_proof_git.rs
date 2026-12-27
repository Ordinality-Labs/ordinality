//! Colocated Git publication `proof` unit tests relocated from `pqvcs-cli-proof`.

use std::fs;

use pqvcs_cli::git::colocate;
use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::record;
use pqvcs_cli::proof::{
    capture_scan, capture_working_copy, AuthorityScope, CaptureInput, ProofSnapshotError,
};
use pqvcs_cli::wc::scan::scan_revision;
use pqvcs_cli_test_support::lib_fixture::{
    fixture, init, isolate_git_env, real_git, EnvGuard, Fixture,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_wire_proofs::change_proof::{PccRefusal, RefusalCode};

const DIGEST_LEN: usize = 48;

fn object48(id: &ObjectId) -> Result<[u8; DIGEST_LEN], &'static str> {
    id.digest()
        .try_into()
        .map_err(|_| "expected 48-byte digest")
}

fn scope() -> AuthorityScope {
    AuthorityScope {
        authority_domain: [1; 16],
        authority_journal_id: [2; 16],
        target_log_id: [3; 16],
    }
}

fn input<'a>(signer: &'a Signer) -> CaptureInput<'a> {
    CaptureInput {
        authority: scope(),
        signer,
        intent: b"land the proof snapshot",
    }
}

struct FirstPublication {
    _env: EnvGuard,
    fixture: Fixture,
    before: pqvcs_cli::proof::GitObservationSnapshot,
    described: ObjectId,
    publication: pqvcs_cli::proof::PublicationSnapshot,
}

fn first_publication() -> FirstPublication {
    pqvcs_cli_git::register_bridge_provider();
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("proof-git-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    init(&mut f);
    let out = real_git(f.repo.root(), &["init", "--template=", "-qb", "main"]);
    assert!(out.status.success(), "git init: {out:?}");
    colocate::colocate(&f.repo).unwrap();
    fs::write(f.repo.root().join("proof.txt"), b"proof\n").unwrap();

    let captured = capture_working_copy(&f.repo, &f.idx, &[], input(f.device)).unwrap();
    let before = captured.snapshot.repository.git.clone();
    assert!(before.present);
    assert!(before.head.is_empty());
    assert!(before.mapping_record.is_empty());
    let (view, revision) = captured.scan.changed.clone().unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::SNAPSHOT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();
    captured.scan.state.save(&f.repo).unwrap();

    let current: Change = Change::decode(&f.repo.store().get(&revision).unwrap()).unwrap();
    let now = <pqvcs_kernel::clock::SystemClock as pqvcs_kernel::clock::Clock>::now(
        &pqvcs_kernel::clock::SystemClock,
    );
    let described_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: current.tree.clone(),
        description: b"proof publication".to_vec(),
        time: now,
    };
    let described = f
        .repo
        .store()
        .put(&described_change.encode().unwrap())
        .unwrap();
    let next_change = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: vec![described.clone()],
        predecessors: Vec::new(),
        tree: current.tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next = f.repo.store().put(&next_change.encode().unwrap()).unwrap();
    let next_view = View::new(next.clone(), vec![(b"main".to_vec(), described.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::SAVE,
        &next_view,
        &[described.clone(), next],
        None,
    )
    .unwrap();
    pqvcs_cli_engine::commands::finish(&f.repo, &mut f.idx, f.device).unwrap();

    let publication = pqvcs_cli::proof::capture_git_publication(
        &f.repo,
        &f.idx,
        pqvcs_cli::proof::GitPublicationInput {
            before: &before,
            ordinal_head: object48(&described).unwrap(),
        },
        None,
    )
    .unwrap();
    FirstPublication {
        _env: env,
        fixture: f,
        before,
        described,
        publication,
    }
}

fn save_change_without_export(
    f: &mut Fixture,
    file_name: &str,
    contents: &[u8],
    description: &[u8],
) -> (pqvcs_cli::proof::GitObservationSnapshot, ObjectId) {
    pqvcs_cli_git::register_bridge_provider();
    fs::write(f.repo.root().join(file_name), contents).unwrap();
    let captured = capture_working_copy(&f.repo, &f.idx, &[], input(f.device)).unwrap();
    let before = captured.snapshot.repository.git.clone();
    let (view, revision) = captured.scan.changed.clone().unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::SNAPSHOT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();
    captured.scan.state.save(&f.repo).unwrap();

    let current: Change = Change::decode(&f.repo.store().get(&revision).unwrap()).unwrap();
    let now = <pqvcs_kernel::clock::SystemClock as pqvcs_kernel::clock::Clock>::now(
        &pqvcs_kernel::clock::SystemClock,
    );
    let described_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: current.tree.clone(),
        description: description.to_vec(),
        time: now,
    };
    let described = f
        .repo
        .store()
        .put(&described_change.encode().unwrap())
        .unwrap();
    let next_change = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: vec![described.clone()],
        predecessors: Vec::new(),
        tree: current.tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next = f.repo.store().put(&next_change.encode().unwrap()).unwrap();
    let next_view = View::new(next.clone(), vec![(b"main".to_vec(), described.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::SAVE,
        &next_view,
        &[described.clone(), next],
        None,
    )
    .unwrap();
    (before, described)
}

#[test]
fn proof_git_observation_captures_an_unborn_colocated_head() {
    pqvcs_cli_git::register_bridge_provider();
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("proof-git-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    init(&mut f);
    let out = real_git(f.repo.root(), &["init", "--template=", "-qb", "main"]);
    assert!(out.status.success(), "git init: {out:?}");
    colocate::colocate(&f.repo).unwrap();
    fs::write(f.repo.root().join("proof.txt"), b"proof\n").unwrap();

    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    let snapshot = capture_scan(&f.repo, &f.idx, &scan, input(f.device)).unwrap();
    let git = snapshot.repository.git.clone();
    assert!(git.present);
    assert_eq!(git.object_format, b"sha1");
    assert_eq!(git.branch, b"refs/heads/main");
    assert!(git.head.is_empty());
    assert!(git.mapping_record.is_empty());
    assert!(git.ordinal_revision.is_empty());
    assert_eq!(git.conversion, b"ord-git-sync/v1");
    snapshot.repository_record().unwrap();
}

#[test]
fn m7_git_publication_capture_binds_first_unborn_sync_record_after_durable_acceptance() {
    let first = first_publication();
    let f = &first.fixture;
    let publication = &first.publication;
    let sync_id = f.idx.git_syncs().last().cloned().unwrap();
    let operation_count = f.idx.ops().len();

    assert_eq!(
        publication.facts.outcome,
        pqvcs_wire_proofs::change_proof::PccPublicationOutcome::Published
    );
    assert_eq!(publication.fields.kind, b"git-colocation");
    assert_eq!(publication.fields.target_ref, b"refs/heads/main");
    assert_eq!(publication.fields.before_git_head, first.before.head);
    assert_eq!(publication.fields.after_git_commit.len(), 20);
    assert_eq!(publication.fields.git_tree.len(), 20);
    assert_eq!(
        publication.fields.ordinal_head,
        object48(&first.described).unwrap()
    );
    assert_eq!(
        publication.fields.mapping_record,
        object48(&sync_id).unwrap()
    );
    assert_eq!(
        publication.fields.publication_receipt,
        f.repo.store().get(&sync_id).unwrap()
    );
    assert!(publication.fields.publication_reread);
    assert_eq!(publication.fields.publication_status, b"published");
    assert_eq!(publication.sync_record_id, object48(&sync_id).unwrap());
    assert!(!publication.sync_record.commits.is_empty());
    assert!(publication
        .sync_record
        .refs()
        .iter()
        .any(|(name, id)| name == b"refs/heads/main"
            && id.bytes() == publication.fields.after_git_commit.as_slice()));
    let record = publication.record().unwrap();
    assert_eq!(
        pqvcs_wire_proofs::change_proof::publication_digest(&record)
            .unwrap()
            .as_slice(),
        publication.fields.publication_digest.as_slice()
    );

    assert_eq!(f.idx.ops().len(), operation_count);
    assert!(!f.repo.dir().join("git/export-pending").exists());
}

#[test]
fn m7_git_publication_rejects_a_stale_previous_head() {
    let first = first_publication();
    let mut stale = first.before.clone();
    stale.head = vec![0; 20];
    let error = pqvcs_cli::proof::capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        pqvcs_cli::proof::GitPublicationInput {
            before: &stale,
            ordinal_head: object48(&first.described).unwrap(),
        },
        None,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccPublicationMismatch,
            field: "publication.beforeGitHead",
            ..
        })
    ));
}

#[test]
fn m7_git_publication_capture_replays_multi_commit_export_batch_from_unborn_head() {
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("proof-git-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    init(&mut f);
    let out = real_git(f.repo.root(), &["init", "--template=", "-qb", "main"]);
    assert!(out.status.success(), "git init: {out:?}");
    colocate::colocate(&f.repo).unwrap();

    let (_first_before, _first_described) =
        save_change_without_export(&mut f, "first.txt", b"first\n", b"unexported ancestor");
    let (before, second_described) =
        save_change_without_export(&mut f, "second.txt", b"second\n", b"exported head");
    assert!(before.present);
    assert!(before.head.is_empty());

    pqvcs_cli_engine::commands::finish(&f.repo, &mut f.idx, f.device).unwrap();

    let publication = pqvcs_cli::proof::capture_git_publication(
        &f.repo,
        &f.idx,
        pqvcs_cli::proof::GitPublicationInput {
            before: &before,
            ordinal_head: object48(&second_described).unwrap(),
        },
        None,
    )
    .unwrap();
    assert_eq!(
        publication.facts.outcome,
        pqvcs_wire_proofs::change_proof::PccPublicationOutcome::Published
    );
    assert_eq!(publication.sync_record.commits.len(), 2);
    assert!(publication.fields.before_git_head.is_empty());
    assert_eq!(
        publication.fields.ordinal_head,
        object48(&second_described).unwrap()
    );
}

#[test]
fn m7_git_publication_capture_replays_multi_commit_batch_and_rejects_wrong_base_commit() {
    let mut first = first_publication();
    let exported_base = first.publication.fields.after_git_commit.clone();

    let (_ancestor_before, _ancestor_described) = save_change_without_export(
        &mut first.fixture,
        "ancestor.txt",
        b"ancestor\n",
        b"deferred ancestor",
    );
    let (before, head_described) =
        save_change_without_export(&mut first.fixture, "head.txt", b"head\n", b"batched head");
    assert_eq!(before.head, exported_base);

    pqvcs_cli_engine::commands::finish(
        &first.fixture.repo,
        &mut first.fixture.idx,
        first.fixture.device,
    )
    .unwrap();

    let publication = pqvcs_cli::proof::capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        pqvcs_cli::proof::GitPublicationInput {
            before: &before,
            ordinal_head: object48(&head_described).unwrap(),
        },
        None,
    )
    .unwrap();
    assert_eq!(
        publication.facts.outcome,
        pqvcs_wire_proofs::change_proof::PccPublicationOutcome::Published
    );
    assert_eq!(publication.sync_record.commits.len(), 2);
    assert_eq!(publication.fields.before_git_head, exported_base);
    assert_ne!(publication.fields.after_git_commit, exported_base);

    let mut wrong_base = before.clone();
    wrong_base.head = vec![0xaa; 20];
    let error = pqvcs_cli::proof::capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        pqvcs_cli::proof::GitPublicationInput {
            before: &wrong_base,
            ordinal_head: object48(&head_described).unwrap(),
        },
        None,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccPublicationMismatch,
            field: "publication.beforeGitHead",
            ..
        })
    ));

    let mut unborn_base = before;
    unborn_base.head.clear();
    let error = pqvcs_cli::proof::capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        pqvcs_cli::proof::GitPublicationInput {
            before: &unborn_base,
            ordinal_head: object48(&head_described).unwrap(),
        },
        None,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccPublicationMismatch,
            field: "publication.beforeGitHead",
            ..
        })
    ));
}

#[test]
fn m7_git_publication_rejects_an_unbound_ordinal_result() {
    let first = first_publication();
    let current =
        Change::decode(&first.fixture.repo.store().get(&first.described).unwrap()).unwrap();
    let wrong_change = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: current.tree,
        description: b"wrong ordinal result".to_vec(),
        time: current.time,
    };
    let wrong = first
        .fixture
        .repo
        .store()
        .put(&wrong_change.encode().unwrap())
        .unwrap();
    let error = pqvcs_cli::proof::capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        pqvcs_cli::proof::GitPublicationInput {
            before: &first.before,
            ordinal_head: object48(&wrong).unwrap(),
        },
        None,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccPublicationMismatch,
            field: "publication.ordinalHead",
            ..
        })
    ));
}

#[test]
fn m7_git_publication_rejects_a_partial_mapping_receipt() {
    let mut first = first_publication();
    let sync = first.publication.sync_record.clone();
    let partial = pqvcs_kernel::git::GitSyncRecord::new(
        sync.format,
        sync.head.clone(),
        sync.refs().to_vec(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let partial_id = first
        .fixture
        .repo
        .store()
        .put(&partial.encode().unwrap())
        .unwrap();
    let view_id = first.fixture.idx.current_view().cloned().unwrap();
    let view = View::decode(&first.fixture.repo.store().get(&view_id).unwrap()).unwrap();
    record(
        &first.fixture.repo,
        &mut first.fixture.idx,
        first.fixture.device,
        op_type::GIT_EXPORT,
        &view,
        std::slice::from_ref(&partial_id),
        None,
    )
    .unwrap();
    let error = pqvcs_cli::proof::capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        pqvcs_cli::proof::GitPublicationInput {
            before: &first.before,
            ordinal_head: object48(&first.described).unwrap(),
        },
        None,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccPublicationMismatch,
            field: "publication.mappingRecord",
            ..
        })
    ));
}

#[test]
fn m7_git_publication_reports_a_raced_ref_without_accepting_it() {
    let first = first_publication();
    let out = real_git(
        first.fixture.repo.root(),
        &[
            "-c",
            "user.name=Proof",
            "-c",
            "user.email=proof@example.com",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "race",
        ],
    );
    assert!(out.status.success(), "git race commit: {out:?}");
    let raced = pqvcs_cli::proof::capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        pqvcs_cli::proof::GitPublicationInput {
            before: &first.before,
            ordinal_head: object48(&first.described).unwrap(),
        },
        None,
    )
    .unwrap();
    assert_eq!(
        raced.facts.outcome,
        pqvcs_wire_proofs::change_proof::PccPublicationOutcome::Race
    );
    assert_eq!(raced.fields.publication_status, b"race");
}
