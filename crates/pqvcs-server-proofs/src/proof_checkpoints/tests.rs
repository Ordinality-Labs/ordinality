// Feature: m4-server-core, AT-C18: proof checkpoints distinguish cold-complete
// state from one authenticated warm local snapshot; substituted cache state is
// never a trust root and budget overflow is incomplete evidence.
use super::*;
use crate::bootstrap_validator::ValidatedBootstrap;
use crate::native_role_paths::NativeHeadRole;
use crate::note_time::{PublicationNoteRole, VerifiedPublicationNote};
use crate::proof_composition::{ProofCompositionRequirements, ProofSubjectPin};
use crate::proof_preimage::{DependencyCensus, ProofPreimageDictionary};
use crate::publication_roles::VerifiedPublicationLeaf;
use crate::suffix_preimages::PolicySnapshot;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_foundation::wire::{SignedHeader, ALG_COMPOSITE_RFC};
use pqvcs_server_identity::authority_event::{
    AuthorityEvent, Body, EventType, Genesis, RootPackage,
};
use pqvcs_server_identity::certificate_lifecycle::{CertificateLifecycle, RootPin, RootQLedger};
use pqvcs_server_identity::repo_binding::{HashAlgorithm, PayloadId, RepoBinding};
use pqvcs_server_identity::verify::{
    AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound, OrderStatus,
    RedactionStatus, StrictWitnessStatus, TimeTier, VerifierStatus, WitnessQuorumStatus,
};
use pqvcs_server_ops::locator::parse_canonical;
use pqvcs_wire::signer_roster::{Operator, Roster};
use std::collections::{BTreeMap, BTreeSet};

const DOMAIN: [u8; 16] = [1; 16];
const REPO: [u8; 16] = [2; 16];
const JOURNAL: [u8; 16] = [3; 16];
const TARGET: [u8; 16] = [4; 16];
const IDENTITY: [u8; 16] = [5; 16];
const ARTIFACT: [u8; 16] = [12; 16];
const ORIGIN: &[u8] = b"test-origin";
const COVER_SIZE: u64 = 8;
const PRIOR_SIZE: u64 = 4;

fn locator() -> Locator {
    let text = format!(
        "/_id/v1/{}/{}/r/sha384:{}",
        "01".repeat(16),
        "02".repeat(16),
        "ab".repeat(48)
    );
    parse_canonical(&text).unwrap()
}

fn root_material() -> (Vec<u8>, Vec<u8>, [u8; 48]) {
    let algorithm = ALG_COMPOSITE_RFC.to_vec();
    let mut public = vec![7u8; 2_689];
    public[2_592] = 4;
    let root = RootPin::new(DOMAIN, Profile::Default, algorithm.clone(), public.clone()).unwrap();
    (algorithm, public, root.root_key_id)
}

fn pin_file() -> PinFile {
    let (root_alg, root_public, root_id) = root_material();
    PinFile {
        domain: DOMAIN,
        genesis: TypedId::sha384_filled(0x10),
        root_profile: pqvcs_server_foundation::wire::PROFILE_DEFAULT_ID.to_vec(),
        root_alg,
        root_public,
        root_id,
        native_hash: b"sha384".to_vec(),
        region: b"test-region".to_vec(),
        owner: [8; 16],
        owner_typed_pk: b"owner-key".to_vec(),
        recovery: [9; 48],
        policy: [10; 48],
        origin: ORIGIN.to_vec(),
        roster: [11; 48],
        publisher_note_key: b"publisher".to_vec(),
        write_floor: 2,
        storage_role: 1,
        legacy: Vec::new(),
    }
}

fn roster() -> Roster {
    Roster {
        log: [6; 16],
        origin: ORIGIN.to_vec(),
        epoch: 0,
        f: 0,
        q: 1,
        operators: vec![Operator {
            id: [7; 16],
            note_keys: vec![b"note-key".to_vec()],
            strict_pk: None,
            monitor_pk: b"monitor".to_vec(),
        }],
    }
}

fn authority_roster() -> pqvcs_server_identity::authority_event::Roster {
    pqvcs_server_identity::authority_event::Roster {
        publication_log: [6; 16],
        origin: ORIGIN.to_vec(),
        epoch: 0,
        f: 0,
        q: 1,
        operators: vec![pqvcs_server_identity::authority_event::Operator {
            id: [7; 16],
            note_verifier_keys: vec![b"note-key".to_vec()],
            strict_typed_pk: Vec::new(),
            monitor_typed_pk: b"monitor".to_vec(),
        }],
    }
}

fn cold_trust() -> VerifiedColdTrust {
    let (root_alg, root_public, root_id) = root_material();
    let genesis = Genesis {
        journal_log: JOURNAL,
        identity_log: IDENTITY,
        log_profile: Profile::Default,
        native_hash: b"sha384".to_vec(),
        root_profile: Profile::Default,
        root_algorithm: root_alg.clone(),
        root_key_bytes: root_public.clone(),
        root_key_id: root_id,
        region_tag: b"test-region".to_vec(),
        recovery: pqvcs_server_identity::authority_event::RecoveryPolicy {
            mode: 1,
            threshold: 0,
            admin_required_at_enroll: 0,
            admins: Vec::new(),
            personal_recovery_typed_pk: b"recovery".to_vec(),
            notice_typed_pk: b"notice".to_vec(),
        },
        initial_repo_policy: b"policy".to_vec(),
        bootstrap_certs: Vec::new(),
        publication_origin: ORIGIN.to_vec(),
        witness_policy_digest: [11; 48],
        min_auth_write_version: 2,
        legacy_cuts: Vec::new(),
        closed_at_ms: 0,
        initial_owner: [8; 16],
        proposer_key: [12; 48],
        proposer_alg: b"key-alg".to_vec(),
        proposer_public: b"public".to_vec(),
        roster_epoch: 0,
        roster: authority_roster(),
        storage_role: 1,
    };
    let container = crate::genesis_container::GenesisContainer {
        genesis: b"genesis-payload".to_vec(),
        event: AuthorityEvent {
            event_type: EventType::AuthorityGenesis,
            domain: DOMAIN,
            seq: 0,
            prev_header_hash: Vec::new(),
            body: Body::Genesis(Box::new(genesis)),
        },
        root_package: RootPackage {
            alg: root_alg.clone(),
            index: Vec::new(),
            sig: b"root-signature".to_vec(),
        },
        cert_packages: Vec::new(),
        packages: Vec::new(),
        legacy_proofs: Vec::new(),
    };
    let first_binding = RepoBinding {
        ctx: pqvcs_server_identity::repo_binding::Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: REPO,
            target_log: TARGET,
            policy_epoch: 0,
        },
        home: DOMAIN,
        owner: [8; 16],
        template: PayloadId {
            algorithm: HashAlgorithm::Sha384,
            digest: vec![13; 48],
        },
        region: b"test-region".to_vec(),
        cert: [14; 48],
    };
    let root = RootPin::new(DOMAIN, Profile::Default, root_alg, root_public).unwrap();
    VerifiedColdTrust {
        bootstrap: ValidatedBootstrap {
            genesis: container,
            first_binding,
        },
        lifecycle: CertificateLifecycle::new(
            DOMAIN,
            JOURNAL,
            pqvcs_server_foundation::config::ProfileSet::all(),
            root,
        )
        .unwrap(),
        root_ledger: RootQLedger::default(),
        certificate_ids: Vec::new(),
        root_transitions: Vec::new(),
    }
}

fn checkpoint(log: [u8; 16], kind: CheckpointKind, size: u64, fill: u8) -> CheckpointV2 {
    CheckpointV2 {
        header: SignedHeader {
            profile: Profile::Default,
            algorithm: ALG_COMPOSITE_RFC.to_vec(),
            key_ids: vec![[fill; 48], [fill.wrapping_add(1); 48]],
        },
        domain: DOMAIN,
        log,
        kind,
        profile: Profile::Default,
        native_hash: b"sha384".to_vec(),
        cert: [fill; 48],
        epoch: 1,
        size,
        native_root: (b"sha384".to_vec(), vec![fill; 48]),
        cut_size: size,
        cut_root: (b"sha384".to_vec(), vec![fill.wrapping_add(2); 48]),
        identity_size: size,
        identity_root: (b"sha384".to_vec(), vec![fill.wrapping_add(3); 48]),
        heartbeat_serial: size,
        publication_position: size,
        origin: ORIGIN.to_vec(),
        anchor_index: 0,
        anchor_payload_hash: Vec::new(),
        checkpoint_ms: 1_000,
        covered_through_ms: 1_000,
    }
}

fn native_head(log: [u8; 16], kind: CheckpointKind, size: u64, fill: u8) -> VerifiedNativeHead {
    VerifiedNativeHead {
        role: NativeHeadRole::TargetCover,
        payload_id: TypedId::sha384_filled(fill.wrapping_add(4)),
        checkpoint: checkpoint(log, kind, size, fill),
        signed_head: vec![fill; 8],
    }
}

fn native(warm: bool) -> VerifiedNativeRolePaths {
    VerifiedNativeRolePaths {
        capsule_binding: TypedId::sha384_filled(0x20),
        target_cover: native_head(TARGET, CheckpointKind::Repo, 12, 0x30),
        target_anchor: native_head(IDENTITY, CheckpointKind::Identity, 12, 0x31),
        journal_cover: native_head(JOURNAL, CheckpointKind::AuthorityJournal, COVER_SIZE, 0x32),
        journal_anchor: native_head(IDENTITY, CheckpointKind::Identity, COVER_SIZE, 0x33),
        prior_target: warm.then(|| native_head(TARGET, CheckpointKind::Repo, 6, 0x34)),
        prior_journal: warm
            .then(|| native_head(JOURNAL, CheckpointKind::AuthorityJournal, PRIOR_SIZE, 0x35)),
        historical_heads: Vec::new(),
    }
}

fn warm_start(first_seq: u64, fill: u8) -> WarmStart {
    WarmStart {
        domain: DOMAIN,
        journal: JOURNAL,
        genesis_policy_payload: b"policy".to_vec(),
        genesis_region: b"test-region".to_vec(),
        bindings: BTreeMap::from([(REPO, TARGET)]),
        first_seq,
        native_hash: HashAlg::Sha384,
        prior_header_digest: vec![fill; 48],
        identity_size: first_seq,
        identity_root: vec![fill.wrapping_add(1); 48],
        policies: vec![
            PolicySnapshot {
                repo: None,
                payload: b"domain-policy".to_vec(),
            },
            PolicySnapshot {
                repo: Some(REPO),
                payload: b"repo-policy".to_vec(),
            },
        ],
    }
}

fn history(warm: bool) -> VerifiedHistory {
    VerifiedHistory {
        first_seq: if warm { PRIOR_SIZE } else { 0 },
        last_seq: COVER_SIZE - 1,
        event_count: usize::try_from(COVER_SIZE - if warm { PRIOR_SIZE } else { 0 }).unwrap(),
        dictionary: ProofPreimageDictionary {
            preimages: Vec::new(),
            objects: Vec::new(),
        },
        census: DependencyCensus::default(),
        final_policies: BTreeMap::new(),
        warm_start: warm.then(|| warm_start(PRIOR_SIZE, 0x40)),
        end_start: warm_start(COVER_SIZE, 0x41),
    }
}

fn parsed_note(tree_size: u64, fill: u8) -> crate::note_time::ParsedPublicationNote {
    crate::note_time::ParsedPublicationNote {
        note_text: vec![fill; 4],
        digest32: [fill; 32],
        origin: ORIGIN.to_vec(),
        tree_size,
        root: [fill; 32],
        extensions: Vec::new(),
        signature_count: 1,
    }
}

fn verified_note(role: PublicationNoteRole, tree_size: u64, fill: u8) -> VerifiedPublicationNote {
    VerifiedPublicationNote {
        role,
        note: parsed_note(tree_size, fill),
        operators: BTreeSet::from([[7; 16]]),
        quorum: WitnessQuorumStatus::Met {
            required: 1,
            seen: 1,
        },
    }
}

fn note_time(warm: bool) -> VerifiedNoteTime {
    VerifiedNoteTime {
        capsule_binding: TypedId::sha384_filled(0x20),
        roster: roster(),
        covering_note: verified_note(PublicationNoteRole::Covering, COVER_SIZE, 0x50),
        prior_note: warm.then(|| verified_note(PublicationNoteRole::Prior, PRIOR_SIZE, 0x51)),
        transition_notes: Vec::new(),
        time_materials: Vec::new(),
        missing_time_refs: Vec::new(),
        witness_quorum: WitnessQuorumStatus::Met {
            required: 1,
            seen: 1,
        },
        freshness: FreshnessStatus::NotEvaluated,
        time_tier: TimeTier::Unknown,
    }
}

fn publication_state(cover: bool) -> BTreeMap<([u8; 16], CheckpointKind), CheckpointV2> {
    let target_size = if cover { 12 } else { 6 };
    let journal_size = if cover { COVER_SIZE } else { PRIOR_SIZE };
    BTreeMap::from([
        (
            (TARGET, CheckpointKind::Repo),
            checkpoint(
                TARGET,
                CheckpointKind::Repo,
                target_size,
                if cover { 0x30 } else { 0x34 },
            ),
        ),
        (
            (JOURNAL, CheckpointKind::AuthorityJournal),
            checkpoint(
                JOURNAL,
                CheckpointKind::AuthorityJournal,
                journal_size,
                if cover { 0x32 } else { 0x35 },
            ),
        ),
    ])
}

fn publication_output(warm: bool, cover: bool) -> VerifiedPublicationRoles {
    let (first, size, digest) = if cover {
        (if warm { PRIOR_SIZE } else { 0 }, COVER_SIZE, [0x50; 32])
    } else {
        (0, PRIOR_SIZE, [0x51; 32])
    };
    VerifiedPublicationRoles {
        first_position: first,
        covering_size: size,
        covering_note_digest: digest,
        prior_note_digest: (cover && warm).then_some([0x51; 32]),
        leaves: Vec::<VerifiedPublicationLeaf>::new(),
        leaf_proofs: BTreeSet::new(),
        extension_proofs: BTreeSet::new(),
        dependent_pairs: 0,
        max_cut: Some(COVER_SIZE - 1),
        native_head_payloads: BTreeSet::new(),
        log_states: publication_state(cover),
    }
}

fn subject() -> ProofSubjectPin {
    ProofSubjectPin {
        kind: SubjectKind::Land,
        domain: DOMAIN,
        repo: REPO,
        journal_log: JOURNAL,
        target_log: TARGET,
        subject: TypedId::sha384_filled(0x60),
        result: TypedId::sha384_filled(0x61),
        seq: 7,
        index: 3,
        objects: BTreeSet::new(),
        statements: BTreeSet::new(),
    }
}

fn composition() -> ProofComposition {
    ProofComposition {
        completion: ProofCompletion::Complete,
        missing_dependencies: BTreeSet::new(),
        subject: subject(),
        status: VerifierStatus {
            integrity: IntegrityStatus::Passed,
            order: OrderStatus::Ordered,
            authorization: AuthorizationStatus::Authorized,
            witness_quorum: WitnessQuorumStatus::Met {
                required: 1,
                seen: 1,
            },
            strict_witness: StrictWitnessStatus::NotRequired,
            freshness: FreshnessStatus::NotEvaluated,
            time_interval_ms: None,
            time_tier: TimeTier::Unknown,
            approval_assurance: pqvcs_server_identity::verify::ApprovalAssurance::NotRequired,
            legacy_unbound: LegacyUnbound::NotLegacy,
            redaction_status: RedactionStatus::NotRedacted,
            flags: BTreeSet::new(),
        },
        journal_coverage: Some((0, COVER_SIZE - 1)),
        publication_covering_size: Some(COVER_SIZE),
        publication_max_cut: Some(COVER_SIZE - 1),
        requirements: ProofCompositionRequirements::structural(),
    }
}

fn trusted(log: [u8; 16], kind: CheckpointKind, size: u64, fill: u8) -> TrustedNativeHead {
    let checkpoint = checkpoint(log, kind, size, fill);
    TrustedNativeHead {
        payload: TypedId::sha384_filled(fill.wrapping_add(4)),
        size,
        root: TypedId {
            alg: HashAlg::Sha384,
            digest: checkpoint.native_root.1,
        },
    }
}

fn warm_pin() -> ProofCheckpointPin {
    let pin = pin_file();
    ProofCheckpointPin {
        locator: locator(),
        target_log: TARGET,
        target_kind: CheckpointKind::Repo,
        journal_log: JOURNAL,
        target: trusted(TARGET, CheckpointKind::Repo, 6, 0x34),
        journal: trusted(JOURNAL, CheckpointKind::AuthorityJournal, PRIOR_SIZE, 0x35),
        history: warm_start(PRIOR_SIZE, 0x40),
        publication_size: PRIOR_SIZE,
        publication_note_digest: [0x51; 32],
        publication_log_states: publication_state(false),
        genesis: pin.genesis,
        root_key_id: pin.root_id,
    }
}

fn artifact_native(warm: bool) -> VerifiedNativeRolePaths {
    let mut native = native(warm);
    native.target_cover = native_head(ARTIFACT, CheckpointKind::Artifact, 12, 0x38);
    native.prior_target = warm.then(|| native_head(ARTIFACT, CheckpointKind::Artifact, 6, 0x39));
    native
}

fn add_artifact_publication_state(
    states: &mut BTreeMap<([u8; 16], CheckpointKind), CheckpointV2>,
    cover: bool,
) {
    let (size, fill) = if cover { (12, 0x38) } else { (6, 0x39) };
    states.insert(
        (ARTIFACT, CheckpointKind::Artifact),
        checkpoint(ARTIFACT, CheckpointKind::Artifact, size, fill),
    );
}

fn artifact_publication_output(warm: bool, cover: bool) -> VerifiedPublicationRoles {
    let mut output = publication_output(warm, cover);
    add_artifact_publication_state(&mut output.log_states, cover);
    output
}

fn artifact_warm_pin() -> ProofCheckpointPin {
    let mut pin = warm_pin();
    pin.target_log = ARTIFACT;
    pin.target_kind = CheckpointKind::Artifact;
    pin.target = trusted(ARTIFACT, CheckpointKind::Artifact, 6, 0x39);
    add_artifact_publication_state(&mut pin.publication_log_states, false);
    pin
}

fn artifact_fixture() -> Fixture {
    let mut fixture = fixture();
    fixture.composition.subject.kind = SubjectKind::Artifact;
    fixture.composition.subject.target_log = ARTIFACT;
    fixture
}

fn assess_artifact(
    warm: bool,
    pin: Option<&ProofCheckpointPin>,
) -> Result<ProofCheckpointReport, ProofCheckpointError> {
    let fixture = artifact_fixture();
    let native = artifact_native(warm);
    let history = history(warm);
    let notes = note_time(warm);
    let publication = artifact_publication_output(warm, true);
    let prior = warm.then(|| artifact_publication_output(false, false));
    assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: prior.as_ref(),
        warm_pin: pin,
        budget: ProofCheckpointBudget::default(),
    })
}

struct Fixture {
    locator: Locator,
    pin: PinFile,
    composition: ProofComposition,
    cold_trust: VerifiedColdTrust,
}

fn fixture() -> Fixture {
    Fixture {
        locator: locator(),
        pin: pin_file(),
        composition: composition(),
        cold_trust: cold_trust(),
    }
}

fn assess<'a>(
    fixture: &'a Fixture,
    warm: bool,
    pin: Option<&'a ProofCheckpointPin>,
    budget: ProofCheckpointBudget,
) -> Result<ProofCheckpointReport, ProofCheckpointError> {
    let native = native(warm);
    let history = history(warm);
    let notes = note_time(warm);
    let publication = publication_output(warm, true);
    let prior = warm.then(|| publication_output(false, false));
    assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: prior.as_ref(),
        warm_pin: pin,
        budget,
    })
}

fn assess_with_publication(
    warm: bool,
    pin: Option<&ProofCheckpointPin>,
    publication: &VerifiedPublicationRoles,
    prior_publication: Option<&VerifiedPublicationRoles>,
) -> Result<ProofCheckpointReport, ProofCheckpointError> {
    let fixture = fixture();
    let native = native(warm);
    let history = history(warm);
    let notes = note_time(warm);
    assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication,
        cold_trust: &fixture.cold_trust,
        prior_publication,
        warm_pin: pin,
        budget: ProofCheckpointBudget::default(),
    })
}

#[test]
fn at_c18_cold_complete_mints_aligned_successor() {
    let fixture = fixture();
    let report = assess(&fixture, false, None, ProofCheckpointBudget::default()).unwrap();
    assert_eq!(report.completion, ProofCompletion::Complete);
    assert_eq!(report.basis, Some(ProofCheckpointBasis::ColdComplete));
    assert!(report.missing_dependencies.is_empty());
    let successor = report.successor.unwrap();
    assert_eq!(successor.locator, fixture.locator);
    assert_eq!(successor.history.first_seq, COVER_SIZE);
    assert_eq!(successor.journal.size, COVER_SIZE);
    assert_eq!(successor.publication_size, COVER_SIZE);
    assert_eq!(successor.genesis, fixture.pin.genesis);
    assert_eq!(successor.root_key_id, fixture.pin.root_id);
}

#[test]
fn at_c18_warm_snapshot_extends_same_authenticated_boundary() {
    let fixture = fixture();
    let pin = warm_pin();
    let report = assess(&fixture, true, Some(&pin), ProofCheckpointBudget::default()).unwrap();
    assert_eq!(report.completion, ProofCompletion::Complete);
    assert_eq!(report.basis, Some(ProofCheckpointBasis::WarmLocalSnapshot));
    assert!(report.missing_dependencies.is_empty());
    assert!(report.successor.is_some());
}

#[test]
fn at_c18_artifact_checkpoint_tracks_owner_repo_binding() {
    let report = assess_artifact(false, None).unwrap();
    assert_eq!(report.completion, ProofCompletion::Complete);
    assert_eq!(report.basis, Some(ProofCheckpointBasis::ColdComplete));
    let successor = report.successor.unwrap();
    assert_eq!(successor.target_log, ARTIFACT);
    assert_eq!(successor.target_kind, CheckpointKind::Artifact);
    assert_eq!(successor.history.bindings.get(&REPO), Some(&TARGET));

    let pin = artifact_warm_pin();
    let warm = assess_artifact(true, Some(&pin)).unwrap();
    assert_eq!(warm.completion, ProofCompletion::Complete);
    assert_eq!(warm.basis, Some(ProofCheckpointBasis::WarmLocalSnapshot));
    assert!(warm.successor.is_some());

    let mut unbound = artifact_warm_pin();
    unbound.history.bindings.remove(&REPO);
    let error = assess_artifact(true, Some(&unbound)).unwrap_err();
    expect_scope(error, "checkpoint.repositoryBinding");
}

#[test]
fn at_c18_newer_publication_census_withholds_successor_without_invalidating_proof() {
    for warm in [false, true] {
        let expected_basis = if warm {
            ProofCheckpointBasis::WarmLocalSnapshot
        } else {
            ProofCheckpointBasis::ColdComplete
        };
        for key in [
            (TARGET, CheckpointKind::Repo),
            (JOURNAL, CheckpointKind::AuthorityJournal),
        ] {
            let mut publication = publication_output(warm, true);
            publication.log_states.get_mut(&key).unwrap().size += 1;
            let prior = warm.then(|| publication_output(false, false));
            let pin = warm.then(warm_pin);
            let report =
                assess_with_publication(warm, pin.as_ref(), &publication, prior.as_ref()).unwrap();
            assert_eq!(report.completion, ProofCompletion::Complete);
            assert_eq!(report.basis, Some(expected_basis));
            assert!(report.missing_dependencies.is_empty());
            assert!(report.successor.is_none());
        }
    }
}

#[test]
fn at_c18_missing_local_snapshot_and_mixed_boundaries_are_incomplete() {
    let fixture = fixture();
    let report = assess(&fixture, true, None, ProofCheckpointBudget::default()).unwrap();
    assert_eq!(report.completion, ProofCompletion::Incomplete);
    assert!(report
        .missing_dependencies
        .contains(&ProofCheckpointDependency::LocalSnapshot));
    assert!(report.successor.is_none());

    let pin = warm_pin();
    let native = native(false);
    let history = history(true);
    let notes = note_time(true);
    let publication = publication_output(true, true);
    let prior = publication_output(false, false);
    let mixed = assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: Some(&prior),
        warm_pin: Some(&pin),
        budget: ProofCheckpointBudget::default(),
    })
    .unwrap();
    assert_eq!(mixed.completion, ProofCompletion::Incomplete);
    assert!(mixed
        .missing_dependencies
        .contains(&ProofCheckpointDependency::NativeTargetBoundary));
    assert!(mixed
        .missing_dependencies
        .contains(&ProofCheckpointDependency::NativeJournalBoundary));
    assert!(mixed.successor.is_none());
}

fn expect_scope(error: ProofCheckpointError, field: &'static str) {
    assert_eq!(
        (error.kind, error.field, error.position),
        (ProofCheckpointErrorKind::ScopeMismatch, field, 0)
    );
}

#[test]
fn at_c18_substituted_locator_or_trust_root_is_not_authenticated() {
    let fixture = fixture();
    let mut pin = warm_pin();
    let mut wrong_locator = pin.locator.clone();
    wrong_locator.repository = pqvcs_server_ops::locator::RepositoryId([9; 16]);
    pin.locator = wrong_locator;
    let native = native(true);
    let history = history(true);
    let notes = note_time(true);
    let publication = publication_output(true, true);
    let prior = publication_output(false, false);
    let error = assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: Some(&prior),
        warm_pin: Some(&pin),
        budget: ProofCheckpointBudget::default(),
    })
    .unwrap_err();
    expect_scope(error, "checkpoint.repositoryBinding");

    let mut pin = warm_pin();
    pin.root_key_id = [0xee; 48];
    let error = assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: Some(&prior),
        warm_pin: Some(&pin),
        budget: ProofCheckpointBudget::default(),
    })
    .unwrap_err();
    expect_scope(error, "checkpoint.roots");
}

#[test]
fn at_c18_server_cache_substitution_of_native_or_publication_state_refuses() {
    let fixture = fixture();
    let mut pin = warm_pin();
    pin.journal.root.digest[0] ^= 1;
    pin.publication_log_states
        .get_mut(&(JOURNAL, CheckpointKind::AuthorityJournal))
        .unwrap()
        .native_root
        .1[0] ^= 1;
    let native = native(true);
    let history = history(true);
    let notes = note_time(true);
    let publication = publication_output(true, true);
    let prior = publication_output(false, false);
    macro_rules! input {
        ($pin:expr) => {
            ProofCheckpointInput {
                locator: &fixture.locator,
                pin: &fixture.pin,
                composition: &fixture.composition,
                native: &native,
                history: &history,
                note_time: &notes,
                publication: &publication,
                cold_trust: &fixture.cold_trust,
                prior_publication: Some(&prior),
                warm_pin: Some($pin),
                budget: ProofCheckpointBudget::default(),
            }
        };
    }
    let error = assess_proof_checkpoint(&input!(&pin)).unwrap_err();
    expect_scope(error, "checkpoint.journal");

    let mut pin = warm_pin();
    pin.publication_note_digest[0] ^= 1;
    let error = assess_proof_checkpoint(&input!(&pin)).unwrap_err();
    expect_scope(error, "checkpoint.publicationNote");

    let mut pin = warm_pin();
    pin.history.prior_header_digest[0] ^= 1;
    let error = assess_proof_checkpoint(&input!(&pin)).unwrap_err();
    expect_scope(error, "checkpoint.historyStart");
}

#[test]
fn at_c18_wrong_repository_locator_fails_at_checkpoint_scope() {
    let fixture = fixture();
    let mut pin = warm_pin();
    pin.locator.repository = pqvcs_server_ops::locator::RepositoryId([9; 16]);
    pin.history.bindings.remove(&REPO);
    pin.history.bindings.insert([9; 16], TARGET);
    let native = native(true);
    let history = history(true);
    let notes = note_time(true);
    let publication = publication_output(true, true);
    let prior = publication_output(false, false);
    let error = assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: Some(&prior),
        warm_pin: Some(&pin),
        budget: ProofCheckpointBudget::default(),
    })
    .unwrap_err();
    expect_scope(error, "checkpoint.locator");
}

#[test]
fn at_c18_unaligned_covering_head_is_not_a_state_checkpoint() {
    let fixture = fixture();
    let mut native = native(false);
    native.journal_cover.checkpoint.size = COVER_SIZE + 1;
    let history = history(false);
    let notes = note_time(false);
    let publication = publication_output(false, true);
    let report = assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: None,
        warm_pin: None,
        budget: ProofCheckpointBudget::default(),
    })
    .unwrap();
    assert_eq!(report.completion, ProofCompletion::Complete);
    assert_eq!(report.basis, Some(ProofCheckpointBasis::ColdComplete));
    assert_eq!(report.successor, None);
}

#[test]
fn at_c18_cold_complete_ignores_malformed_server_cache_state() {
    let fixture = fixture();
    let mut cache = warm_pin();
    cache.journal.root.digest.clear();
    let report = assess(
        &fixture,
        false,
        Some(&cache),
        ProofCheckpointBudget::default(),
    )
    .unwrap();
    assert_eq!(report.completion, ProofCompletion::Complete);
    assert_eq!(report.basis, Some(ProofCheckpointBasis::ColdComplete));
    assert!(report.successor.is_some());
}

#[test]
fn at_c18_warm_cover_cannot_regress_behind_the_local_snapshot() {
    let fixture = fixture();
    let pin = warm_pin();
    let mut native = native(true);
    native.journal_cover.checkpoint.size = PRIOR_SIZE - 1;
    let history = history(true);
    let notes = note_time(true);
    let publication = publication_output(true, true);
    let prior = publication_output(false, false);
    let error = assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: Some(&prior),
        warm_pin: Some(&pin),
        budget: ProofCheckpointBudget::default(),
    })
    .unwrap_err();
    assert_eq!(
        (error.kind, error.field, error.position),
        (
            ProofCheckpointErrorKind::MonotonicityViolation,
            "checkpoint.journal",
            0
        )
    );
}

#[test]
fn at_c18_budget_overflow_is_incomplete_not_success_or_error() {
    let fixture = fixture();
    let pin = warm_pin();
    for (budget, dimension) in [
        (
            ProofCheckpointBudget {
                max_locator_bytes: 1,
                ..ProofCheckpointBudget::default()
            },
            CheckpointBudgetDimension::LocatorBytes,
        ),
        (
            ProofCheckpointBudget {
                max_warm_bindings: 0,
                ..ProofCheckpointBudget::default()
            },
            CheckpointBudgetDimension::WarmBindings,
        ),
        (
            ProofCheckpointBudget {
                max_warm_policies: 1,
                ..ProofCheckpointBudget::default()
            },
            CheckpointBudgetDimension::WarmPolicies,
        ),
        (
            ProofCheckpointBudget {
                max_publication_logs: 1,
                ..ProofCheckpointBudget::default()
            },
            CheckpointBudgetDimension::PublicationLogs,
        ),
    ] {
        let report = assess(&fixture, true, Some(&pin), budget).unwrap();
        assert_eq!(report.completion, ProofCompletion::Incomplete);
        assert_eq!(report.basis, None);
        assert!(report
            .missing_dependencies
            .contains(&ProofCheckpointDependency::Budget(dimension)));
        assert!(report.successor.is_none());
    }
}

#[test]
fn at_c18_non_affirmative_or_incomplete_composition_never_advances_checkpoint() {
    let mut fixture = fixture();
    fixture.composition.completion = ProofCompletion::Incomplete;
    let report = assess(&fixture, false, None, ProofCheckpointBudget::default()).unwrap();
    assert_eq!(report.completion, ProofCompletion::Incomplete);
    assert!(report
        .missing_dependencies
        .contains(&ProofCheckpointDependency::CompleteProof));
    assert!(report.successor.is_none());
}
