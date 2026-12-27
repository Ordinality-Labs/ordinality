use pqvcs_server_ops_workflows::profile_promotion::{
    evaluate_before_startup, evaluate_profile_promotion, CapabilityDagNode, CapabilityDagSignature,
    CapabilityOutcome, CapabilityProducer, EvidenceClaim, EvidenceKind, EvidenceReference,
    EvidenceResolution, ProductionEnablement, ProfileExit, ProfilePromotionError,
    ProfilePromotionIncomplete, ProfilePromotionInput, ProfilePromotionPermit, SignedCapabilityDag,
    StartupTarget, TaskPin, CAPABILITY_DAG_SCHEMA_VERSION, ERR_PROFILE_PROMOTION_INCOMPLETE,
    PROFILE_PROMOTION_SCHEMA_VERSION,
};
// Feature: m4-server-core, Property AT-C11/AT-C21: signed capability-DAG exact closure and refusal mutants

const PROFILE: &str = "production";
const OTHER_PROFILE: &str = "test";
const CAPABILITY: &str = "server-startup";
const TASKS: [&str; 10] = [
    "90.1", "90.2", "90.3", "90.4", "90.5", "90.6", "90.7", "90.8", "90.9", "90.10",
];
const ROOTS: [&str; 1] = ["90.10"];

fn digest(byte: u8) -> &'static str {
    Box::leak(format!("{byte:02x}").repeat(32).into_boxed_str())
}

fn task_hash(index: usize) -> &'static str {
    digest(0x20_u8.saturating_add(index as u8))
}

fn artifact_hash(index: usize, kind: EvidenceKind) -> &'static str {
    let offset = match kind {
        EvidenceKind::Positive => 0_u8,
        EvidenceKind::IntendedMutant => 1_u8,
        EvidenceKind::OffProfileRefusal => 2_u8,
    };
    digest(
        0x40_u8
            .saturating_add((index as u8).saturating_mul(2))
            .saturating_add(offset),
    )
}

fn state_hash(index: usize) -> &'static str {
    digest(0x90_u8.saturating_add(index as u8))
}

fn prerequisites(index: usize) -> &'static [&'static str] {
    if index == 0 {
        &[]
    } else {
        Box::leak(vec![TASKS[index - 1]].into_boxed_slice())
    }
}

fn pins() -> Vec<TaskPin<'static>> {
    TASKS
        .iter()
        .enumerate()
        .map(|(index, task)| TaskPin {
            task,
            task_sha256: task_hash(index),
            producer: CapabilityProducer::all()[index],
            prerequisites: prerequisites(index),
        })
        .collect()
}

fn produced(index: usize) -> Vec<EvidenceClaim<'static>> {
    vec![
        EvidenceClaim {
            artifact_sha256: artifact_hash(index, EvidenceKind::Positive),
            kind: EvidenceKind::Positive,
        },
        EvidenceClaim {
            artifact_sha256: artifact_hash(index, EvidenceKind::IntendedMutant),
            kind: EvidenceKind::IntendedMutant,
        },
        EvidenceClaim {
            artifact_sha256: artifact_hash(index, EvidenceKind::OffProfileRefusal),
            kind: EvidenceKind::OffProfileRefusal,
        },
    ]
}

fn consumes(index: usize) -> Vec<EvidenceReference<'static>> {
    if index == 0 {
        Vec::new()
    } else {
        vec![EvidenceReference {
            task: TASKS[index - 1],
            profile: PROFILE,
            artifact_sha256: artifact_hash(index - 1, EvidenceKind::Positive),
        }]
    }
}

fn node(index: usize) -> CapabilityDagNode<'static> {
    CapabilityDagNode {
        task: TASKS[index],
        task_sha256: task_hash(index),
        prerequisites: prerequisites(index),
        exits: vec![ProfileExit {
            profile: PROFILE,
            outcome: CapabilityOutcome::EvidenceQualified,
            produced: produced(index),
            consumes: consumes(index),
        }],
    }
}

fn resolution(index: usize, kind: EvidenceKind) -> EvidenceResolution<'static> {
    let refusal = matches!(
        kind,
        EvidenceKind::IntendedMutant | EvidenceKind::OffProfileRefusal
    );
    let off_profile = kind == EvidenceKind::OffProfileRefusal;
    EvidenceResolution {
        task: TASKS[index],
        profile: PROFILE,
        kind,
        artifact_sha256: artifact_hash(index, kind),
        recomputed_sha256: artifact_hash(index, kind),
        bound_task_sha256: task_hash(index),
        producer: CapabilityProducer::all()[index],
        positive_cases: if refusal { 0 } else { 3 },
        refusal_detected: refusal,
        exact_error_code: refusal.then_some(if off_profile {
            "ERR_PROFILE_NOT_ENABLED"
        } else {
            "ERR_INTENDED_MUTANT_REFUSED"
        }),
        exact_error_position: refusal.then_some(17),
        state_before_sha256: refusal.then_some(state_hash(index)),
        state_after_sha256: refusal.then_some(state_hash(index)),
        attempted_profile: off_profile.then_some(OTHER_PROFILE),
    }
}

struct Fixture {
    pins: Vec<TaskPin<'static>>,
    dag: SignedCapabilityDag<'static>,
    resolutions: Vec<EvidenceResolution<'static>>,
}

impl Fixture {
    fn input(&self) -> ProfilePromotionInput<'_> {
        ProfilePromotionInput {
            schema_version: PROFILE_PROMOTION_SCHEMA_VERSION,
            expected_task_graph_sha256: digest(2),
            target: StartupTarget {
                capability: CAPABILITY,
                profile: PROFILE,
                root_tasks: &ROOTS,
            },
            dag: self.dag.clone(),
            task_pins: &self.pins,
            evidence_resolutions: &self.resolutions,
        }
    }
}

fn valid_fixture() -> Fixture {
    let nodes = (0..TASKS.len()).map(node).collect();
    let resolutions = (0..TASKS.len())
        .flat_map(|index| {
            [
                resolution(index, EvidenceKind::Positive),
                resolution(index, EvidenceKind::IntendedMutant),
                resolution(index, EvidenceKind::OffProfileRefusal),
            ]
        })
        .collect();
    Fixture {
        pins: pins(),
        dag: SignedCapabilityDag {
            schema_version: CAPABILITY_DAG_SCHEMA_VERSION,
            dag_sha256: digest(1),
            task_graph_sha256: digest(2),
            signature: CapabilityDagSignature {
                signer_identity: "capability-dag-signer",
                signature_sha256: digest(3),
                signed_dag_sha256: digest(1),
                verified: true,
                binds_dag: true,
                signer_authorized: true,
            },
            contains_unproduced: false,
            contains_off_outcome: false,
            nodes,
        },
        resolutions,
    }
}

fn failure_report(
    result: Result<ProfilePromotionPermit<'_>, ProfilePromotionError>,
) -> ProfilePromotionIncomplete {
    match result {
        Err(ProfilePromotionError::Incomplete(report)) => *report,
        Ok(_) => panic!("profile-promotion mutant unexpectedly passed"),
    }
}

#[test]
fn exact_signed_dag_promotes_evidence_but_never_production_by_completion() {
    let fixture = valid_fixture();
    let input = fixture.input();
    let permit = evaluate_profile_promotion(&input).unwrap();
    assert_eq!(permit.target_capability(), CAPABILITY);
    assert_eq!(permit.target_profile(), PROFILE);
    assert_eq!(permit.dag_sha256(), digest(1));
    assert_eq!(permit.verified_tasks(), TASKS.len());
    assert_eq!(permit.evidence_artifacts(), TASKS.len() * 3);
    assert_eq!(permit.consumed_edges(), TASKS.len() - 1);
    assert_eq!(
        permit.production_enablement(),
        ProductionEnablement::NotGrantedByTaskCompletion
    );
}

#[test]
fn startup_effect_runs_only_after_exact_promotion_verification() {
    let fixture = valid_fixture();
    let input = fixture.input();
    let mut effects = Vec::new();
    let verified = evaluate_before_startup(&input, |permit| {
        effects.push("startup-effect");
        permit.verified_tasks()
    })
    .unwrap();
    assert_eq!(verified, TASKS.len());
    assert_eq!(effects, vec!["startup-effect"]);
}

#[test]
fn wrong_profile_predecessor_is_refused_before_startup_effect() {
    let mut fixture = valid_fixture();
    fixture.dag.nodes[4].exits[0].profile = OTHER_PROFILE;
    let input = fixture.input();
    let mut effects = Vec::new();
    let error = evaluate_before_startup(&input, |_| effects.push("startup-effect")).unwrap_err();
    assert!(effects.is_empty(), "startup effect must not run");
    assert_eq!(error.code(), ERR_PROFILE_PROMOTION_INCOMPLETE);
    let report = match error {
        ProfilePromotionError::Incomplete(report) => *report,
    };
    assert!(report
        .wrong_profile_predecessors
        .iter()
        .any(|issue| issue.detail.contains("task=90.5")));

    let mut fixture = valid_fixture();
    fixture.dag.nodes[1].exits[0].consumes[0].profile = OTHER_PROFILE;
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report.wrong_profile_predecessors.iter().any(|issue| {
        issue.field == "dag.nodes.exits.consumes.profile"
            && issue.position == 0
            && issue.detail.contains("task=90.2")
            && issue.detail.contains("predecessor=90.1")
    }));
    assert!(report
        .missing_consumption_edges
        .iter()
        .any(|issue| issue.detail.contains("predecessor=90.1")));
}

#[test]
fn missing_exit_and_missing_artifact_consumption_are_distinct_refusals() {
    let mut fixture = valid_fixture();
    fixture.dag.nodes[3].exits.clear();
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report
        .missing_predecessors
        .iter()
        .any(|issue| issue.detail.contains("task=90.4")));

    let mut fixture = valid_fixture();
    fixture.dag.nodes[6].exits[0].consumes.clear();
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert_eq!(report.missing_consumption_edges.len(), 1);
    assert_eq!(
        report.missing_consumption_edges[0].field,
        "dag.nodes.exits.consumes"
    );
    assert_eq!(report.missing_consumption_edges[0].position, 0);
    assert!(report.missing_consumption_edges[0]
        .detail
        .contains("predecessor=90.6"));
}

#[test]
fn task_and_evidence_hash_mutants_fail_at_exact_positions() {
    let mut fixture = valid_fixture();
    fixture.dag.nodes[2].task_sha256 = digest(0xfe);
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report
        .task_hash_mismatches
        .iter()
        .any(|issue| { issue.position == 2 && issue.detail.contains("signed-task-hash differs") }));

    let mut fixture = valid_fixture();
    fixture.resolutions[0].recomputed_sha256 = digest(0xfd);
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report.evidence_hash_mismatches.iter().any(|issue| {
        issue.field == "evidence-resolutions.recomputed-sha256" && issue.position == 0
    }));

    let mut fixture = valid_fixture();
    fixture.resolutions[2].bound_task_sha256 = digest(0xfc);
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report.evidence_hash_mismatches.iter().any(|issue| {
        issue.field == "evidence-resolutions.bound-task-sha256" && issue.position == 2
    }));

    let fixture = valid_fixture();
    let mut input = fixture.input();
    input.expected_task_graph_sha256 = digest(0xfe);
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report.task_hash_mismatches.iter().any(|issue| {
        issue.field == "dag.task-graph-sha256"
            && issue.detail.contains("different canonical task graph")
    }));
}

#[test]
fn task_completion_alone_is_not_an_acceptable_outcome_or_production_enablement() {
    let mut fixture = valid_fixture();
    fixture.dag.nodes[7].exits[0].outcome = CapabilityOutcome::TaskComplete;
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert_eq!(report.insufficient_task_outcomes.len(), 1);
    assert_eq!(
        report.insufficient_task_outcomes[0].field,
        "dag.nodes.exits.outcome"
    );
    assert!(report.insufficient_task_outcomes[0]
        .detail
        .contains("outcome=task-complete"));
}

#[test]
fn unsigned_unauthorized_draft_and_off_states_are_refused() {
    let mut fixture = valid_fixture();
    fixture.dag.signature.verified = false;
    fixture.dag.contains_unproduced = true;
    fixture.dag.contains_off_outcome = true;
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert_eq!(report.signature_failures.len(), 1);
    assert!(report
        .dag_shape_failures
        .iter()
        .any(|issue| { issue.detail.contains("UNGENERATED/unproduced") }));
    assert!(report
        .dag_shape_failures
        .iter()
        .any(|issue| issue.detail.contains("off outcomes")));

    let mut fixture = valid_fixture();
    fixture.dag.signature.signer_authorized = false;
    fixture.dag.signature.signed_dag_sha256 = digest(4);
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert_eq!(report.signature_failures.len(), 1);
}

#[test]
fn positive_and_mutant_evidence_polarity_is_exact() {
    let mut fixture = valid_fixture();
    fixture.resolutions[0].positive_cases = 0;
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report
        .invalid_evidence
        .iter()
        .any(|issue| { issue.field == "evidence-resolutions.positive" && issue.position == 0 }));

    let mut fixture = valid_fixture();
    fixture.resolutions[1].exact_error_position = None;
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report.invalid_evidence.iter().any(|issue| {
        issue.field == "evidence-resolutions.intended-mutant" && issue.position == 1
    }));

    let mut fixture = valid_fixture();
    fixture.resolutions[1].state_after_sha256 = Some(digest(0xfb));
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report.invalid_evidence.iter().any(|issue| {
        issue.field == "evidence-resolutions.intended-mutant" && issue.position == 1
    }));
}

#[test]
fn missing_orphan_and_non_prerequisite_evidence_cannot_complete_the_dag() {
    let mut fixture = valid_fixture();
    fixture.resolutions.remove(0);
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report
        .missing_evidence
        .iter()
        .any(|issue| issue.detail.contains("task=90.1")));
    let mut fixture = valid_fixture();
    fixture.resolutions.push(EvidenceResolution {
        profile: OTHER_PROFILE,
        artifact_sha256: digest(0xee),
        recomputed_sha256: digest(0xee),
        ..resolution(0, EvidenceKind::Positive)
    });
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report.unexpected_evidence.iter().any(|issue| {
        issue.field == "evidence-resolutions" && issue.detail.contains("orphan-resolution")
    }));

    let mut fixture = valid_fixture();
    fixture.dag.nodes[1].exits[0]
        .consumes
        .push(EvidenceReference {
            task: TASKS[5],
            profile: PROFILE,
            artifact_sha256: artifact_hash(5, EvidenceKind::Positive),
        });
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report
        .unexpected_consumption_edges
        .iter()
        .any(|issue| issue.detail.contains("non-prerequisite=90.6")));
}

#[test]
fn cyclic_or_incomplete_task_graph_and_missing_producer_fail_closed() {
    let mut fixture = valid_fixture();
    fixture.pins.remove(4);
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report
        .producer_gaps
        .iter()
        .any(|issue| issue.detail.contains("identity-recovery-lifecycle")));
    assert!(report
        .invalid_task_graph
        .iter()
        .any(|issue| issue.detail.contains("missing-prerequisite-pin=90.5")));

    let mut fixture = valid_fixture();
    fixture.pins[0].prerequisites = Box::leak(vec![TASKS[1]].into_boxed_slice());
    fixture.dag.nodes[0].prerequisites = fixture.pins[0].prerequisites;
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report
        .invalid_task_graph
        .iter()
        .any(|issue| issue.detail.contains("cyclic")));
}

#[test]
fn off_profile_refusal_evidence_is_required_and_exact() {
    let mut fixture = valid_fixture();
    fixture.dag.nodes[0].exits[0]
        .produced
        .retain(|claim| claim.kind != EvidenceKind::OffProfileRefusal);
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report
        .missing_off_profile_refusals
        .iter()
        .any(|issue| issue.detail.contains("task=90.1")));

    let mut fixture = valid_fixture();
    fixture.resolutions[2].attempted_profile = Some(PROFILE);
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report.invalid_evidence.iter().any(|issue| {
        issue.field == "evidence-resolutions.off-profile-refusal" && issue.position == 2
    }));
}

#[test]
fn off_outcomes_in_signed_dag_fail_even_when_the_summary_flag_is_omitted() {
    let mut fixture = valid_fixture();
    fixture.dag.nodes[1].exits[0].outcome = CapabilityOutcome::Off;
    fixture.dag.contains_off_outcome = false;
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report.dag_shape_failures.iter().any(|issue| {
        issue.field == "dag.nodes.exits.outcome"
            && issue.detail.contains("still has an off outcome")
    }));
    assert!(report
        .insufficient_task_outcomes
        .iter()
        .any(|issue| issue.detail.contains("outcome=off")));
}

#[test]
fn wrong_schema_versions_are_refused() {
    let mut fixture = valid_fixture();
    fixture.dag.schema_version = "m4-signed-capability-dag/v0";
    let mut input = fixture.input();
    input.schema_version = "m4-profile-promotion/v0";
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report.wrong_schema_version);
}
