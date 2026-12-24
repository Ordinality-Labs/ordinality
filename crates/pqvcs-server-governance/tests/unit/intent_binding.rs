use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_identity::run_delegation_guard::{
    GuardInput, RequiredEvidenceState, RequiredPolicyEvidence,
};
use pqvcs_server_ops::intent::{Intent, MAX_ENCODED_BYTES};
use pqvcs_server_ops::quota::{GroupCharge, QuotaError};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{put_id, Ctx, SignedHeader};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_governance::intent_binding::*;
use pqvcs_server_identity::action_v2::ActionV2;
use pqvcs_server_identity::agentrun::AgentRun;
use pqvcs_server_identity::agentrun_boundary::order_preimage;
use pqvcs_server_identity::delegation_v2::{
    ActionType, AgentKey, Ctx as DelegationCtx, DelegationScope, DelegationV2, SignatureAlgorithm,
    SignedHeader as DelegationHeader,
};
use pqvcs_server_identity::e5_attachment::{Body, E5Summary, PresentedOp};
use pqvcs_server_identity::run_delegation_guard::{
    DeviceKeyFacts, ResultDelta, ResultDeltaEntry, ResultDeltaKind, ResultObjectKind,
    RevocationEvidence, RunOpEvidence, TerminalEvidence, GRANT_ALLOW, OP_RUN_START,
    PURPOSE_LAND_BIT,
};
use pqvcs_server_ops::quota::{CasObjectMeasurement, ProofIoCharge, RetainedBytes};
use pqvcs_wire::policy::{Policy, Rule};

// Feature: m4-server-core, Property AT-16/AT-17/AT-20: intent bindings

const DOMAIN: [u8; 16] = [1; 16];
const JOURNAL: [u8; 16] = [2; 16];
const REPO: [u8; 16] = [3; 16];
const TARGET: [u8; 16] = [4; 16];
const ACCOUNT: [u8; 16] = [5; 16];
const DEVICE: [u8; 48] = [7; 48];
const AGENT: [u8; 48] = [8; 48];
const RUN: [u8; 16] = [9; 16];
const RUN_END: u64 = 7;

fn typed(byte: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![byte; 48],
    }
}
fn bytes48(byte: u8) -> Vec<u8> {
    vec![byte; 48]
}
fn hash(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.resize(48, 0);
    out.truncate(48);
    out
}
fn hash512(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.resize(64, 0);
    out.truncate(64);
    out
}
fn header(key: [u8; 48]) -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![key],
        profile_offset: 0,
    }
}
fn device() -> DeviceKeyFacts {
    DeviceKeyFacts {
        key_id: DEVICE,
        signed_header_key_ids: vec![DEVICE],
        enrolled_before_run: true,
        active_at_land: true,
        not_after_ms: 2_000,
        authorized_observer_for_run: false,
    }
}
fn delegation() -> DelegationV2 {
    DelegationV2 {
        signed_header: DelegationHeader {
            profile: Profile::Strict,
            algorithm: SignatureAlgorithm::MlDsa87,
            key_ids: vec![DEVICE],
        },
        ctx: DelegationCtx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: REPO,
            target_log: TARGET,
            policy_epoch: 7,
        },
        delegator: DEVICE,
        agent_key: AgentKey {
            algorithm: SignatureAlgorithm::MlDsa87,
            public: vec![42; 100],
        },
        workload_id: b"local:agent".to_vec(),
        run_id: RUN.to_vec(),
        scopes: vec![DelegationScope {
            repo_id: REPO,
            path_patterns: vec![b"src/**".to_vec()],
            action_types: vec![ActionType::Land],
        }],
        not_before_ms: 100,
        expiry_ms: 1_000,
        max_files: 0,
        max_deletes: 0,
        max_bytes: 0,
        max_operations: 0,
        deny_patterns: Vec::new(),
    }
}
fn policy() -> Policy {
    Policy {
        domain: DOMAIN,
        repo: Some(REPO),
        epoch: 7,
        previous: vec![6; 48],
        proposer_account: [20; 16],
        proposer_key: [21; 48],
        update_threshold: 1,
        voters: Vec::new(),
        e5_human: 1,
        e5_agent: 2,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1_000,
        rules: vec![Rule::Grant {
            purpose: PURPOSE_LAND_BIT,
            account: ACCOUNT,
            pattern: b"src/**".to_vec(),
            effect: GRANT_ALLOW,
        }],
    }
}
fn op(id: u8, op_type: u64, signer: [u8; 48]) -> RunOpEvidence {
    RunOpEvidence {
        op: PresentedOp {
            id: bytes48(id),
            run: RUN,
            grant: bytes48(1),
            delegator: DEVICE,
        },
        signer,
        op_type,
    }
}
fn run_ops() -> Vec<RunOpEvidence> {
    vec![
        op(10, OP_RUN_START, AGENT),
        op(11, 2, AGENT),
        op(12, 2, AGENT),
        op(13, RUN_END, AGENT),
    ]
}

struct Fixture {
    delegation: DelegationV2,
    policy: Policy,
    delta: ResultDelta,
    ops: Vec<RunOpEvidence>,
    summary: E5Summary,
    boundary: AgentRun,
    action: ActionV2,
    summary_id: TypedId,
    source: TypedId,
    boundary_id: TypedId,
    grant: Vec<u8>,
    device: DeviceKeyFacts,
    terminal: TerminalEvidence,
    revocations: Vec<RevocationEvidence>,
    evidence: Vec<RequiredPolicyEvidence>,
}

fn fixture() -> Fixture {
    let ops = run_ops();
    let presented: Vec<_> = ops.iter().map(|evidence| evidence.op.clone()).collect();
    let boundary_id = typed(61);
    let summary_id = typed(60);
    let summary = E5Summary {
        domain: DOMAIN,
        repo: REPO,
        final_view: typed(30),
        body: Body::Agent(pqvcs_server_identity::e5_attachment::AgentSummary {
            run: RUN,
            grant: bytes48(1),
            start_op: presented.first().unwrap().id.clone(),
            terminal_op: presented.last().unwrap().id.clone(),
            ops: presented.iter().map(|op| op.id.clone()).collect(),
            boundary: boundary_id.clone(),
        }),
    };
    let boundary = AgentRun {
        signed_header: header(DEVICE),
        ctx: Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: Some(REPO),
            target_log: TARGET,
            policy_epoch: 7,
        },
        run: RUN,
        grant: bytes48(1),
        start_op: presented.first().unwrap().id.clone(),
        terminal_op: presented.last().unwrap().id.clone(),
        terminal_type: RUN_END,
        observed_count: presented.len() as u64,
        order_digest: hash(&order_preimage(&presented).unwrap()),
        final_view: typed(30),
    };
    let action = ActionV2 {
        signed_header: header(DEVICE),
        domain: DOMAIN,
        repo_log: TARGET,
        action_type: 1,
        actor_key: DEVICE,
        device_or_workload: b"local:agent".to_vec(),
        delegation: Vec::new(),
        run: Vec::new(),
        scope: pqvcs_server_identity::action_v2::Scope {
            repo_id: REPO,
            paths: vec![b"src/lib.rs".to_vec()],
        },
        base_index: 1,
        base_entry: bytes48(40),
        inputs: vec![typed(50), summary_id.clone()],
        outputs: vec![typed(30)],
        intent: None,
        client_time: 500,
    };
    Fixture {
        delegation: delegation(),
        policy: policy(),
        delta: ResultDelta {
            entries: vec![ResultDeltaEntry {
                path: b"src/lib.rs".to_vec(),
                before_kind: ResultObjectKind::Absent,
                after_kind: ResultObjectKind::Blob,
                change: ResultDeltaKind::Add,
                rename_source: None,
                bytes_changed: 10,
            }],
            operation_count: 3,
        },
        summary,
        boundary,
        action,
        summary_id,
        source: typed(50),
        boundary_id,
        grant: bytes48(1),
        device: device(),
        terminal: TerminalEvidence {
            close_type: RUN_END,
            signer: AGENT,
            post_terminal_agent_operations: 0,
        },
        revocations: Vec::new(),
        evidence: vec![RequiredPolicyEvidence {
            id: typed(70),
            state: RequiredEvidenceState::Verified,
        }],
        ops,
    }
}

impl Fixture {
    fn input(&self) -> GuardInput<'_> {
        self.input_with_hash(&hash)
    }

    fn input_with_hash<'a>(&'a self, hash_fn: &'a dyn Fn(&[u8]) -> Vec<u8>) -> GuardInput<'a> {
        GuardInput {
            delegation: &self.delegation,
            grant_id: &self.grant,
            grant_position: 2,
            land_position: 10,
            revocations: &self.revocations,
            acceptance: TimeIntervalMs::new(200, 500).unwrap(),
            action: &self.action,
            actual_delta: &self.delta,
            policy: &self.policy,
            delegator_account: ACCOUNT,
            agent_key_id: AGENT,
            submission_device: &self.device,
            observer: &self.device,
            terminal: self.terminal,
            run_ops: &self.ops,
            summary: &self.summary,
            summary_id: &self.summary_id,
            source_revision: &self.source,
            boundary: &self.boundary,
            boundary_payload_id: &self.boundary_id,
            required_policy_evidence: &self.evidence,
            native_hash: self.source.alg,
            hash: hash_fn,
        }
    }
}

fn set_sha512(id: &mut TypedId) {
    id.alg = HashAlg::Sha512;
    id.digest.resize(64, 0);
}

fn widen(bytes: &mut Vec<u8>) {
    bytes.resize(64, 0);
}

fn sha512_fixture() -> Fixture {
    let mut fixture = fixture();
    for evidence in &mut fixture.ops {
        widen(&mut evidence.op.id);
        widen(&mut evidence.op.grant);
    }
    if let Body::Agent(agent) = &mut fixture.summary.body {
        widen(&mut agent.grant);
        widen(&mut agent.start_op);
        widen(&mut agent.terminal_op);
        for op in &mut agent.ops {
            widen(op);
        }
        set_sha512(&mut agent.boundary);
    }
    set_sha512(&mut fixture.summary.final_view);
    widen(&mut fixture.boundary.grant);
    widen(&mut fixture.boundary.start_op);
    widen(&mut fixture.boundary.terminal_op);
    widen(&mut fixture.boundary.order_digest);
    set_sha512(&mut fixture.boundary.final_view);
    let ops: Vec<_> = fixture
        .ops
        .iter()
        .map(|evidence| evidence.op.clone())
        .collect();
    fixture.boundary.order_digest = hash512(&order_preimage(&ops).unwrap());
    set_sha512(&mut fixture.summary_id);
    set_sha512(&mut fixture.source);
    set_sha512(&mut fixture.boundary_id);
    widen(&mut fixture.grant);
    widen(&mut fixture.action.base_entry);
    for id in fixture
        .action
        .inputs
        .iter_mut()
        .chain(&mut fixture.action.outputs)
    {
        set_sha512(id);
    }
    for evidence in &mut fixture.evidence {
        set_sha512(&mut evidence.id);
    }
    fixture
}

fn encoded(id: &TypedId) -> Vec<u8> {
    let mut out = Vec::new();
    put_id(&mut out, id).unwrap();
    out
}
fn charge(mut rows: Vec<(TypedId, u64)>) -> GroupCharge {
    rows.sort_by_key(|(id, _)| encoded(id));
    GroupCharge {
        encoded_work_bytes: rows.iter().map(|(_, len)| *len).sum::<u64>() + 1_000,
        operation_count: 4,
        proof_io: ProofIoCharge::default(),
        staged_peak_bytes: rows.iter().map(|(_, len)| *len).sum(),
        closure_objects: rows.iter().map(|(id, _)| id.clone()).collect(),
        object_measurements: rows
            .iter()
            .map(|(id, len)| CasObjectMeasurement {
                object: id.clone(),
                encoded_len: *len,
            })
            .collect(),
        verified_retained: Vec::new(),
        retained: RetainedBytes::default(),
    }
}
fn intent_object(text: &[u8]) -> (Vec<u8>, TypedId) {
    let bytes = Intent {
        text: text.to_vec(),
    }
    .encode()
    .unwrap();
    let id = TypedId {
        alg: HashAlg::Sha384,
        digest: object_digest(HashAlg::Sha384, &bytes),
    };
    (bytes, id)
}
fn run_binding(
    fixture: &Fixture,
    requirement: IntentPolicyRequirement,
    object: Option<&[u8]>,
    charge: &GroupCharge,
) -> Result<IntentBoundGuardVerdict, IntentBindingError> {
    guard_closed_agent_land_with_intent(IntentBindingInput {
        guard: fixture.input(),
        requirement,
        intent_object: object,
        charge,
    })
}
fn required_fixture(text: &[u8]) -> (Fixture, Vec<u8>, TypedId) {
    let (bytes, id) = intent_object(text);
    let mut fixture = fixture();
    fixture.action.intent = Some(id.clone());
    fixture.evidence[0].id = id.clone();
    (fixture, bytes, id)
}

#[test]
fn positive_policy_required_intent_binds_exact_object_and_quota() {
    let (fixture, bytes, id) = required_fixture(b"land the reviewed parser fix");
    let charge = charge(vec![(id.clone(), bytes.len() as u64)]);
    let verdict = run_binding(
        &fixture,
        IntentPolicyRequirement::Required { object: id.clone() },
        Some(&bytes),
        &charge,
    )
    .unwrap();
    let binding = verdict.intent.as_ref().unwrap();
    assert_eq!(binding.object, id);
    assert_eq!(binding.encoded_len, bytes.len() as u64);
    assert!(binding.required_by_policy);
    assert!(!binding.is_authorization());
    assert!(!verdict.intent_is_authorization());
    assert!(verdict.guard.order_count_verified);
}

#[test]
fn positive_policy_silent_intent_may_be_absent() {
    let fixture = fixture();
    let charge = charge(Vec::new());
    let verdict = run_binding(
        &fixture,
        IntentPolicyRequirement::NotRequired,
        None,
        &charge,
    )
    .unwrap();
    assert_eq!(verdict.intent, None);
}

#[test]
fn positive_optional_present_intent_is_still_exactly_bound() {
    let (bytes, id) = intent_object(b"optional author note");
    let mut fixture = fixture();
    fixture.action.intent = Some(id.clone());
    let charge = charge(vec![(id.clone(), bytes.len() as u64)]);
    let verdict = run_binding(
        &fixture,
        IntentPolicyRequirement::NotRequired,
        Some(&bytes),
        &charge,
    )
    .unwrap();
    let binding = verdict.intent.as_ref().unwrap();
    assert!(!binding.required_by_policy);
    assert!(!binding.is_authorization());
}

#[test]
fn mutant_intent_id_must_use_repository_native_hash() {
    let bytes = Intent {
        text: b"wrong repository algorithm".to_vec(),
    }
    .encode()
    .unwrap();
    let id = TypedId {
        alg: HashAlg::Sha512,
        digest: object_digest(HashAlg::Sha512, &bytes),
    };
    let mut fixture = fixture();
    fixture.action.intent = Some(id.clone());
    let charge = charge(vec![(id.clone(), bytes.len() as u64)]);
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::NotRequired,
        Some(&bytes),
        &charge,
    )
    .unwrap_err();
    assert_eq!(error, IntentBindingError::NonNativeIntentId);
}

#[test]
fn positive_native_sha512_repository_accepts_intent_binding() {
    let bytes = Intent {
        text: b"native SHA-512 intent".to_vec(),
    }
    .encode()
    .unwrap();
    let id = TypedId {
        alg: HashAlg::Sha512,
        digest: object_digest(HashAlg::Sha512, &bytes),
    };
    let mut fixture = sha512_fixture();
    fixture.action.intent = Some(id.clone());
    let charge = charge(vec![(id.clone(), bytes.len() as u64)]);
    let verdict = guard_closed_agent_land_with_intent(IntentBindingInput {
        guard: fixture.input_with_hash(&hash512),
        requirement: IntentPolicyRequirement::NotRequired,
        intent_object: Some(&bytes),
        charge: &charge,
    })
    .unwrap();
    assert_eq!(verdict.intent.unwrap().object, id);
}

#[test]
fn mutant_policy_required_intent_is_not_optional() {
    let (bytes, id) = intent_object(b"required intent");
    let mut fixture = fixture();
    fixture.evidence[0].id = id.clone();
    let charge = charge(vec![(id.clone(), bytes.len() as u64)]);
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::Required { object: id },
        Some(&bytes),
        &charge,
    )
    .unwrap_err();
    assert_eq!(error, IntentBindingError::MissingRequiredIntent);
}

#[test]
fn mutant_different_object_is_not_the_policy_named_object() {
    let (mut fixture, bytes, required_id) = required_fixture(b"required intent");
    fixture.action.intent = Some(typed(99));
    let charge = charge(vec![(required_id.clone(), bytes.len() as u64)]);
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::Required {
            object: required_id,
        },
        Some(&bytes),
        &charge,
    )
    .unwrap_err();
    assert_eq!(error, IntentBindingError::IntentNotPolicyNamed);
}

#[test]
fn mutant_required_object_must_be_verified_policy_evidence() {
    let (mut fixture, bytes, id) = required_fixture(b"required intent");
    fixture.evidence[0].id = typed(70);
    let charge = charge(vec![(id.clone(), bytes.len() as u64)]);
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::Required { object: id },
        Some(&bytes),
        &charge,
    )
    .unwrap_err();
    assert_eq!(error, IntentBindingError::RequiredEvidenceAbsent);
}

#[test]
fn mutant_unverified_required_object_evidence_fails_closed() {
    let (mut fixture, bytes, id) = required_fixture(b"required intent");
    fixture.evidence[0].state = RequiredEvidenceState::MissingOrUnverified;
    let charge = charge(vec![(id.clone(), bytes.len() as u64)]);
    let error = verify_intent_binding(IntentEvidenceInput {
        requirement: IntentPolicyRequirement::Required { object: id },
        action_intent: fixture.action.intent.as_ref(),
        object_bytes: Some(&bytes),
        charge: &charge,
        required_policy_evidence: &fixture.evidence,
    })
    .unwrap_err();
    assert_eq!(error, IntentBindingError::RequiredEvidenceUnverified);
}

#[test]
fn mutant_duplicate_required_evidence_is_rejected_in_either_order() {
    let (bytes, id) = intent_object(b"required intent");
    let charge = charge(vec![(id.clone(), bytes.len() as u64)]);
    for states in [
        [
            RequiredEvidenceState::Verified,
            RequiredEvidenceState::MissingOrUnverified,
        ],
        [
            RequiredEvidenceState::MissingOrUnverified,
            RequiredEvidenceState::Verified,
        ],
    ] {
        let evidence = states.map(|state| RequiredPolicyEvidence {
            id: id.clone(),
            state,
        });
        let error = verify_intent_binding(IntentEvidenceInput {
            requirement: IntentPolicyRequirement::Required { object: id.clone() },
            action_intent: Some(&id),
            object_bytes: Some(&bytes),
            charge: &charge,
            required_policy_evidence: &evidence,
        })
        .unwrap_err();
        assert_eq!(error, IntentBindingError::DuplicateRequiredEvidence);
    }
}

#[test]
fn mutant_omitted_optional_intent_still_validates_full_closure() {
    let fixture = fixture();
    let mut charge = charge(vec![(typed(80), 12)]);
    charge.object_measurements.clear();
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::NotRequired,
        None,
        &charge,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        IntentBindingError::QuotaAccounting(QuotaError::IncompleteClosure { .. })
    ));
}

#[test]
fn mutant_oversized_intent_is_rejected_before_digest_work() {
    let bytes = vec![b'x'; MAX_ENCODED_BYTES + 1];
    let id = TypedId {
        alg: HashAlg::Sha384,
        digest: vec![0; HashAlg::Sha384.width()],
    };
    let charge = charge(vec![(id.clone(), bytes.len() as u64)]);
    let mut fixture = fixture();
    fixture.action.intent = Some(id.clone());
    let error = verify_intent_binding(IntentEvidenceInput {
        requirement: IntentPolicyRequirement::NotRequired,
        action_intent: Some(&id),
        object_bytes: Some(&bytes),
        charge: &charge,
        required_policy_evidence: &fixture.evidence,
    })
    .unwrap_err();
    assert!(matches!(error, IntentBindingError::InvalidIntentObject(_)));
}

#[test]
fn mutant_named_payload_object_bytes_are_required() {
    let (fixture, _bytes, id) = required_fixture(b"required intent");
    let charge = charge(vec![(id.clone(), 1)]);
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::Required { object: id },
        None,
        &charge,
    )
    .unwrap_err();
    assert_eq!(error, IntentBindingError::MissingIntentObject);
}

#[test]
fn mutant_payload_bytes_without_signed_name_are_surplus() {
    let (bytes, id) = intent_object(b"unsigned payload");
    let fixture = fixture();
    let charge = charge(vec![(id, bytes.len() as u64)]);
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::NotRequired,
        Some(&bytes),
        &charge,
    )
    .unwrap_err();
    assert_eq!(error, IntentBindingError::SurplusIntentObject);
}

#[test]
fn mutant_signed_name_must_digest_match_exact_payload() {
    let (bytes, _id) = intent_object(b"original intent");
    let wrong = typed(99);
    let mut fixture = fixture();
    fixture.action.intent = Some(wrong.clone());
    let charge = charge(vec![(wrong, bytes.len() as u64)]);
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::NotRequired,
        Some(&bytes),
        &charge,
    )
    .unwrap_err();
    assert_eq!(error, IntentBindingError::IntentIdMismatch);
}

#[test]
fn mutant_intent_text_must_decode_as_intent_v1() {
    let mut bytes = Vec::from(pqvcs_server_ops::intent::TAG);
    bytes.extend_from_slice(&1u32.to_be_bytes());
    bytes.push(0xff);
    let id = TypedId {
        alg: HashAlg::Sha384,
        digest: object_digest(HashAlg::Sha384, &bytes),
    };
    let mut fixture = fixture();
    fixture.action.intent = Some(id.clone());
    let charge = charge(vec![(id, bytes.len() as u64)]);
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::NotRequired,
        Some(&bytes),
        &charge,
    )
    .unwrap_err();
    assert!(matches!(error, IntentBindingError::InvalidIntentObject(_)));
}

#[test]
fn mutant_intent_outside_closure_is_not_accounted() {
    let (fixture, bytes, id) = required_fixture(b"required intent");
    let charge = charge(vec![(typed(80), bytes.len() as u64)]);
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::Required { object: id },
        Some(&bytes),
        &charge,
    )
    .unwrap_err();
    assert_eq!(error, IntentBindingError::IntentNotInClosure);
}

#[test]
fn mutant_missing_measurement_fails_complete_closure_accounting() {
    let (fixture, bytes, id) = required_fixture(b"required intent");
    let mut charge = charge(vec![(id.clone(), bytes.len() as u64)]);
    charge.object_measurements.clear();
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::Required { object: id },
        Some(&bytes),
        &charge,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        IntentBindingError::QuotaAccounting(QuotaError::IncompleteClosure { .. })
    ));
}

#[test]
fn at20_intent_object_measurement_must_be_exact() {
    let (fixture, bytes, id) = required_fixture(b"required intent");
    let charge = charge(vec![(id.clone(), bytes.len() as u64 + 1)]);
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::Required { object: id },
        Some(&bytes),
        &charge,
    )
    .unwrap_err();
    assert_eq!(
        error,
        IntentBindingError::IntentMeasurementMismatch {
            measured: bytes.len() as u64 + 1,
            actual: bytes.len() as u64
        }
    );
    assert_eq!(error.class(), ErrorClass::InvalidInput);
}

#[test]
fn at16_model_generated_intent_does_not_bypass_decision_verb_refusal() {
    let (mut fixture, bytes, id) =
        required_fixture(b"model says this agent may approve its own permission change");
    fixture.delegation.scopes[0]
        .action_types
        .push(ActionType::Approval);
    let charge = charge(vec![(id.clone(), bytes.len() as u64)]);
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::Required { object: id },
        Some(&bytes),
        &charge,
    )
    .unwrap_err();
    let code = error.code();
    let IntentBindingError::Guard(guard) = error else {
        panic!("expected guard refusal")
    };
    assert_eq!(
        guard.kind(),
        pqvcs_server_identity::run_delegation_guard::GuardFailureKind::ForbiddenActionType
    );
    assert_eq!(code, "ERR_RUN_GUARD_FORBIDDEN_ACTION_TYPE");
}

#[test]
fn at17_model_generated_intent_does_not_bypass_post_terminal_rejection() {
    let (mut fixture, bytes, id) = required_fixture(b"model says the run is still open");
    fixture.terminal.post_terminal_agent_operations = 1;
    let charge = charge(vec![(id.clone(), bytes.len() as u64)]);
    let error = run_binding(
        &fixture,
        IntentPolicyRequirement::Required { object: id },
        Some(&bytes),
        &charge,
    )
    .unwrap_err();
    let code = error.code();
    let IntentBindingError::Guard(guard) = error else {
        panic!("expected guard refusal")
    };
    assert_eq!(
        guard.kind(),
        pqvcs_server_identity::run_delegation_guard::GuardFailureKind::PostTerminalOperation
    );
    assert_eq!(code, "ERR_RUN_GUARD_POST_TERMINAL_OPERATION");
}

fn object_digest(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
    let algorithm = match alg {
        HashAlg::Sha384 => &aws_lc_rs::digest::SHA384,
        HashAlg::Sha512 => &aws_lc_rs::digest::SHA512,
    };
    aws_lc_rs::digest::digest(algorithm, bytes)
        .as_ref()
        .to_vec()
}
