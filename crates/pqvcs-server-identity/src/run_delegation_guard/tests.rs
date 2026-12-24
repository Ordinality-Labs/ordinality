use super::*;
use crate::agentrun_boundary::order_preimage;
use crate::delegation_v2::{
    AgentKey, Ctx as DelegationCtx, DelegationScope, SignatureAlgorithm,
    SignedHeader as DelegationHeader,
};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, SignedHeader};

// Feature: m4-server-core, Property AT-16/AT-17/AT-C19: closed-run agent land guard

const DOMAIN: [u8; 16] = [1; 16];
const JOURNAL: [u8; 16] = [2; 16];
const REPO: [u8; 16] = [3; 16];
const TARGET: [u8; 16] = [4; 16];
const ACCOUNT: [u8; 16] = [5; 16];
const DEVICE: [u8; 48] = [7; 48];
const AGENT: [u8; 48] = [8; 48];
const RUN: [u8; 16] = [9; 16];

fn bytes(byte: u8) -> Vec<u8> {
    vec![byte; 48]
}

fn hash(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.resize(48, 0);
    out.truncate(48);
    out
}

fn rec_header(key: [u8; 48]) -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![key],
        profile_offset: 0,
    }
}

fn delegation_header() -> crate::delegation_v2::SignedHeader {
    DelegationHeader {
        profile: Profile::Strict,
        algorithm: SignatureAlgorithm::MlDsa87,
        key_ids: vec![DEVICE],
    }
}

fn device_facts() -> DeviceKeyFacts {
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
        signed_header: delegation_header(),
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

fn delta_entry(path: &[u8]) -> ResultDeltaEntry {
    ResultDeltaEntry {
        path: path.to_vec(),
        before_kind: ResultObjectKind::Absent,
        after_kind: ResultObjectKind::Blob,
        change: ResultDeltaKind::Add,
        rename_source: None,
        bytes_changed: 10,
    }
}

fn delta() -> ResultDelta {
    ResultDelta {
        entries: vec![delta_entry(b"src/lib.rs")],
        operation_count: 3,
    }
}

fn op(id: u8, op_type: u64, signer: [u8; 48]) -> RunOpEvidence {
    RunOpEvidence {
        op: PresentedOp {
            id: bytes(id),
            run: RUN,
            grant: bytes(1),
            delegator: DEVICE,
        },
        signer,
        op_type,
    }
}

fn ops() -> Vec<RunOpEvidence> {
    vec![
        op(10, OP_RUN_START, AGENT),
        op(11, 2, AGENT),
        op(12, 2, AGENT),
        op(13, TERMINAL_RUN_END, AGENT),
    ]
}

fn presented_ops(ops: &[RunOpEvidence]) -> Vec<PresentedOp> {
    ops.iter().map(|evidence| evidence.op.clone()).collect()
}

fn summary(ops: &[RunOpEvidence], boundary_id: TypedId) -> E5Summary {
    let presented = presented_ops(ops);
    E5Summary {
        domain: DOMAIN,
        repo: REPO,
        final_view: TypedId::sha384_filled(30),
        body: Body::Agent(crate::e5_attachment::AgentSummary {
            run: RUN,
            grant: bytes(1),
            start_op: presented.first().unwrap().id.clone(),
            terminal_op: presented.last().unwrap().id.clone(),
            ops: presented.iter().map(|op| op.id.clone()).collect(),
            boundary: boundary_id,
        }),
    }
}

fn boundary(ops: &[RunOpEvidence]) -> AgentRun {
    let presented = presented_ops(ops);
    let preimage = order_preimage(&presented).unwrap();
    AgentRun {
        signed_header: rec_header(DEVICE),
        ctx: Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: Some(REPO),
            target_log: TARGET,
            policy_epoch: 7,
        },
        run: RUN,
        grant: bytes(1),
        start_op: presented.first().unwrap().id.clone(),
        terminal_op: presented.last().unwrap().id.clone(),
        terminal_type: TERMINAL_RUN_END,
        observed_count: presented.len() as u64,
        order_digest: hash(&preimage),
        final_view: TypedId::sha384_filled(30),
    }
}

fn action(summary_id: TypedId) -> ActionV2 {
    ActionV2 {
        signed_header: rec_header(DEVICE),
        domain: DOMAIN,
        repo_log: TARGET,
        action_type: 1,
        actor_key: DEVICE,
        device_or_workload: b"local:agent".to_vec(),
        delegation: Vec::new(),
        run: Vec::new(),
        scope: crate::action_v2::Scope {
            repo_id: REPO,
            paths: vec![b"src/lib.rs".to_vec()],
        },
        base_index: 1,
        base_entry: bytes(40),
        inputs: vec![TypedId::sha384_filled(50), summary_id],
        outputs: vec![TypedId::sha384_filled(30)],
        intent: None,
        client_time: 500,
    }
}

fn revocation_record() -> DelegationRevocation {
    DelegationRevocation {
        ctx: crate::delegation_revocation::Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: REPO,
            target_log: TARGET,
            policy_epoch: 7,
        },
        grant: crate::delegation_revocation::PayloadId {
            algorithm: crate::delegation_revocation::HashAlgorithm::Sha384,
            digest: bytes(1),
        },
        reason: crate::delegation_revocation::RevocationReason::Withdraw,
    }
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
    observer: DeviceKeyFacts,
    terminal: TerminalEvidence,
    revocations: Vec<RevocationEvidence>,
    evidence: Vec<RequiredPolicyEvidence>,
}

fn fixture() -> Fixture {
    let ops = ops();
    let boundary_id = TypedId::sha384_filled(61);
    let summary_id = TypedId::sha384_filled(60);
    let source = TypedId::sha384_filled(50);
    Fixture {
        delegation: delegation(),
        policy: policy(),
        delta: delta(),
        summary: summary(&ops, boundary_id.clone()),
        boundary: boundary(&ops),
        action: action(summary_id.clone()),
        summary_id,
        source,
        boundary_id,
        grant: bytes(1),
        device: device_facts(),
        observer: device_facts(),
        terminal: TerminalEvidence {
            close_type: TERMINAL_RUN_END,
            signer: AGENT,
            post_terminal_agent_operations: 0,
        },
        revocations: Vec::new(),
        evidence: vec![RequiredPolicyEvidence {
            id: TypedId::sha384_filled(70),
            state: RequiredEvidenceState::Verified,
        }],
        ops,
    }
}

impl Fixture {
    fn input(&self) -> GuardInput<'_> {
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
            observer: &self.observer,
            terminal: self.terminal,
            run_ops: &self.ops,
            summary: &self.summary,
            summary_id: &self.summary_id,
            source_revision: &self.source,
            boundary: &self.boundary,
            boundary_payload_id: &self.boundary_id,
            required_policy_evidence: &self.evidence,
            native_hash: HashAlg::Sha384,
            hash: &hash,
        }
    }

    fn failure(&self) -> GuardFailure {
        guard_closed_agent_land(self.input()).unwrap_err()
    }
}

fn reduced_fixture() -> Fixture {
    let mut fixture = fixture();
    fixture.policy.e5_agent = 3;
    let Body::Agent(agent) = fixture.summary.body.clone() else {
        panic!();
    };
    fixture.summary.body = Body::Reduced(crate::e5_attachment::AgentSummary {
        ops: Vec::new(),
        ..agent
    });
    fixture.ops.clear();
    fixture
}

#[test]
fn positive_full_closed_run_land() {
    let fixture = fixture();
    let verdict = guard_closed_agent_land(fixture.input()).unwrap();
    assert!(verdict.order_count_verified);
    assert_eq!(verdict.policy_level, 2);
    assert!(verdict.content_available);
    assert!(!verdict.independent_human());
    assert_eq!(verdict.observation(), "MatchesDeviceBoundary");
    assert!(!verdict.consumption_key_preimage.is_empty());
}

#[test]
fn positive_reduced_level_does_not_claim_order_count() {
    let fixture = reduced_fixture();
    let verdict = guard_closed_agent_land(fixture.input()).unwrap();
    assert!(!verdict.order_count_verified);
    assert_eq!(verdict.policy_level, 3);
    assert_eq!(verdict.observation(), "MatchesDeviceBoundary");
}

#[test]
fn mutant_human_summary_cannot_attest_agent_run() {
    let mut fixture = fixture();
    fixture.summary.body = Body::Human { op_head: bytes(10) };
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::ObservationLevelMismatch
    );
}

#[test]
fn mutant_revoked_grant_fails() {
    let mut fixture = fixture();
    let revocation = revocation_record();
    fixture.revocations = vec![RevocationEvidence {
        record: revocation,
        position: 3,
    }];
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationRevoked);
    assert_eq!(error.position(), 0);
}

#[test]
fn unrelated_or_wrong_context_revocation_does_not_revoke() {
    let mut fixture = fixture();
    let mut unrelated = revocation_record();
    unrelated.grant.digest = bytes(2);
    let mut wrong_context = revocation_record();
    wrong_context.ctx.repo = [99; 16];
    fixture.revocations = vec![
        RevocationEvidence {
            record: unrelated,
            position: 3,
        },
        RevocationEvidence {
            record: wrong_context,
            position: 4,
        },
    ];
    assert!(guard_closed_agent_land(fixture.input()).is_ok());
}

#[test]
fn mutant_late_grant_order_fails() {
    let fixture = fixture();
    let mut input = fixture.input();
    input.grant_position = 10;
    let error = guard_closed_agent_land(input).unwrap_err();
    assert_eq!(error.kind(), GuardFailureKind::DelegationNotOrdered);
}

#[test]
fn mutant_outside_window_fails() {
    let fixture = fixture();
    let mut input = fixture.input();
    input.acceptance = TimeIntervalMs::new(1_000, 1_000).unwrap();
    let error = guard_closed_agent_land(input).unwrap_err();
    assert_eq!(error.kind(), GuardFailureKind::DelegationWindow);
}

#[test]
fn mutant_decision_verb_fails_at_exact_position() {
    let mut fixture = fixture();
    fixture.delegation.scopes[0]
        .action_types
        .push(ActionType::Approval);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::ForbiddenActionType);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_wrong_run_fails_scope() {
    let mut fixture = fixture();
    fixture.delegation.run_id = [10; 16].to_vec();
    assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
}

#[test]
fn mutant_wrong_workload_fails_scope() {
    let mut fixture = fixture();
    fixture.action.device_or_workload = b"attempt:0123456789abcdef0123456789abcdef".to_vec();
    assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
}

#[test]
fn mutant_out_of_scope_actual_delta_path_fails() {
    let mut fixture = fixture();
    fixture.delta.entries[0].path = b"docs/lib.rs".to_vec();
    fixture.action.scope.paths = vec![b"docs/lib.rs".to_vec()];
    assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
}

#[test]
fn mutant_undeclared_out_of_scope_actual_delta_path_fails() {
    let mut fixture = fixture();
    fixture.delta.entries.push(delta_entry(b"docs/extra.rs"));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::ScopeMismatch);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_declared_action_path_outside_delegation_fails() {
    let mut fixture = fixture();
    fixture.action.scope.paths = vec![b"docs/lib.rs".to_vec()];
    assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
}

#[test]
fn actual_delta_controls_even_when_declared_paths_are_narrower() {
    let mut fixture = fixture();
    fixture.delta.entries.push(delta_entry(b"src/extra.rs"));
    assert!(guard_closed_agent_land(fixture.input()).is_ok());
}

#[test]
fn mutant_policy_hard_denies_rename_source() {
    let mut fixture = fixture();
    fixture.delta.entries[0] = ResultDeltaEntry {
        path: b"src/new.rs".to_vec(),
        before_kind: ResultObjectKind::Blob,
        after_kind: ResultObjectKind::Blob,
        change: ResultDeltaKind::Rename,
        rename_source: Some(b"src/old.rs".to_vec()),
        bytes_changed: 0,
    };
    fixture.action.scope.paths = vec![b"src/new.rs".to_vec(), b"src/old.rs".to_vec()];
    fixture.policy.rules.insert(
        0,
        Rule::Grant {
            purpose: PURPOSE_LAND_BIT,
            account: ACCOUNT,
            pattern: b"src/old.rs".to_vec(),
            effect: GRANT_HARD_DENY,
        },
    );
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::PolicyHardDeny);
}

#[test]
fn mutant_whole_repo_grant_requires_explicit_policy_grant() {
    let mut fixture = fixture();
    fixture.delegation.scopes[0].path_patterns = vec![b"**".to_vec()];
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::WholeRepoNotGranted
    );
}

#[test]
fn positive_explicit_whole_repo_policy_grant() {
    let mut fixture = fixture();
    fixture.delegation.scopes[0].path_patterns = vec![b"**".to_vec()];
    fixture.policy.rules[0] = Rule::Grant {
        purpose: PURPOSE_LAND_BIT,
        account: ACCOUNT,
        pattern: b"**".to_vec(),
        effect: GRANT_ALLOW,
    };
    assert!(guard_closed_agent_land(fixture.input()).is_ok());
}

#[test]
fn mutant_non_delegator_submission_device_fails() {
    let mut fixture = fixture();
    fixture.device.key_id = [90; 48];
    fixture.device.signed_header_key_ids = vec![[90; 48]];
    fixture.action.actor_key = [90; 48];
    fixture.action.signed_header = rec_header([90; 48]);
    assert_eq!(fixture.failure().kind(), GuardFailureKind::SignerMismatch);
}

#[test]
fn mutant_action_carrying_agent_grant_run_is_not_device_submission() {
    let mut fixture = fixture();
    fixture.action.delegation = bytes(1);
    fixture.action.run = RUN.to_vec();
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::NotDeviceSubmission
    );
}

#[test]
fn mutant_observer_not_prior_enrolled_fails() {
    let mut fixture = fixture();
    fixture.observer.enrolled_before_run = false;
    assert_eq!(fixture.failure().kind(), GuardFailureKind::NotEnrolled);
}

#[test]
fn mutant_expired_device_key_fails() {
    let mut fixture = fixture();
    fixture.device.not_after_ms = 500;
    assert_eq!(fixture.failure().kind(), GuardFailureKind::KeyNotValid);
}

#[test]
fn mutant_post_terminal_agent_write_fails() {
    let mut fixture = fixture();
    fixture.terminal.post_terminal_agent_operations = 1;
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::PostTerminalOperation
    );
}

#[test]
fn mutant_device_signed_run_end_fails() {
    let mut fixture = fixture();
    fixture.terminal.signer = DEVICE;
    fixture.ops[3].signer = DEVICE;
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::TerminalEvidenceInvalid
    );
}

#[test]
fn mutant_missing_terminal_fails() {
    let mut fixture = fixture();
    fixture.ops.pop();
    fixture.ops[1].op_type = 2;
    fixture.summary = summary(&fixture.ops, fixture.boundary_id.clone());
    fixture.boundary = boundary(&fixture.ops);
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::TerminalEvidenceInvalid
    );
}

#[test]
fn mutant_wrong_order_digest_fails_boundary() {
    let mut fixture = fixture();
    fixture.boundary.order_digest = bytes(99);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::BoundaryMismatch);
    assert_eq!(error.detail(), Some("orderDigest"));
}

#[test]
fn mutant_wrong_e5_order_fails_exact_position() {
    let mut fixture = fixture();
    if let Body::Agent(agent) = &mut fixture.summary.body {
        agent.ops.swap(1, 2);
    }
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
    assert_eq!(error.detail(), Some("order"));
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_wrong_input_slot_fails_exact_position() {
    let mut fixture = fixture();
    fixture.action.inputs[1] = TypedId::sha384_filled(99);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
    assert_eq!(error.detail(), Some("summaryInput"));
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_extra_input_fails() {
    let mut fixture = fixture();
    fixture.action.inputs.push(TypedId::sha384_filled(99));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
    assert_eq!(error.detail(), Some("inputCount"));
}

#[test]
fn mutant_unknown_required_policy_evidence_blocks_land() {
    let mut fixture = fixture();
    fixture.evidence[0].state = RequiredEvidenceState::Unknown;
    let error = fixture.failure();
    assert_eq!(
        error.kind(),
        GuardFailureKind::UnknownRequiredPolicyEvidence
    );
    assert_eq!(error.position(), 0);
}

#[test]
fn mutant_full_summary_at_reduced_policy_fails() {
    let mut fixture = fixture();
    fixture.policy.e5_agent = 3;
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::ObservationLevelMismatch
    );
}

#[test]
fn mutant_reduced_boundary_terminal_mismatch_fails() {
    let mut fixture = reduced_fixture();
    fixture.boundary.terminal_op = bytes(99);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::BoundaryMismatch);
    assert_eq!(error.detail(), Some("terminalOp"));
}

#[test]
fn reduced_level_does_not_verify_order_or_count() {
    let mut fixture = reduced_fixture();
    fixture.boundary.observed_count = 99;
    fixture.boundary.order_digest = bytes(99);
    assert!(guard_closed_agent_land(fixture.input()).is_ok());
}

#[test]
fn positive_device_run_closed_terminal() {
    let mut fixture = fixture();
    fixture.terminal.close_type = TERMINAL_RUN_CLOSED;
    fixture.terminal.signer = DEVICE;
    fixture.ops[3].op_type = TERMINAL_RUN_CLOSED;
    fixture.ops[3].signer = DEVICE;
    fixture.boundary.terminal_type = TERMINAL_RUN_CLOSED;
    let verdict = guard_closed_agent_land(fixture.input()).unwrap();
    assert!(verdict.order_count_verified);
}

#[test]
fn positive_distinct_authorized_observer() {
    let mut fixture = fixture();
    let observer_key = [22; 48];
    fixture.observer = DeviceKeyFacts {
        key_id: observer_key,
        signed_header_key_ids: vec![observer_key],
        enrolled_before_run: true,
        active_at_land: true,
        not_after_ms: 2_000,
        authorized_observer_for_run: true,
    };
    fixture.boundary.signed_header = rec_header(observer_key);
    assert!(guard_closed_agent_land(fixture.input()).is_ok());
}

#[test]
fn mutant_unauthorized_alternate_observer_fails() {
    let mut fixture = fixture();
    let observer_key = [22; 48];
    fixture.observer = DeviceKeyFacts {
        key_id: observer_key,
        signed_header_key_ids: vec![observer_key],
        enrolled_before_run: true,
        active_at_land: true,
        not_after_ms: 2_000,
        authorized_observer_for_run: false,
    };
    fixture.boundary.signed_header = rec_header(observer_key);
    assert_eq!(fixture.failure().kind(), GuardFailureKind::SignerMismatch);
}

#[test]
fn mutant_submission_device_not_prior_enrolled_fails() {
    let mut fixture = fixture();
    fixture.device.enrolled_before_run = false;
    assert_eq!(fixture.failure().kind(), GuardFailureKind::NotEnrolled);
}

#[test]
fn mutant_boundary_observer_header_fails() {
    let mut fixture = fixture();
    fixture.boundary.signed_header = rec_header([22; 48]);
    assert_eq!(fixture.failure().kind(), GuardFailureKind::SignerMismatch);
}

#[test]
fn mutant_agent_operation_signer_fails_exact_position() {
    let mut fixture = fixture();
    fixture.ops[1].signer = DEVICE;
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::AgentKeyMismatch);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_missing_run_start_fails() {
    let mut fixture = fixture();
    fixture.ops[0].op_type = 2;
    assert_eq!(fixture.failure().kind(), GuardFailureKind::RunStartMissing);
}

#[test]
fn mutant_terminal_then_agent_write_fails_exact_position() {
    let mut fixture = fixture();
    fixture.ops.push(op(14, 2, AGENT));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::PostTerminalOperation);
    assert_eq!(error.position(), 3);
}

#[test]
fn mutant_dropped_presented_tail_fails_count_or_order() {
    let mut fixture = fixture();
    fixture.ops.remove(2);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
    assert!(matches!(error.detail(), Some("count" | "last" | "order")));
}

#[test]
fn mutant_boundary_payload_id_fails_exact_field() {
    let mut fixture = fixture();
    fixture.boundary_id = TypedId::sha384_filled(99);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::BoundaryMismatch);
    assert_eq!(error.detail(), Some("boundaryPayload"));
}

#[test]
fn mutant_final_view_output_fails() {
    let mut fixture = fixture();
    fixture.action.outputs[0] = TypedId::sha384_filled(99);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
    assert_eq!(error.detail(), Some("finalView"));
}

#[test]
fn mutant_malformed_deny_pattern_fails_before_agent_writes() {
    let mut fixture = fixture();
    fixture.delegation.deny_patterns = vec![b"src/embedded**x".to_vec()];
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::MalformedInput);
    assert_eq!(error.position(), 0);
    assert_eq!(error.detail(), Some("denyPattern"));
}

#[test]
fn at16_positive_budgeted_grant_at_exact_limits_passes() {
    let mut fixture = fixture();
    fixture.delegation.max_files = 1;
    fixture.delegation.max_bytes = 10;
    fixture.delegation.max_operations = 3;
    fixture.delegation.deny_patterns = vec![b"src/generated/**".to_vec()];
    let verdict = guard_closed_agent_land(fixture.input()).unwrap();
    assert!(verdict.order_count_verified);
}

#[test]
fn at16_mutant_file_budget_fails_at_first_excess_actual_entry() {
    let mut fixture = fixture();
    fixture.delegation.max_files = 1;
    fixture.delta.entries.push(delta_entry(b"src/extra.rs"));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationFilesExceeded);
    assert_eq!(error.position(), 1);
}

#[test]
fn at16_mutant_delete_budget_fails_at_first_excess_actual_entry() {
    let mut fixture = fixture();
    fixture.delegation.max_deletes = 1;
    fixture.delta.entries = vec![
        ResultDeltaEntry {
            before_kind: ResultObjectKind::Blob,
            after_kind: ResultObjectKind::Absent,
            change: ResultDeltaKind::Delete,
            ..delta_entry(b"src/one.rs")
        },
        ResultDeltaEntry {
            before_kind: ResultObjectKind::Blob,
            after_kind: ResultObjectKind::Absent,
            change: ResultDeltaKind::Delete,
            ..delta_entry(b"src/two.rs")
        },
    ];
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationDeletesExceeded);
    assert_eq!(error.position(), 1);
}

#[test]
fn at16_mutant_byte_budget_fails_at_first_excess_actual_entry() {
    let mut fixture = fixture();
    fixture.delegation.max_bytes = 15;
    fixture.delta.entries.push(delta_entry(b"src/extra.rs"));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationBytesExceeded);
    assert_eq!(error.position(), 1);
}

#[test]
fn at16_mutant_operation_budget_fails_on_actual_count() {
    let mut fixture = fixture();
    fixture.delegation.max_operations = 2;
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationOperationsExceeded);
    assert_eq!(error.position(), 0);
}

#[test]
fn at16_mutant_deny_pattern_matches_actual_result_path() {
    let mut fixture = fixture();
    fixture.delta.entries[0].path = b"src/generated/output.rs".to_vec();
    fixture.delegation.deny_patterns = vec![b"src/generated/**".to_vec()];
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationDeniedPath);
    assert_eq!(error.position(), 0);
    assert_eq!(error.detail(), Some("path"));
}

#[test]
fn at16_mutant_deny_pattern_matches_actual_rename_source() {
    let mut fixture = fixture();
    fixture.delta.entries[0] = ResultDeltaEntry {
        path: b"src/new.rs".to_vec(),
        before_kind: ResultObjectKind::Blob,
        after_kind: ResultObjectKind::Blob,
        change: ResultDeltaKind::Rename,
        rename_source: Some(b"src/old.rs".to_vec()),
        bytes_changed: 0,
    };
    fixture.delegation.deny_patterns = vec![b"src/old.rs".to_vec()];
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationDeniedPath);
    assert_eq!(error.position(), 0);
    assert_eq!(error.detail(), Some("renameSource"));
}

#[test]
fn at16_mutant_decision_verb_still_fails_with_budgeted_grant() {
    let mut fixture = fixture();
    fixture.delegation.max_files = 1;
    fixture.delegation.scopes[0].action_types = vec![ActionType::Land, ActionType::Approval];
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::ForbiddenActionType);
    assert_eq!(error.position(), 1);
}

#[test]
fn at17_post_terminal_write_still_fails_with_budgeted_grant() {
    let mut fixture = fixture();
    fixture.delegation.max_files = 1;
    fixture.terminal.post_terminal_agent_operations = 1;
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::PostTerminalOperation
    );
}

#[test]
fn at20_budget_uses_actual_result_not_declared_action_paths() {
    let mut fixture = fixture();
    fixture.delegation.max_files = 1;
    fixture.action.scope.paths.clear();
    fixture
        .delta
        .entries
        .push(delta_entry(b"src/undeclared.rs"));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationFilesExceeded);
    assert_eq!(error.position(), 1);
}

#[test]
fn at20_byte_accounting_overflow_is_malformed_actual_result() {
    let mut fixture = fixture();
    fixture.delegation.max_bytes = u64::MAX;
    fixture.delta.entries[0].bytes_changed = u64::MAX;
    fixture.delta.entries.push(delta_entry(b"src/extra.rs"));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::ResultDeltaMalformed);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_policy_default_denies_wrong_account() {
    let mut fixture = fixture();
    fixture.policy.rules[0] = Rule::Grant {
        purpose: PURPOSE_LAND_BIT,
        account: [99; 16],
        pattern: b"src/**".to_vec(),
        effect: GRANT_ALLOW,
    };
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::PolicyDefaultDeny
    );
}

#[test]
fn mutant_wrong_repository_fails_scope() {
    let mut fixture = fixture();
    fixture.action.scope.repo_id = [99; 16];
    assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
}

#[test]
fn mutant_non_land_action_fails_device_submission_shape() {
    let mut fixture = fixture();
    fixture.action.action_type = 2;
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::NotDeviceSubmission
    );
}

#[test]
fn mutant_wrong_native_width_fails() {
    let mut fixture = fixture();
    fixture.summary_id.digest.truncate(47);
    assert_eq!(fixture.failure().kind(), GuardFailureKind::MalformedInput);
}

#[test]
fn positive_full_content_policy_level() {
    let mut fixture = fixture();
    fixture.policy.e5_agent = 4;
    let verdict = guard_closed_agent_land(fixture.input()).unwrap();
    assert!(verdict.order_count_verified);
    assert!(verdict.content_available);
    assert_eq!(verdict.policy_level, 4);
}

#[test]
fn mutant_unverified_required_policy_evidence_blocks_land() {
    let mut fixture = fixture();
    fixture.evidence[0].state = RequiredEvidenceState::MissingOrUnverified;
    let error = fixture.failure();
    assert_eq!(
        error.kind(),
        GuardFailureKind::MissingRequiredPolicyEvidence
    );
    assert_eq!(error.position(), 0);
}

#[test]
fn mutant_malformed_actual_delta_shape_fails_exact_position() {
    let mut fixture = fixture();
    fixture.delta.entries[0].before_kind = ResultObjectKind::Blob;
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::ResultDeltaMalformed);
    assert_eq!(error.position(), 0);
}

#[test]
fn later_revocation_does_not_retroactively_change_prestate() {
    let mut fixture = fixture();
    let revocation = revocation_record();
    fixture.revocations = vec![RevocationEvidence {
        record: revocation,
        position: 11,
    }];
    assert!(guard_closed_agent_land(fixture.input()).is_ok());
}

#[test]
fn mutant_invalid_intermediate_operation_type_fails_exact_position() {
    let mut fixture = fixture();
    fixture.ops[1].op_type = 1;
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::InvalidRunOperation);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_duplicate_run_start_inside_run_fails() {
    let mut fixture = fixture();
    fixture.ops[1].op_type = OP_RUN_START;
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::InvalidRunOperation);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_full_content_level_without_evaluated_evidence_fails_unknown() {
    let mut fixture = fixture();
    fixture.policy.e5_agent = 4;
    fixture.evidence.clear();
    let error = fixture.failure();
    assert_eq!(
        error.kind(),
        GuardFailureKind::UnknownRequiredPolicyEvidence
    );
    assert_eq!(error.position(), 0);
}

#[test]
fn mutant_boundary_context_epoch_fails_scope() {
    let mut fixture = fixture();
    fixture.boundary.ctx.policy_epoch = 8;
    assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
}

#[test]
fn mutant_case_colliding_delta_paths_fail() {
    let mut fixture = fixture();
    fixture.delta.entries.push(delta_entry(b"src/LIB.rs"));
    fixture.action.scope.paths.push(b"src/LIB.rs".to_vec());
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::ResultDeltaMalformed);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_post_terminal_agent_signed_land_fails() {
    let mut fixture = fixture();
    fixture.action.actor_key = AGENT;
    fixture.action.signed_header = rec_header(AGENT);
    assert_eq!(fixture.failure().kind(), GuardFailureKind::SignerMismatch);
}

#[test]
fn mutant_noncanonical_reduced_summary_list_fails() {
    let mut fixture = reduced_fixture();
    if let Body::Reduced(agent) = &mut fixture.summary.body {
        agent.ops = vec![bytes(10)];
    }
    assert_eq!(fixture.failure().kind(), GuardFailureKind::MalformedInput);
}

#[test]
fn path_pattern_reference_cases() {
    assert!(path_pattern_matches(b"src/**", b"src/lib.rs"));
    assert!(path_pattern_matches(b"src/**", b"src/a/b.rs"));
    assert!(path_pattern_matches(b"src/**", b"src"));
    assert!(path_pattern_matches(b"docs/*.md", b"docs/README.md"));
    assert!(!path_pattern_matches(b"docs/*.md", b"docs/a/b.md"));
    assert!(!path_pattern_matches(b"docs/*.md", b"docs/readme.MD"));
    assert!(path_pattern_matches(b"**", b"any/path"));
    assert!(valid_guard_path(b"docs/file?.md", true));
    assert!(!valid_guard_path(b"docs/file?.md", false));
    assert!(!valid_guard_path(b"src/CON.rs", false));
    assert!(!valid_guard_path(b"src/embedded**x", true));
}
