use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{RecordError, SignedHeader};
use pqvcs_server_governance::closed_run_admission::{
    ClosedRunAdmission, ClosedRunAdmissionInput, ClosedRunTransition,
};
use pqvcs_server_identity::agentrun::{AgentRun, TERMINAL_RUN_CLOSED, TERMINAL_RUN_END};
use pqvcs_server_identity::run_delegation_guard::TerminalEvidence;

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{HashAlg, RecordErrorKind};
use pqvcs_server_governance::run_terminal::{
    bind_run_terminal, transition_run_terminal, RunCloseReason, RunOutcome,
    RunTerminalAdmissionError, RunTerminalAdmissionInput, RunTerminalBindingError,
    RunTerminalBindingErrorKind, RunTerminalBindingInput, SignedRunTerminalOutcome,
    TerminalOutcomeProvenance, TerminalSignerFacts,
};

// Feature: m4-server-core, Property AT-16/AT-17/AT-20: run terminals bind outcomes separately from close reasons

use pqvcs_server_foundation::rec_codec::{Ctx, TypedId};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_governance::closed_run_admission::{
    ClosedRunAdmissionErrorKind, ClosedRunAgentFacts, RunAttemptDisposition,
};
use pqvcs_server_identity::action_v2::{ActionV2, Scope};
use pqvcs_server_identity::delegation_v2::{
    ActionType, AgentKey, Ctx as DelegationCtx, DelegationScope, DelegationV2, SignatureAlgorithm,
    SignedHeader as DelegationHeader,
};
use pqvcs_server_identity::run_delegation_guard::{DeviceKeyFacts, GuardVerdict};

const POLICY_EPOCH: u64 = 7;
const OUTCOME_DISCRIMINATOR: u64 = 41;
const JSEQ: u64 = 42;

fn bytes(seed: u8, width: usize) -> Vec<u8> {
    (0..width)
        .map(|index| seed.wrapping_add(index as u8))
        .collect()
}

fn id16(seed: u8) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = seed.wrapping_add(index as u8);
    }
    out
}

fn key48(seed: u8) -> [u8; 48] {
    let mut out = [0u8; 48];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = seed.wrapping_add(index as u8);
    }
    out
}

fn typed(seed: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: bytes(seed, HashAlg::Sha384.width()),
    }
}

fn record_header(key: [u8; 48]) -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![key],
        profile_offset: 0,
    }
}

fn delegation_header(key: [u8; 48]) -> DelegationHeader {
    DelegationHeader {
        profile: Profile::Strict,
        algorithm: SignatureAlgorithm::MlDsa87,
        key_ids: vec![key],
    }
}

#[derive(Clone)]
struct Fixture {
    device: [u8; 48],
    agent: [u8; 48],
    delegation: DelegationV2,
    action: ActionV2,
    action_id: TypedId,
    boundary: AgentRun,
    grant_id: Vec<u8>,
    guard: GuardVerdict,
    device_facts: DeviceKeyFacts,
    agent_facts: ClosedRunAgentFacts,
    terminal: TerminalEvidence,
    acceptance: TimeIntervalMs,
}

fn fixture() -> Fixture {
    let domain = id16(1);
    let journal = id16(2);
    let repo = id16(3);
    let target = id16(4);
    let run = id16(5);
    let device = key48(6);
    let agent = key48(7);
    let grant_id = bytes(8, HashAlg::Sha384.width());
    let terminal_op = bytes(13, HashAlg::Sha384.width());
    let delegation = DelegationV2 {
        signed_header: delegation_header(device),
        ctx: DelegationCtx {
            domain,
            journal,
            repo,
            target_log: target,
            policy_epoch: POLICY_EPOCH,
        },
        delegator: device,
        agent_key: AgentKey {
            algorithm: SignatureAlgorithm::MlDsa87,
            public: bytes(9, 100),
        },
        workload_id: b"local:agent".to_vec(),
        run_id: run.to_vec(),
        scopes: vec![DelegationScope {
            repo_id: repo,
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
    };
    let boundary = AgentRun {
        signed_header: record_header(device),
        ctx: Ctx {
            domain,
            journal,
            repo: Some(repo),
            target_log: target,
            policy_epoch: POLICY_EPOCH,
        },
        run,
        grant: grant_id.clone(),
        start_op: bytes(10, HashAlg::Sha384.width()),
        terminal_op,
        terminal_type: TERMINAL_RUN_END,
        observed_count: 4,
        order_digest: bytes(14, HashAlg::Sha384.width()),
        final_view: typed(30),
    };
    let action = ActionV2 {
        signed_header: record_header(device),
        domain,
        repo_log: target,
        action_type: 1,
        actor_key: device,
        device_or_workload: b"local:agent".to_vec(),
        delegation: Vec::new(),
        run: Vec::new(),
        scope: Scope {
            repo_id: repo,
            paths: vec![b"src/lib.rs".to_vec()],
        },
        base_index: 1,
        base_entry: bytes(40, HashAlg::Sha384.width()),
        inputs: vec![typed(50)],
        outputs: vec![typed(30)],
        intent: None,
        client_time: 500,
    };
    let acceptance = TimeIntervalMs::new(200, 500).unwrap();
    let guard = GuardVerdict {
        order_count_verified: true,
        policy_level: 2,
        consumption_key_preimage: boundary.consumption_key(HashAlg::Sha384).unwrap(),
        content_available: true,
        guarded_action: action.clone(),
        guarded_boundary: boundary.clone(),
        guarded_acceptance: acceptance,
    };
    Fixture {
        device,
        agent,
        delegation,
        action,
        action_id: typed(80),
        boundary,
        grant_id,
        guard,
        device_facts: DeviceKeyFacts {
            key_id: device,
            signed_header_key_ids: vec![device],
            enrolled_before_run: true,
            active_at_land: true,
            not_after_ms: 2_000,
            authorized_observer_for_run: false,
        },
        agent_facts: ClosedRunAgentFacts {
            key_id: agent,
            enrolled_before_run: true,
            active_at_acceptance: true,
        },
        terminal: TerminalEvidence {
            close_type: TERMINAL_RUN_END,
            signer: agent,
            post_terminal_agent_operations: 0,
        },
        acceptance,
    }
}

impl Fixture {
    fn admission_input(&self, disposition: RunAttemptDisposition) -> ClosedRunAdmissionInput<'_> {
        ClosedRunAdmissionInput {
            action: &self.action,
            action_id: &self.action_id,
            delegation: &self.delegation,
            grant_id: &self.grant_id,
            boundary: &self.boundary,
            guard: Some(&self.guard),
            submission_device: &self.device_facts,
            agent: self.agent_facts,
            delegation_revoked_at_acceptance: false,
            terminal: self.terminal,
            acceptance: self.acceptance,
            disposition,
            journal_seq: JSEQ,
            request_outcome: OUTCOME_DISCRIMINATOR,
            native_hash: HashAlg::Sha384,
        }
    }

    fn outcome_attestation(&self, outcome: RunOutcome) -> SignedRunTerminalOutcome {
        SignedRunTerminalOutcome {
            signed_header: record_header(self.terminal.signer),
            authenticated_key_id: self.terminal.signer,
            ctx: self.boundary.ctx.clone(),
            run: self.boundary.run,
            grant: self.boundary.grant.clone(),
            terminal_op: self.boundary.terminal_op.clone(),
            close_reason: RunCloseReason::from_code(self.terminal.close_type).unwrap(),
            outcome,
        }
    }

    fn binding_input<'a>(
        &'a self,
        outcome_attestation: Option<&'a SignedRunTerminalOutcome>,
        active: &'a ProfileSet,
    ) -> RunTerminalBindingInput<'a> {
        RunTerminalBindingInput {
            boundary: &self.boundary,
            terminal: self.terminal,
            outcome_attestation,
            extended_outcomes_enabled: true,
            active_profiles: active,
            agent_signer: signer_facts(self.agent),
            device_signer: signer_facts(self.device),
        }
    }

    fn terminal_input<'a>(
        &'a self,
        disposition: RunAttemptDisposition,
        outcome_attestation: Option<&'a SignedRunTerminalOutcome>,
        active: &'a ProfileSet,
    ) -> RunTerminalAdmissionInput<'a> {
        RunTerminalAdmissionInput {
            admission: self.admission_input(disposition),
            outcome_attestation,
            extended_outcomes_enabled: true,
            active_profiles: active,
            agent_signer: signer_facts(self.agent),
            device_signer: signer_facts(self.device),
        }
    }
}

fn signer_facts(key: [u8; 48]) -> TerminalSignerFacts {
    TerminalSignerFacts {
        key_id: key,
        signed_header_key_ids: vec![key],
    }
}

fn strict_profiles() -> ProfileSet {
    ProfileSet::singleton(Profile::Strict)
}

fn binding_failure(
    kind: RunTerminalBindingErrorKind,
    field: &'static str,
    position: usize,
) -> RunTerminalBindingError {
    RunTerminalBindingError {
        kind,
        field,
        position,
        record_error: None,
    }
}

#[test]
fn signed_success_failure_partial_and_unknown_bind_separately_from_close_reason() {
    let fixture = fixture();
    let active = strict_profiles();
    for outcome in [
        RunOutcome::Success,
        RunOutcome::Failure,
        RunOutcome::Partial,
        RunOutcome::Unknown,
    ] {
        let record = fixture.outcome_attestation(outcome);
        let binding = bind_run_terminal(fixture.binding_input(Some(&record), &active)).unwrap();
        assert_eq!(binding.close_reason, RunCloseReason::AgentRunEnd);
        assert_eq!(binding.close_reason.code(), TERMINAL_RUN_END);
        assert_eq!(binding.outcome, outcome);
        assert_eq!(
            binding.outcome_provenance,
            TerminalOutcomeProvenance::Signed
        );
        assert!(binding.outcome_is_signed());
        assert_eq!(binding.signer, fixture.agent);
        assert!(!binding.write_permitted());
        assert!(!binding.is_open_run());
    }
}

#[test]
fn absent_or_unknown_outcome_provenance_is_not_an_open_run() {
    let fixture = fixture();
    let active = strict_profiles();
    let binding = bind_run_terminal(fixture.binding_input(None, &active)).unwrap();
    assert_eq!(binding.outcome, RunOutcome::Unknown);
    assert!(binding.outcome.is_unknown());
    assert_eq!(
        binding.outcome_provenance,
        TerminalOutcomeProvenance::Absent
    );
    assert!(!binding.outcome_is_signed());
    assert!(!binding.write_permitted());
    assert!(!binding.is_open_run());

    let record = fixture.outcome_attestation(RunOutcome::Unknown);
    let signed_unknown = bind_run_terminal(fixture.binding_input(Some(&record), &active)).unwrap();
    assert_eq!(signed_unknown.outcome, RunOutcome::Unknown);
    assert!(signed_unknown.outcome_is_signed());
    assert!(!signed_unknown.write_permitted());
    assert!(!signed_unknown.is_open_run());
}

#[test]
fn forced_close_binds_device_signed_outcome_not_agent_outcome() {
    let mut fixture = fixture();
    fixture.boundary.terminal_type = TERMINAL_RUN_CLOSED;
    fixture.terminal.close_type = TERMINAL_RUN_CLOSED;
    fixture.terminal.signer = fixture.device;
    let active = strict_profiles();
    let record = fixture.outcome_attestation(RunOutcome::Partial);
    let binding = bind_run_terminal(fixture.binding_input(Some(&record), &active)).unwrap();
    assert_eq!(binding.close_reason, RunCloseReason::DeviceRunClosed);
    assert_eq!(binding.outcome, RunOutcome::Partial);
    assert_eq!(binding.signer, fixture.device);
    assert!(!binding.write_permitted());

    let mut wrong_signer = fixture.outcome_attestation(RunOutcome::Partial);
    wrong_signer.signed_header = record_header(fixture.agent);
    assert_eq!(
        bind_run_terminal(fixture.binding_input(Some(&wrong_signer), &active)),
        Err(binding_failure(
            RunTerminalBindingErrorKind::OutcomeSignerMismatch,
            "signedHeader.keyIds",
            3
        ))
    );
}

#[test]
fn outcome_scope_close_reason_and_signer_mutants_fail_exactly() {
    let fixture = fixture();
    let active = strict_profiles();

    let mut wrong_run = fixture.outcome_attestation(RunOutcome::Success);
    wrong_run.run = id16(90);
    assert_eq!(
        bind_run_terminal(fixture.binding_input(Some(&wrong_run), &active)),
        Err(binding_failure(
            RunTerminalBindingErrorKind::OutcomeScopeMismatch,
            "run/grant/terminalOp/ctx",
            2
        ))
    );

    let mut wrong_grant = fixture.outcome_attestation(RunOutcome::Success);
    wrong_grant.grant = bytes(90, HashAlg::Sha384.width());
    assert_eq!(
        bind_run_terminal(fixture.binding_input(Some(&wrong_grant), &active)),
        Err(binding_failure(
            RunTerminalBindingErrorKind::OutcomeScopeMismatch,
            "run/grant/terminalOp/ctx",
            2
        ))
    );

    let mut wrong_terminal = fixture.outcome_attestation(RunOutcome::Success);
    wrong_terminal.terminal_op = bytes(91, HashAlg::Sha384.width());
    assert_eq!(
        bind_run_terminal(fixture.binding_input(Some(&wrong_terminal), &active)),
        Err(binding_failure(
            RunTerminalBindingErrorKind::OutcomeScopeMismatch,
            "run/grant/terminalOp/ctx",
            2
        ))
    );

    let mut wrong_ctx = fixture.outcome_attestation(RunOutcome::Success);
    wrong_ctx.ctx.policy_epoch = POLICY_EPOCH + 1;
    assert_eq!(
        bind_run_terminal(fixture.binding_input(Some(&wrong_ctx), &active)),
        Err(binding_failure(
            RunTerminalBindingErrorKind::OutcomeScopeMismatch,
            "run/grant/terminalOp/ctx",
            2
        ))
    );

    let mut wrong_close = fixture.outcome_attestation(RunOutcome::Success);
    wrong_close.close_reason = RunCloseReason::DeviceRunClosed;
    assert_eq!(
        bind_run_terminal(fixture.binding_input(Some(&wrong_close), &active)),
        Err(binding_failure(
            RunTerminalBindingErrorKind::OutcomeCloseMismatch,
            "closeReason",
            2
        ))
    );

    let mut wrong_signer = fixture.outcome_attestation(RunOutcome::Success);
    wrong_signer.signed_header = record_header(fixture.device);
    assert_eq!(
        bind_run_terminal(fixture.binding_input(Some(&wrong_signer), &active)),
        Err(binding_failure(
            RunTerminalBindingErrorKind::OutcomeSignerMismatch,
            "signedHeader.keyIds",
            3
        ))
    );
}

#[test]
fn terminal_evidence_and_companion_gates_fail_exactly() {
    let mut bad_close = fixture();
    let active = strict_profiles();
    let record = bad_close.outcome_attestation(RunOutcome::Success);

    bad_close.terminal.close_type = 6;
    assert_eq!(
        bind_run_terminal(bad_close.binding_input(Some(&record), &active)),
        Err(binding_failure(
            RunTerminalBindingErrorKind::TerminalEvidenceInvalid,
            "closeType",
            0
        ))
    );

    let mut bad_signer = fixture();
    bad_signer.terminal.signer = bad_signer.device;
    assert_eq!(
        bind_run_terminal(bad_signer.binding_input(Some(&record), &active)),
        Err(binding_failure(
            RunTerminalBindingErrorKind::TerminalEvidenceInvalid,
            "signer",
            0
        ))
    );

    let mut bad_post = fixture();
    bad_post.terminal.post_terminal_agent_operations = 1;
    assert_eq!(
        bind_run_terminal(bad_post.binding_input(Some(&record), &active)),
        Err(binding_failure(
            RunTerminalBindingErrorKind::PostTerminalOperation,
            "postTerminalAgentOperations",
            0
        ))
    );

    let fixture = fixture();
    let mut input = fixture.binding_input(Some(&record), &active);
    input.extended_outcomes_enabled = false;
    assert_eq!(
        bind_run_terminal(input),
        Err(binding_failure(
            RunTerminalBindingErrorKind::OutcomeCompanionNotEnabled,
            "extendedOutcomesEnabled",
            1
        ))
    );

    let default_active = ProfileSet::singleton(Profile::Default);
    let error =
        bind_run_terminal(fixture.binding_input(Some(&record), &default_active)).unwrap_err();
    assert_eq!(
        error.kind,
        RunTerminalBindingErrorKind::OutcomeProfileNotEnabled
    );
    assert_eq!(error.field, "signedHeader.profile");
    assert_eq!(error.position, 1);
    assert_eq!(
        error.record_error,
        Some(RecordError::new(RecordErrorKind::NotEnabled, 0))
    );
}

#[test]
fn outcome_and_close_reason_numeric_families_are_disjoint() {
    for outcome in [
        RunOutcome::Success,
        RunOutcome::Failure,
        RunOutcome::Partial,
        RunOutcome::Unknown,
    ] {
        assert!((1..=4).contains(&outcome.code()));
        assert_ne!(outcome.code(), TERMINAL_RUN_END);
        assert_ne!(outcome.code(), TERMINAL_RUN_CLOSED);
    }
    assert_eq!(RunCloseReason::AgentRunEnd.code(), TERMINAL_RUN_END);
    assert_eq!(RunCloseReason::DeviceRunClosed.code(), TERMINAL_RUN_CLOSED);
    assert!(!(1..=4).contains(&TERMINAL_RUN_END));
    assert!(!(1..=4).contains(&TERMINAL_RUN_CLOSED));
}

#[test]
fn composite_terminal_signer_binds_exact_component_list() {
    let fixture = fixture();
    let first = key48(30);
    let second = key48(31);
    let mut attestation = fixture.outcome_attestation(RunOutcome::Success);
    attestation.signed_header = SignedHeader {
        profile: Profile::Default,
        algorithm: b"id-MLDSA87-ECDSA-P384-SHA512".to_vec(),
        key_ids: vec![first, second],
        profile_offset: 0,
    };
    let active = ProfileSet::singleton(Profile::Default);
    let mut input = fixture.binding_input(Some(&attestation), &active);
    input.agent_signer.signed_header_key_ids = vec![first, second];
    let binding = bind_run_terminal(input).unwrap();
    assert_eq!(binding.outcome, RunOutcome::Success);
    assert_eq!(binding.signer, fixture.agent);

    let mut wrong_components = fixture.binding_input(Some(&attestation), &active);
    wrong_components.agent_signer.signed_header_key_ids = vec![second, first];
    assert_eq!(
        bind_run_terminal(wrong_components),
        Err(binding_failure(
            RunTerminalBindingErrorKind::OutcomeSignerMismatch,
            "signedHeader.keyIds",
            3
        ))
    );

    // The component keys can be identical across the RFC and interim
    // composite algorithms while their algorithm-bound primary Key_IDs
    // differ. Verifier metadata must match the terminal signer identity.
    let mut wrong_primary_id = attestation;
    wrong_primary_id.signed_header.algorithm = b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512".to_vec();
    wrong_primary_id.authenticated_key_id = key48(99);
    let mut input = fixture.binding_input(Some(&wrong_primary_id), &active);
    input.agent_signer.signed_header_key_ids = vec![first, second];
    assert_eq!(
        bind_run_terminal(input),
        Err(binding_failure(
            RunTerminalBindingErrorKind::OutcomeSignerMismatch,
            "authenticatedKeyId",
            3
        ))
    );
}

#[test]
fn boundary_close_reason_mismatch_fails_before_outcome_binding() {
    let mut fixture = fixture();
    fixture.boundary.terminal_type = TERMINAL_RUN_CLOSED;
    let active = strict_profiles();
    let attestation = fixture.outcome_attestation(RunOutcome::Success);
    assert_eq!(
        bind_run_terminal(fixture.binding_input(Some(&attestation), &active)),
        Err(binding_failure(
            RunTerminalBindingErrorKind::TerminalEvidenceInvalid,
            "boundary.terminalType",
            0
        ))
    );
}

#[test]
fn positive_terminal_bound_land_consumes_once_and_binds_outcome() {
    let fixture = fixture();
    let active = strict_profiles();
    let record = fixture.outcome_attestation(RunOutcome::Success);
    let mut index = ClosedRunAdmission::default();
    let result = transition_run_terminal(
        &index,
        fixture.terminal_input(RunAttemptDisposition::Land, Some(&record), &active),
    )
    .unwrap();
    let binding = result.terminal.as_ref().unwrap();
    assert_eq!(binding.outcome, RunOutcome::Success);
    assert_eq!(binding.close_reason, RunCloseReason::AgentRunEnd);
    assert!(!binding.write_permitted());

    let ClosedRunTransition::Consume(plan) = result.transition else {
        panic!("first terminal-bound land must consume");
    };
    index.apply(&plan).unwrap();
    assert_eq!(index.len(), 1);

    let retry = transition_run_terminal(
        &index,
        fixture.terminal_input(RunAttemptDisposition::Land, Some(&record), &active),
    )
    .unwrap();
    assert!(matches!(retry.transition, ClosedRunTransition::Retry(_)));
    assert_eq!(retry.terminal, None);
}

#[test]
fn unknown_signed_outcome_still_consumes_closed_run_but_never_writes() {
    let fixture = fixture();
    let active = strict_profiles();
    let record = fixture.outcome_attestation(RunOutcome::Unknown);
    let index = ClosedRunAdmission::default();
    let result = transition_run_terminal(
        &index,
        fixture.terminal_input(RunAttemptDisposition::Land, Some(&record), &active),
    )
    .unwrap();
    let binding = result.terminal.as_ref().unwrap();
    assert_eq!(binding.outcome, RunOutcome::Unknown);
    assert!(binding.outcome_is_signed());
    assert!(!binding.write_permitted());
    assert!(!binding.is_open_run());
    assert!(matches!(result.transition, ClosedRunTransition::Consume(_)));
}

#[test]
fn outcome_mismatch_rejects_first_consumption_without_side_effects() {
    let fixture = fixture();
    let active = strict_profiles();
    let mut record = fixture.outcome_attestation(RunOutcome::Success);
    record.terminal_op = bytes(99, HashAlg::Sha384.width());
    let index = ClosedRunAdmission::default();
    let error = transition_run_terminal(
        &index,
        fixture.terminal_input(RunAttemptDisposition::Land, Some(&record), &active),
    )
    .unwrap_err();
    assert_eq!(
        error,
        RunTerminalAdmissionError::Binding(binding_failure(
            RunTerminalBindingErrorKind::OutcomeScopeMismatch,
            "run/grant/terminalOp/ctx",
            2
        ))
    );
    assert!(index.is_empty());
}

#[test]
fn forced_close_terminal_bound_land_binds_delegator_device_outcome() {
    let mut fixture = fixture();
    fixture.boundary.terminal_type = TERMINAL_RUN_CLOSED;
    fixture.terminal.close_type = TERMINAL_RUN_CLOSED;
    fixture.terminal.signer = fixture.device;
    fixture.guard.guarded_boundary.terminal_type = TERMINAL_RUN_CLOSED;
    let active = strict_profiles();
    let attestation = fixture.outcome_attestation(RunOutcome::Failure);
    let index = ClosedRunAdmission::default();
    let result = transition_run_terminal(
        &index,
        fixture.terminal_input(RunAttemptDisposition::Land, Some(&attestation), &active),
    )
    .unwrap();
    let binding = result.terminal.as_ref().unwrap();
    assert_eq!(binding.close_reason, RunCloseReason::DeviceRunClosed);
    assert_eq!(binding.outcome, RunOutcome::Failure);
    assert_eq!(binding.signer, fixture.device);
    assert!(!binding.write_permitted());
    assert!(matches!(result.transition, ClosedRunTransition::Consume(_)));
}

#[test]
fn signer_facts_must_match_the_exact_admission_scope() {
    let fixture = fixture();
    let active = strict_profiles();
    let attestation = fixture.outcome_attestation(RunOutcome::Success);
    let index = ClosedRunAdmission::default();

    let mut wrong_agent =
        fixture.terminal_input(RunAttemptDisposition::Land, Some(&attestation), &active);
    wrong_agent.agent_signer.key_id = key48(90);
    assert_eq!(
        transition_run_terminal(&index, wrong_agent),
        Err(RunTerminalAdmissionError::Binding(binding_failure(
            RunTerminalBindingErrorKind::TerminalEvidenceInvalid,
            "signerFacts",
            0
        )))
    );

    let mut wrong_device =
        fixture.terminal_input(RunAttemptDisposition::Land, Some(&attestation), &active);
    wrong_device.device_signer.key_id = key48(91);
    assert_eq!(
        transition_run_terminal(&index, wrong_device),
        Err(RunTerminalAdmissionError::Binding(binding_failure(
            RunTerminalBindingErrorKind::TerminalEvidenceInvalid,
            "signerFacts",
            0
        )))
    );
    assert!(index.is_empty());
}

#[test]
fn non_land_dispositions_do_not_consume_or_evaluate_terminal_outcome() {
    let fixture = fixture();
    let active = strict_profiles();
    let mut record = fixture.outcome_attestation(RunOutcome::Success);
    record.run = id16(99);
    let index = ClosedRunAdmission::default();
    for disposition in [
        RunAttemptDisposition::Held,
        RunAttemptDisposition::Prepared,
        RunAttemptDisposition::Vetoed,
        RunAttemptDisposition::TimedOut,
        RunAttemptDisposition::PreHwmAbort,
    ] {
        let result = transition_run_terminal(
            &index,
            fixture.terminal_input(disposition, Some(&record), &active),
        )
        .unwrap();
        assert!(matches!(
            result.transition,
            ClosedRunTransition::NotConsumed(_)
        ));
        assert_eq!(result.terminal, None);
    }
    assert!(index.is_empty());
}

#[test]
fn exact_retry_is_preserved_even_when_current_outcome_capability_is_off() {
    let fixture = fixture();
    let active = strict_profiles();
    let record = fixture.outcome_attestation(RunOutcome::Failure);
    let mut index = ClosedRunAdmission::default();
    let first = transition_run_terminal(
        &index,
        fixture.terminal_input(RunAttemptDisposition::Land, Some(&record), &active),
    )
    .unwrap();
    let ClosedRunTransition::Consume(plan) = first.transition else {
        panic!("first terminal-bound land must consume");
    };
    index.apply(&plan).unwrap();

    let mut retry_input =
        fixture.terminal_input(RunAttemptDisposition::Land, Some(&record), &active);
    retry_input.extended_outcomes_enabled = false;
    let retry = transition_run_terminal(&index, retry_input).unwrap();
    assert!(matches!(retry.transition, ClosedRunTransition::Retry(_)));
    assert_eq!(retry.terminal, None);
}

#[test]
fn post_terminal_agent_operation_remains_an_admission_refusal() {
    let mut fixture = fixture();
    fixture.terminal.post_terminal_agent_operations = 1;
    let active = strict_profiles();
    let record = fixture.outcome_attestation(RunOutcome::Success);
    let index = ClosedRunAdmission::default();
    let error = transition_run_terminal(
        &index,
        fixture.terminal_input(RunAttemptDisposition::Land, Some(&record), &active),
    )
    .unwrap_err();
    let RunTerminalAdmissionError::Admission(error) = error else {
        panic!("post-terminal operation must fail in closed-run admission");
    };
    assert_eq!(
        error.kind,
        ClosedRunAdmissionErrorKind::PostTerminalOperation
    );
    assert!(index.is_empty());
}
