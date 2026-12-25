use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_identity::action_v2::ActionV2;
use pqvcs_server_identity::agentrun::{AgentRun, TERMINAL_RUN_CLOSED, TERMINAL_RUN_END};
use pqvcs_server_identity::delegation_revocation::DelegationRevocation;
use pqvcs_server_identity::delegation_v2::{ActionType, DelegationV2};
use pqvcs_server_identity::e5_attachment::{Body, E5Summary, PresentedOp};
use pqvcs_wire::policy::{Policy, Rule};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, SignedHeader};
use pqvcs_server_identity::agentrun_boundary::order_preimage;
use pqvcs_server_identity::delegation_v2::{
    AgentKey, Ctx as DelegationCtx, DelegationScope, SignatureAlgorithm,
    SignedHeader as DelegationHeader,
};
use pqvcs_server_identity::run_delegation_guard::{
    guard_closed_agent_land, path_pattern_matches, valid_guard_path, DeviceKeyFacts, GuardFailure,
    GuardFailureKind, GuardInput, RequiredEvidenceState, RequiredPolicyEvidence, ResultDelta,
    ResultDeltaEntry, ResultDeltaKind, ResultObjectKind, RevocationEvidence, RunOpEvidence,
    TerminalEvidence, GRANT_ALLOW, GRANT_HARD_DENY, OP_RUN_START, PURPOSE_LAND_BIT,
};

// Feature: m4-server-core, Property AT-16/AT-17/AT-C19: closed-run agent land guard

const DOMAIN: [u8; 16] = [1; 16];
const JOURNAL: [u8; 16] = [2; 16];
const REPO: [u8; 16] = [3; 16];
const TARGET: [u8; 16] = [4; 16];
const ACCOUNT: [u8; 16] = [5; 16];
const DEVICE: [u8; 48] = [7; 48];
const AGENT: [u8; 48] = [8; 48];
const RUN: [u8; 16] = [9; 16];

fn typed(byte: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![byte; 48],
    }
}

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

fn delegation_header() -> pqvcs_server_identity::delegation_v2::SignedHeader {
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
        final_view: typed(30),
        body: Body::Agent(pqvcs_server_identity::e5_attachment::AgentSummary {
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
        final_view: typed(30),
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
        scope: pqvcs_server_identity::action_v2::Scope {
            repo_id: REPO,
            paths: vec![b"src/lib.rs".to_vec()],
        },
        base_index: 1,
        base_entry: bytes(40),
        inputs: vec![typed(50), summary_id],
        outputs: vec![typed(30)],
        intent: None,
        client_time: 500,
    }
}

fn revocation_record() -> DelegationRevocation {
    DelegationRevocation {
        ctx: pqvcs_server_identity::delegation_revocation::Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: REPO,
            target_log: TARGET,
            policy_epoch: 7,
        },
        grant: pqvcs_server_identity::delegation_revocation::PayloadId {
            algorithm: pqvcs_server_identity::delegation_revocation::HashAlgorithm::Sha384,
            digest: bytes(1),
        },
        reason: pqvcs_server_identity::delegation_revocation::RevocationReason::Withdraw,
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
    let boundary_id = typed(61);
    let summary_id = typed(60);
    let source = typed(50);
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
            id: typed(70),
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
    fixture.summary.body = Body::Reduced(pqvcs_server_identity::e5_attachment::AgentSummary {
        ops: Vec::new(),
        ..agent
    });
    fixture.ops.clear();
    fixture
}

mod tests;
