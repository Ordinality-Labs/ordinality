//! Run-terminal outcome binding (task 5.14).
//!
//! The approved `agentrun/v1` wire table defines kind 3 as the only M4 core
//! grammar. Kind 3 records the close reason (`RUN_END` 7 or `RUN_CLOSED` 10)
//! and deliberately has no success, failure, partial or unknown field. The
//! extended wire representation remains companion-gated and is not redefined
//! here. This module implements the server-core semantics above that boundary:
//! it binds an already decoded, signature-authenticated extended terminal
//! outcome attestation to the exact kind-3 run, grant, terminal operation and
//! close reason.
//!
//! The attestation model keeps outcome and close reason separate:
//!
//! - close reason is 7 (`RUN_END`) or 10 (`RUN_CLOSED`);
//! - outcome is 1 success, 2 failure, 3 partial or 4 unknown;
//! - neither numeric family is valid in the other's position;
//! - absent or unknown outcome evidence is never an open run; and
//! - no outcome, including success, makes a closed run writable.
//!
//! The binder composes this evidence with task-4.28 closed-run admission. The
//! admission reducer remains the sole owner of consumption keys, exact retry,
//! conflict behavior and non-consumption for non-land dispositions. This module
//! adds no alternate agent action, human-authorship conversion or write path.

use std::fmt;

use crate::closed_run_admission::{
    ClosedRunAdmission, ClosedRunAdmissionError, ClosedRunAdmissionErrorKind,
    ClosedRunAdmissionInput, ClosedRunTransition,
};
use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{Ctx, RecordError, SignedHeader};
use pqvcs_server_identity::agentrun::{AgentRun, TERMINAL_RUN_CLOSED, TERMINAL_RUN_END};
use pqvcs_server_identity::run_delegation_guard::TerminalEvidence;

/// Terminal outcome signed separately from the close reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RunOutcome {
    /// The run completed all required work.
    Success,
    /// The run definitively failed.
    Failure,
    /// Some but not all required work completed.
    Partial,
    /// The outcome is explicitly unknown.
    Unknown,
}

impl RunOutcome {
    /// Stable semantic value used by the companion wire family.
    pub const fn code(self) -> u64 {
        match self {
            Self::Success => 1,
            Self::Failure => 2,
            Self::Partial => 3,
            Self::Unknown => 4,
        }
    }

    /// Whether this outcome is unknown. Unknown is terminal evidence state,
    /// never an open-run state.
    pub const fn is_unknown(self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// Close reason copied byte-for-byte from the terminal operation and kind-3
/// boundary. This is not an outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RunCloseReason {
    /// The scoped agent emitted `RUN_END` (7).
    AgentRunEnd,
    /// The enrolled delegator device forcibly closed the run with
    /// `RUN_CLOSED` (10).
    DeviceRunClosed,
}

impl RunCloseReason {
    /// Wire value in the kind-3 boundary and terminal operation.
    pub const fn code(self) -> u64 {
        match self {
            Self::AgentRunEnd => TERMINAL_RUN_END,
            Self::DeviceRunClosed => TERMINAL_RUN_CLOSED,
        }
    }

    fn from_code(code: u64) -> Option<Self> {
        match code {
            TERMINAL_RUN_END => Some(Self::AgentRunEnd),
            TERMINAL_RUN_CLOSED => Some(Self::DeviceRunClosed),
            _ => None,
        }
    }
}

/// A signature-authenticated extended terminal outcome attestation.
///
/// The companion adapter owns the exact extended wire bytes and cryptographic
/// verification. Server-core receives only this typed evidence shape. `ctx`,
/// `run`, `grant` and `terminal_op` are the exact scope pins; `close_reason`
/// is the kind-3 close reason and `outcome` is the separately signed outcome.
/// The signed-header component list is retained so admission can bind the
/// attestation to the exact agent or delegator-device key evidence without
/// treating a human author or alternate agent signer as terminal evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRunTerminalOutcome {
    /// Terminal signer's signed header.
    pub signed_header: SignedHeader,
    /// Algorithm-bound Key_ID of the public key used by the companion
    /// verifier to authenticate this attestation. This is verifier-produced
    /// metadata, not a field from the companion wire format. It distinguishes
    /// composite algorithms that use the same component keys but derive
    /// different primary key identities.
    pub authenticated_key_id: [u8; 48],
    /// Exact authority scope; must equal the kind-3 boundary `CTX`.
    pub ctx: Ctx,
    /// Exact run identifier.
    pub run: [u8; 16],
    /// Exact grant digest bytes.
    pub grant: Vec<u8>,
    /// Exact terminal-operation digest bytes.
    pub terminal_op: Vec<u8>,
    /// Close reason: 7 or 10. Never an outcome.
    pub close_reason: RunCloseReason,
    /// Terminal outcome: success, failure, partial or unknown.
    pub outcome: RunOutcome,
}

impl SignedRunTerminalOutcome {
    /// Admission gate for the companion evidence. The extended-outcome
    /// capability and the signed-header profile must both be active. This is
    /// not signature verification or enrollment proof; those remain verifier
    /// responsibilities of the companion adapter and certificate lifecycle.
    pub fn admit(&self, active: &ProfileSet, companion_enabled: bool) -> Result<(), RecordError> {
        if !companion_enabled {
            return Err(RecordError::companion_gated());
        }
        self.signed_header.admit(active)
    }
}

/// Exact signer facts for one terminal role. `key_id` is the signer identity
/// named by terminal evidence. `signed_header_key_ids` is the exact component
/// list expected in a signed header for that key: one component for strict
/// ML-DSA and two for a composite default-profile key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalSignerFacts {
    /// Expected terminal signer Key_ID.
    pub key_id: [u8; 48],
    /// Exact signed-header component list expected for that signer.
    pub signed_header_key_ids: Vec<[u8; 48]>,
}

/// Inputs needed to bind terminal evidence and optional signed outcome
/// evidence to one exact closed run.
#[derive(Debug)]
pub struct RunTerminalBindingInput<'a> {
    /// Decoded kind-3 closed-run boundary.
    pub boundary: &'a AgentRun,
    /// Terminal facts at the exact run pre-state.
    pub terminal: TerminalEvidence,
    /// Optional authenticated extended outcome attestation. Its absence yields
    /// unsigned unknown outcome evidence; it never makes the run open.
    pub outcome_attestation: Option<&'a SignedRunTerminalOutcome>,
    /// Whether signed extended terminal outcomes are enabled by the verified
    /// companion capability manifest.
    pub extended_outcomes_enabled: bool,
    /// Active signed-header profiles at acceptance.
    pub active_profiles: &'a ProfileSet,
    /// Current signer facts for the scoped agent.
    pub agent_signer: TerminalSignerFacts,
    /// Current signer facts for the enrolled delegator device.
    pub device_signer: TerminalSignerFacts,
}

/// Whether outcome evidence was signed or merely absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TerminalOutcomeProvenance {
    /// A companion-enabled signed outcome attestation was bound exactly.
    Signed,
    /// No signed outcome attestation was supplied. The effective outcome is unknown.
    Absent,
}

/// Successful terminal binding. `close_reason` and `outcome` are deliberately
/// separate values, and the run remains closed for writing in all cases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunTerminalBinding {
    /// Exact run identifier.
    pub run: [u8; 16],
    /// Exact grant digest bytes.
    pub grant: Vec<u8>,
    /// Exact terminal-operation digest bytes.
    pub terminal_op: Vec<u8>,
    /// Close reason from terminal evidence and the kind-3 boundary.
    pub close_reason: RunCloseReason,
    /// Effective outcome. Absent outcome evidence is unsigned unknown.
    pub outcome: RunOutcome,
    /// Whether the outcome came from signed companion evidence.
    pub outcome_provenance: TerminalOutcomeProvenance,
    /// Terminal signer expected from the close reason.
    pub signer: [u8; 48],
}

impl RunTerminalBinding {
    /// A bound terminal run is closed. Neither success nor failure nor partial
    /// nor unknown outcome evidence opens a write path.
    pub const fn write_permitted(&self) -> bool {
        false
    }

    /// Whether this binding is an open run. It never is: unknown terminal
    /// evidence is not an open run.
    pub const fn is_open_run(&self) -> bool {
        false
    }

    /// Whether the outcome evidence is signed. Unsigned unknown evidence can
    /// close nothing by itself; this value only reports evidence provenance.
    pub const fn outcome_is_signed(&self) -> bool {
        matches!(self.outcome_provenance, TerminalOutcomeProvenance::Signed)
    }
}

/// Exact terminal-binding failure kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RunTerminalBindingErrorKind {
    /// Terminal facts do not match the closed-run boundary or expected signer.
    TerminalEvidenceInvalid,
    /// An agent operation exists after the terminal in the exact pre-state.
    PostTerminalOperation,
    /// Extended outcome evidence was offered while its companion capability is off.
    OutcomeCompanionNotEnabled,
    /// The outcome attestation's signed-header profile is inactive.
    OutcomeProfileNotEnabled,
    /// The outcome attestation does not name the exact run/grant/terminal/scope.
    OutcomeScopeMismatch,
    /// The outcome attestation's close reason differs from the close reason.
    OutcomeCloseMismatch,
    /// The outcome attestation was not signed by the required terminal role.
    OutcomeSignerMismatch,
}

impl RunTerminalBindingErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::TerminalEvidenceInvalid => "ERR_RUN_TERMINAL_EVIDENCE_INVALID",
            Self::PostTerminalOperation => "ERR_RUN_TERMINAL_POST_TERMINAL_OPERATION",
            Self::OutcomeCompanionNotEnabled => "ERR_RUN_TERMINAL_OUTCOME_NOT_ENABLED",
            Self::OutcomeProfileNotEnabled => "ERR_RUN_TERMINAL_OUTCOME_PROFILE_NOT_ENABLED",
            Self::OutcomeScopeMismatch => "ERR_RUN_TERMINAL_OUTCOME_SCOPE_MISMATCH",
            Self::OutcomeCloseMismatch => "ERR_RUN_TERMINAL_OUTCOME_CLOSE_MISMATCH",
            Self::OutcomeSignerMismatch => "ERR_RUN_TERMINAL_OUTCOME_SIGNER_MISMATCH",
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::TerminalEvidenceInvalid
            | Self::OutcomeScopeMismatch
            | Self::OutcomeCloseMismatch => ErrorClass::InvalidInput,
            Self::PostTerminalOperation => ErrorClass::Conflict,
            Self::OutcomeCompanionNotEnabled | Self::OutcomeProfileNotEnabled => ErrorClass::Policy,
            Self::OutcomeSignerMismatch => ErrorClass::Authorization,
        }
    }
}

/// Binding refusal with a stable field and verification position.
///
/// Positions are ordinal verification positions, not wire offsets: 0 terminal
/// facts, 1 companion/profile admission, 2 outcome scope binding, 3 outcome
/// signer binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunTerminalBindingError {
    /// What failed.
    pub kind: RunTerminalBindingErrorKind,
    /// Decisive field or comparison.
    pub field: &'static str,
    /// Stable verification position.
    pub position: usize,
    /// Exact codec/profile refusal for admission, when applicable.
    pub record_error: Option<RecordError>,
}

impl RunTerminalBindingError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    /// Broad canonical error class.
    pub const fn class(&self) -> ErrorClass {
        self.kind.class()
    }
}

impl fmt::Display for RunTerminalBindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at verification position {} ({})",
            self.code(),
            self.position,
            self.field
        )?;
        if let Some(error) = self.record_error {
            write!(f, ": {error}")?;
        }
        Ok(())
    }
}

impl std::error::Error for RunTerminalBindingError {}

fn binding_error(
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

const POSITION_TERMINAL: usize = 0;
const POSITION_OUTCOME_ADMISSION: usize = 1;
const POSITION_OUTCOME_SCOPE: usize = 2;
const POSITION_OUTCOME_SIGNER: usize = 3;

fn expected_signer<'a>(
    close_reason: RunCloseReason,
    input: &'a RunTerminalBindingInput<'_>,
) -> &'a TerminalSignerFacts {
    match close_reason {
        RunCloseReason::AgentRunEnd => &input.agent_signer,
        RunCloseReason::DeviceRunClosed => &input.device_signer,
    }
}

/// Binds terminal facts and optional signed outcome evidence to one exact
/// closed run. The result never denotes an open run and never permits a write.
pub fn bind_run_terminal(
    input: RunTerminalBindingInput<'_>,
) -> Result<RunTerminalBinding, RunTerminalBindingError> {
    let Some(close_reason) = RunCloseReason::from_code(input.terminal.close_type) else {
        return Err(binding_error(
            RunTerminalBindingErrorKind::TerminalEvidenceInvalid,
            "closeType",
            POSITION_TERMINAL,
        ));
    };
    if input.terminal.close_type != input.boundary.terminal_type {
        return Err(binding_error(
            RunTerminalBindingErrorKind::TerminalEvidenceInvalid,
            "boundary.terminalType",
            POSITION_TERMINAL,
        ));
    }
    let signer = expected_signer(close_reason, &input);
    if input.terminal.signer != signer.key_id {
        return Err(binding_error(
            RunTerminalBindingErrorKind::TerminalEvidenceInvalid,
            "signer",
            POSITION_TERMINAL,
        ));
    }
    if input.terminal.post_terminal_agent_operations != 0 {
        return Err(binding_error(
            RunTerminalBindingErrorKind::PostTerminalOperation,
            "postTerminalAgentOperations",
            POSITION_TERMINAL,
        ));
    }

    let (outcome, outcome_provenance) = if let Some(attestation) = input.outcome_attestation {
        if !input.extended_outcomes_enabled {
            return Err(binding_error(
                RunTerminalBindingErrorKind::OutcomeCompanionNotEnabled,
                "extendedOutcomesEnabled",
                POSITION_OUTCOME_ADMISSION,
            ));
        }
        if let Err(error) = attestation.admit(input.active_profiles, true) {
            return Err(RunTerminalBindingError {
                kind: RunTerminalBindingErrorKind::OutcomeProfileNotEnabled,
                field: "signedHeader.profile",
                position: POSITION_OUTCOME_ADMISSION,
                record_error: Some(error),
            });
        }
        if attestation.ctx != input.boundary.ctx
            || attestation.run != input.boundary.run
            || attestation.grant != input.boundary.grant
            || attestation.terminal_op != input.boundary.terminal_op
        {
            return Err(binding_error(
                RunTerminalBindingErrorKind::OutcomeScopeMismatch,
                "run/grant/terminalOp/ctx",
                POSITION_OUTCOME_SCOPE,
            ));
        }
        if attestation.close_reason != close_reason {
            return Err(binding_error(
                RunTerminalBindingErrorKind::OutcomeCloseMismatch,
                "closeReason",
                POSITION_OUTCOME_SCOPE,
            ));
        }
        if attestation.authenticated_key_id != signer.key_id {
            return Err(binding_error(
                RunTerminalBindingErrorKind::OutcomeSignerMismatch,
                "authenticatedKeyId",
                POSITION_OUTCOME_SIGNER,
            ));
        }
        if attestation.signed_header.key_ids != signer.signed_header_key_ids {
            return Err(binding_error(
                RunTerminalBindingErrorKind::OutcomeSignerMismatch,
                "signedHeader.keyIds",
                POSITION_OUTCOME_SIGNER,
            ));
        }
        (attestation.outcome, TerminalOutcomeProvenance::Signed)
    } else {
        (RunOutcome::Unknown, TerminalOutcomeProvenance::Absent)
    };

    Ok(RunTerminalBinding {
        run: input.boundary.run,
        grant: input.boundary.grant.clone(),
        terminal_op: input.boundary.terminal_op.clone(),
        close_reason,
        outcome,
        outcome_provenance,
        signer: signer.key_id,
    })
}

/// Inputs for terminal-bound closed-run admission.
#[derive(Debug)]
pub struct RunTerminalAdmissionInput<'a> {
    /// Complete task-4.28 closed-run admission input.
    pub admission: ClosedRunAdmissionInput<'a>,
    /// Optional authenticated companion outcome attestation for the same terminal.
    pub outcome_attestation: Option<&'a SignedRunTerminalOutcome>,
    /// Whether companion extended outcomes are enabled.
    pub extended_outcomes_enabled: bool,
    /// Active signed-header profiles at acceptance.
    pub active_profiles: &'a ProfileSet,
    /// Current signer facts for the scoped agent.
    pub agent_signer: TerminalSignerFacts,
    /// Current signer facts for the enrolled delegator device.
    pub device_signer: TerminalSignerFacts,
}

/// Result of terminal-bound admission. Only a first consuming land carries a
/// fresh terminal binding; exact retry and non-consuming dispositions are the
/// underlying task-4.28 result unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunTerminalAdmission {
    /// Underlying closed-run transition.
    pub transition: ClosedRunTransition,
    /// Terminal binding validated before first consumption.
    pub terminal: Option<RunTerminalBinding>,
}

/// Admission failure: either prior closed-run admission or terminal binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunTerminalAdmissionError {
    /// Task-4.28 consumption/admission failure, preserving its exact position.
    Admission(ClosedRunAdmissionError),
    /// Terminal/outcome binding failure before a first consumption.
    Binding(RunTerminalBindingError),
}

impl RunTerminalAdmissionError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Admission(error) => error.code(),
            Self::Binding(error) => error.code(),
        }
    }

    /// Broad canonical error class.
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::Admission(error) => match error.kind {
                ClosedRunAdmissionErrorKind::MalformedInput
                | ClosedRunAdmissionErrorKind::GuardMismatch
                | ClosedRunAdmissionErrorKind::ScopeMismatch
                | ClosedRunAdmissionErrorKind::NotDeviceSubmission
                | ClosedRunAdmissionErrorKind::DelegationWindow
                | ClosedRunAdmissionErrorKind::TerminalEvidenceInvalid => ErrorClass::InvalidInput,
                ClosedRunAdmissionErrorKind::SignerMismatch
                | ClosedRunAdmissionErrorKind::DelegationRevoked
                | ClosedRunAdmissionErrorKind::KeyNotValid { .. } => ErrorClass::Authorization,
                ClosedRunAdmissionErrorKind::PostTerminalOperation
                | ClosedRunAdmissionErrorKind::RunAlreadyConsumed { .. }
                | ClosedRunAdmissionErrorKind::ConflictingTerminal { .. }
                | ClosedRunAdmissionErrorKind::ApplyConflict
                | ClosedRunAdmissionErrorKind::RebuildConflict => ErrorClass::Conflict,
            },
            Self::Binding(error) => error.class(),
        }
    }
}

impl fmt::Display for RunTerminalAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(error) => write!(f, "{error}"),
            Self::Binding(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for RunTerminalAdmissionError {}

/// Compare-before-mutate closed-run transition with terminal outcome binding.
///
/// Ordering preserves task 4.28 exactly: held/prepared/vetoed/timed-out and
/// pre-HWM-abort inputs do not consume, exact retry returns the originally
/// stored outcome, and durable 409 conflicts are classified by the admission
/// reducer before fresh outcome evidence is evaluated. The operation is pure;
/// a binding failure after a `Consume` plan is calculated leaves the input
/// index unchanged.
pub fn transition_run_terminal(
    index: &ClosedRunAdmission,
    input: RunTerminalAdmissionInput<'_>,
) -> Result<RunTerminalAdmission, RunTerminalAdmissionError> {
    let terminal = input.admission.terminal;
    let boundary = input.admission.boundary;
    let agent_key_id = input.admission.agent.key_id;
    let submission_device = input.admission.submission_device;
    let transition = index
        .transition(input.admission)
        .map_err(RunTerminalAdmissionError::Admission)?;
    if !matches!(transition, ClosedRunTransition::Consume(_)) {
        return Ok(RunTerminalAdmission {
            transition,
            terminal: None,
        });
    }
    if input.agent_signer.key_id != agent_key_id
        || input.device_signer.key_id != submission_device.key_id
        || input.device_signer.signed_header_key_ids != submission_device.signed_header_key_ids
    {
        return Err(RunTerminalAdmissionError::Binding(binding_error(
            RunTerminalBindingErrorKind::TerminalEvidenceInvalid,
            "signerFacts",
            POSITION_TERMINAL,
        )));
    }
    let binding = bind_run_terminal(RunTerminalBindingInput {
        boundary,
        terminal,
        outcome_attestation: input.outcome_attestation,
        extended_outcomes_enabled: input.extended_outcomes_enabled,
        active_profiles: input.active_profiles,
        agent_signer: input.agent_signer,
        device_signer: input.device_signer,
    })
    .map_err(RunTerminalAdmissionError::Binding)?;
    Ok(RunTerminalAdmission {
        transition,
        terminal: Some(binding),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::config::Profile;
    use pqvcs_server_foundation::rec_codec::{HashAlg, RecordErrorKind};

    // Feature: m4-server-core, Property AT-16/AT-17/AT-20: run terminals bind outcomes separately from close reasons

    use crate::closed_run_admission::{
        ClosedRunAdmissionErrorKind, ClosedRunAgentFacts, RunAttemptDisposition,
    };
    use pqvcs_server_foundation::rec_codec::{Ctx, TypedId};
    use pqvcs_server_foundation::time::TimeIntervalMs;
    use pqvcs_server_identity::action_v2::{ActionV2, Scope};
    use pqvcs_server_identity::delegation_v2::{
        ActionType, AgentKey, Ctx as DelegationCtx, DelegationScope, DelegationV2,
        SignatureAlgorithm, SignedHeader as DelegationHeader,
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
        fn admission_input(
            &self,
            disposition: RunAttemptDisposition,
        ) -> ClosedRunAdmissionInput<'_> {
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
        let signed_unknown =
            bind_run_terminal(fixture.binding_input(Some(&record), &active)).unwrap();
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
        wrong_primary_id.signed_header.algorithm =
            b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512".to_vec();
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
}
