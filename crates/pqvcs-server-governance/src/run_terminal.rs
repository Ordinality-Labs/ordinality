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

    #[doc(hidden)]
    pub fn from_code(code: u64) -> Option<Self> {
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
