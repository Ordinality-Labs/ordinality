//! Sans-I/O closed-run consumption admission.
//!
//! This reducer owns the one-use closed-run consumption key and the exclusive
//! `(domain, repo, run, grant)` terminal slot for a device-attributed agent
//! Land. The canonical key is exactly
//! `D(domain)||D(repo)||D(run)||ID(grant)||ID(terminalOp)`, encoded with the
//! repository native hash. The terminal slot is the same tuple without
//! `terminalOp`; it prevents two different terminals for one run grant from
//! creating two consumption keys.
//!
//! The complete agent/delegation evidence guard is task 2.13 and remains a
//! prerequisite. This module rechecks the current delegator-device/agent scope
//! facts at the exact acceptance pre-state, binds the successful guard verdict
//! to the same canonical key, and then compares before mutation. Exact retry
//! of the same action ID returns the originally stored outcome without another
//! consumption. A different action ID at the same terminal is
//! `RunAlreadyConsumed`; a different terminal for the same run grant is a
//! conflicting terminal. Both are durable-conflict outcomes mapped by adapters
//! to HTTP 409 with state error `RunAlreadyConsumed`.
//!
//! Only `Land` consumes. Held, prepared, vetoed, timed-out and pre-HWM abort
//! inputs are explicit no-consumption transitions, independent of every other
//! candidate fact. The actual compare-and-HWM
//! storage atomicity is owned by task 3.20; this type is deliberately sans-I/O
//! and exposes `apply`/`rebuild` as deterministic state transitions for that
//! serialized owner. Idempotency-token payload equality and the HTTP 422
//! mismatch are composed upstream in task 3.19; this reducer receives the
//! resulting canonical action identity. Exact retry returns the stored original
//! outcome even when the grant or keys have since expired or been revoked:
//! later validity changes never refund or erase the consumption.

use std::collections::BTreeMap;
use std::fmt;

use crate::observed_run_recorder::MATCHES_DEVICE_BOUNDARY;
use pqvcs_server_foundation::rec_codec::{put_b, HashAlg, RecordError, TypedId};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_identity::action_v2::ActionV2;
use pqvcs_server_identity::agentrun::{AgentRun, TERMINAL_RUN_CLOSED, TERMINAL_RUN_END};
use pqvcs_server_identity::delegation_v2::{ActionType, DelegationV2};
use pqvcs_server_identity::run_delegation_guard::{DeviceKeyFacts, GuardVerdict, TerminalEvidence};

/// HTTP status for both terminal conflicts and second consumption.
pub const RUN_ALREADY_CONSUMED_HTTP_STATUS: u16 = 409;
/// Exact durable state-error label required for those conflicts.
pub const RUN_ALREADY_CONSUMED_STATE_ERROR: &str = "RunAlreadyConsumed";
/// Attribution of a device-submitted closed-run Land.
pub const SIGNED_BY_DEVICE_FOR_AGENT: &str = "SignedByDeviceForAgent";

const POSITION_KEY: usize = 0;
#[doc(hidden)]
pub const POSITION_GUARD: usize = 1;
#[doc(hidden)]
pub const POSITION_SHAPE: usize = 2;
#[doc(hidden)]
pub const POSITION_SCOPE: usize = 3;
#[doc(hidden)]
pub const POSITION_CURRENT: usize = 4;
#[doc(hidden)]
pub const POSITION_DEVICE: usize = 5;
#[doc(hidden)]
pub const POSITION_TERMINAL: usize = 6;
#[doc(hidden)]
pub const POSITION_CONSUMPTION: usize = 7;
#[doc(hidden)]
pub const POSITION_APPLY: usize = 8;

fn error(
    kind: ClosedRunAdmissionErrorKind,
    field: &'static str,
    position: usize,
) -> ClosedRunAdmissionError {
    ClosedRunAdmissionError {
        kind,
        field,
        position,
    }
}

/// Exclusive terminal scope `(domain, repo, run, grant)`.
///
/// `native` is part of the typed grant ID semantics: the raw grant digest is
/// interpreted under this algorithm. The canonical preimage is
/// `D(domain)||D(repo)||D(run)||ID(grant)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RunTerminalScope {
    /// Authority domain identifier.
    pub domain: [u8; 16],
    /// Repository identifier.
    pub repo: [u8; 16],
    /// Exact run identifier.
    pub run: [u8; 16],
    /// Repository native hash used for the grant ID.
    pub native: HashAlg,
    /// Raw grant digest bytes.
    pub grant: Vec<u8>,
}

impl RunTerminalScope {
    /// Canonical terminal-slot preimage bytes.
    pub fn preimage(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        put_b(&mut out, &self.domain)?;
        put_b(&mut out, &self.repo)?;
        put_b(&mut out, &self.run)?;
        put_b(&mut out, self.native.name())?;
        put_b(&mut out, &self.grant)?;
        Ok(out)
    }
}

/// Canonical one-use key `(domain, repo, run, grant, terminalOp)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClosedRunConsumptionKey {
    /// Exclusive terminal scope.
    pub scope: RunTerminalScope,
    /// Raw terminal-operation digest bytes.
    pub terminal_op: Vec<u8>,
}

impl ClosedRunConsumptionKey {
    /// Canonical consumption-key preimage bytes.
    pub fn preimage(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = self.scope.preimage()?;
        put_b(&mut out, self.scope.native.name())?;
        put_b(&mut out, &self.terminal_op)?;
        Ok(out)
    }
}

/// Stored consumption fact `(key, ID(action), Jseq)` plus the caller-owned
/// request outcome discriminator.
///
/// The core deliberately does not interpret `request_outcome`: FD-02 branch
/// visibility is owned by the delivery adapter. Whatever outcome discriminator
/// was stored with the winning land is returned byte-for-byte on exact retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosedRunConsumptionRecord {
    /// Canonical one-use key.
    pub key: ClosedRunConsumptionKey,
    /// Typed ID of the exact canonical action payload.
    pub action_id: TypedId,
    /// Authority-journal sequence at which the land was accepted.
    pub journal_seq: u64,
    /// Adapter-owned outcome discriminator stored with the first consumption.
    pub request_outcome: u64,
}

impl ClosedRunConsumptionRecord {
    /// Attribution reported for this land. It is always device-for-agent; the
    /// device's broader path, verb or budget power is never inherited.
    pub const fn attribution(&self) -> &'static str {
        SIGNED_BY_DEVICE_FOR_AGENT
    }

    /// Strongest observation assurance this reducer may report.
    pub const fn assurance(&self) -> &'static str {
        MATCHES_DEVICE_BOUNDARY
    }

    /// Whether this record is independent observation. Cooperative device
    /// evidence never satisfies that stronger assurance claim.
    pub const fn independent_observation(&self) -> bool {
        false
    }
}

/// Planned first consumption returned by the pure transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosedRunConsumptionPlan {
    /// Record to insert under both indexes.
    #[doc(hidden)]
    pub record: ClosedRunConsumptionRecord,
    /// Canonical one-use-key bytes.
    #[doc(hidden)]
    pub key_preimage: Vec<u8>,
    /// Canonical exclusive-terminal-slot bytes.
    terminal_preimage: Vec<u8>,
}

impl ClosedRunConsumptionPlan {
    /// Accepted record for persistence by the serialized owner.
    pub fn record(&self) -> &ClosedRunConsumptionRecord {
        &self.record
    }
    /// Canonical key preimage for persistence or audit.
    pub fn key_preimage(&self) -> &[u8] {
        &self.key_preimage
    }
    /// Canonical terminal-slot preimage for persistence or audit.
    pub fn terminal_preimage(&self) -> &[u8] {
        &self.terminal_preimage
    }
}

/// Attempt disposition presented to closed-run admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RunAttemptDisposition {
    /// A serialized land candidate that may consume the run.
    Land,
    /// The attempt is held and must not consume.
    Held,
    /// The attempt is only prepared and must not consume.
    Prepared,
    /// The attempt was vetoed and must not consume.
    Vetoed,
    /// The attempt timed out and must not consume.
    TimedOut,
    /// The attempt aborted before the HWM compare/commit and must not consume.
    PreHwmAbort,
}

impl RunAttemptDisposition {
    /// Whether this disposition may consume a run.
    pub const fn consumes(self) -> bool {
        matches!(self, Self::Land)
    }

    const fn non_consumption(self) -> Option<ClosedRunNonConsumption> {
        match self {
            Self::Land => None,
            Self::Held => Some(ClosedRunNonConsumption::Held),
            Self::Prepared => Some(ClosedRunNonConsumption::Prepared),
            Self::Vetoed => Some(ClosedRunNonConsumption::Vetoed),
            Self::TimedOut => Some(ClosedRunNonConsumption::TimedOut),
            Self::PreHwmAbort => Some(ClosedRunNonConsumption::PreHwmAbort),
        }
    }
}

/// Exact reason a transition left consumption unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClosedRunNonConsumption {
    /// Held input.
    Held,
    /// Prepared input.
    Prepared,
    /// Vetoed input.
    Vetoed,
    /// Timed-out input.
    TimedOut,
    /// Aborted before HWM compare/commit.
    PreHwmAbort,
}

/// Pure admission decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosedRunTransition {
    /// First valid consumption; the serialized HWM owner may apply this plan.
    Consume(ClosedRunConsumptionPlan),
    /// Exact action-ID retry; returns the originally stored record and mutates nothing.
    Retry(ClosedRunConsumptionRecord),
    /// A non-land attempt state; consumption remains unchanged.
    NotConsumed(ClosedRunNonConsumption),
}

/// Current agent-key facts at the exact acceptance pre-state.
///
/// `key_id` must be derived by the caller from the agent public key carried in
/// the delegation. This reducer cannot rederive that digest without making the
/// key-derivation algorithm part of this interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosedRunAgentFacts {
    /// Key_ID derived from the delegation's agent public key.
    pub key_id: [u8; 48],
    /// Whether the key was enrolled before the run started.
    pub enrolled_before_run: bool,
    /// Whether the key is active at the exact acceptance pre-state.
    pub active_at_acceptance: bool,
}

/// Inputs for one closed-run admission transition.
#[derive(Debug, Clone)]
pub struct ClosedRunAdmissionInput<'a> {
    /// Device-signed candidate `action/v2` Land.
    pub action: &'a ActionV2,
    /// Typed ID of the exact canonical action payload. Signature-byte variants
    /// of the same canonical payload must therefore select the same ID.
    pub action_id: &'a TypedId,
    /// Exact delegation grant being consumed.
    pub delegation: &'a DelegationV2,
    /// Native digest bytes of that exact delegation payload (`grantID`).
    pub grant_id: &'a [u8],
    /// Device-signed kind-3 closed-run boundary.
    pub boundary: &'a AgentRun,
    /// Successful task-2.13 guard verdict for the same candidate and boundary.
    pub guard: Option<&'a GuardVerdict>,
    /// Current facts for the enrolled delegator device submitting the land.
    pub submission_device: &'a DeviceKeyFacts,
    /// Current facts for the scoped agent key.
    pub agent: ClosedRunAgentFacts,
    /// Whether an ordered revocation of this grant exists at the acceptance pre-state.
    pub delegation_revoked_at_acceptance: bool,
    /// Terminal facts from the exact run pre-state.
    pub terminal: TerminalEvidence,
    /// Signed acceptance interval.
    pub acceptance: TimeIntervalMs,
    /// Attempt disposition. Only `Land` can consume.
    pub disposition: RunAttemptDisposition,
    /// Authority-journal sequence assigned to this accepted land.
    pub journal_seq: u64,
    /// Adapter-owned outcome discriminator stored with the first consumption.
    pub request_outcome: u64,
    /// Repository native hash algorithm.
    pub native_hash: HashAlg,
}

/// Key role in a current-validity refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClosedRunKeyRole {
    /// Enrolled delegator device.
    DelegatorDevice,
    /// Scoped agent key.
    Agent,
}

/// Exact closed-run admission failure kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosedRunAdmissionErrorKind {
    /// A width or typed-ID invariant is malformed.
    MalformedInput,
    /// The successful guard verdict does not bind this exact canonical key.
    GuardMismatch,
    /// The action, grant, delegation and boundary do not name one exact scope.
    ScopeMismatch,
    /// The candidate is not the required device-attributed land shape.
    NotDeviceSubmission,
    /// The submitting device does not match the action, delegation or signed header.
    SignerMismatch,
    /// The grant is revoked at the exact acceptance pre-state.
    DelegationRevoked,
    /// The delegation validity interval does not cover the acceptance interval.
    DelegationWindow,
    /// A delegator-device or agent key is not currently enrolled/active/valid.
    KeyNotValid {
        /// Key role that failed current validation.
        role: ClosedRunKeyRole,
    },
    /// Terminal evidence is internally inconsistent or has the wrong signer.
    TerminalEvidenceInvalid,
    /// An agent operation or agent-signed land exists after the terminal.
    PostTerminalOperation,
    /// A different action ID attempted to consume the same terminal.
    RunAlreadyConsumed {
        /// Winning action ID.
        existing_action_id: TypedId,
        /// Attempted action ID.
        attempted_action_id: TypedId,
    },
    /// A different terminal attempted to consume the same `(domain,repo,run,grant)`.
    ConflictingTerminal {
        /// Winning terminal-operation digest.
        existing_terminal_op: Vec<u8>,
        /// Attempted terminal-operation digest.
        attempted_terminal_op: Vec<u8>,
    },
    /// The apply-time compare failed; the winning record was not overwritten.
    ApplyConflict,
    /// Replay/rebuild input attempted to install a conflicting consumption.
    RebuildConflict,
}

impl ClosedRunAdmissionErrorKind {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput => "ERR_CLOSED_RUN_MALFORMED",
            Self::GuardMismatch => "ERR_CLOSED_RUN_GUARD_MISMATCH",
            Self::ScopeMismatch => "ERR_CLOSED_RUN_SCOPE_MISMATCH",
            Self::NotDeviceSubmission => "ERR_CLOSED_RUN_NOT_DEVICE_SUBMISSION",
            Self::SignerMismatch => "ERR_CLOSED_RUN_SIGNER_MISMATCH",
            Self::DelegationRevoked => "ERR_CLOSED_RUN_DELEGATION_REVOKED",
            Self::DelegationWindow => "ERR_CLOSED_RUN_DELEGATION_WINDOW",
            Self::KeyNotValid { .. } => "ERR_CLOSED_RUN_KEY_NOT_VALID",
            Self::TerminalEvidenceInvalid => "ERR_CLOSED_RUN_TERMINAL_EVIDENCE_INVALID",
            Self::PostTerminalOperation => "ERR_CLOSED_RUN_POST_TERMINAL_OPERATION",
            Self::RunAlreadyConsumed { .. } => "ERR_CLOSED_RUN_ALREADY_CONSUMED",
            Self::ConflictingTerminal { .. } => "ERR_CLOSED_RUN_CONFLICTING_TERMINAL",
            Self::ApplyConflict => "ERR_CLOSED_RUN_APPLY_CONFLICT",
            Self::RebuildConflict => "ERR_CLOSED_RUN_REBUILD_CONFLICT",
        }
    }

    /// Whether this kind is the durable `409 RunAlreadyConsumed` conflict family.
    pub const fn is_consumption_conflict(&self) -> bool {
        matches!(
            self,
            Self::RunAlreadyConsumed { .. } | Self::ConflictingTerminal { .. }
        )
    }
}

/// Admission refusal with the decisive verification position.
///
/// Positions are stable ordinal positions in this reducer's verification
/// order, not byte offsets in a wire record: 0 key form, 1 guard binding, 2
/// device-submission shape, 3 scope binding, 4 current grant/key scope, 5
/// submitting-device binding, 6 terminal evidence, 7 consumption compare, and
/// 8 apply/rebuild compare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosedRunAdmissionError {
    /// What failed.
    pub kind: ClosedRunAdmissionErrorKind,
    /// Decisive field or comparison.
    pub field: &'static str,
    /// Stable verification position described above.
    pub position: usize,
}

impl ClosedRunAdmissionError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        self.kind.code()
    }

    /// HTTP status for the consumption-conflict family, otherwise none.
    pub const fn conflict_http_status(&self) -> Option<u16> {
        if self.kind.is_consumption_conflict() {
            Some(RUN_ALREADY_CONSUMED_HTTP_STATUS)
        } else {
            None
        }
    }

    /// Exact durable state-error label for the consumption-conflict family.
    pub const fn conflict_state_error(&self) -> Option<&'static str> {
        if self.kind.is_consumption_conflict() {
            Some(RUN_ALREADY_CONSUMED_STATE_ERROR)
        } else {
            None
        }
    }
}

impl fmt::Display for ClosedRunAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at verification position {} ({})",
            self.code(),
            self.position,
            self.field
        )
    }
}

impl std::error::Error for ClosedRunAdmissionError {}

fn typed_id_matches(id: &TypedId, native: HashAlg) -> bool {
    id.alg == native && id.digest.len() == native.width()
}

fn key_pair(
    boundary: &AgentRun,
    grant_id: &[u8],
    native: HashAlg,
) -> Result<(RunTerminalScope, ClosedRunConsumptionKey, Vec<u8>, Vec<u8>), ClosedRunAdmissionError>
{
    let width = native.width();
    if grant_id.len() != width {
        return Err(error(
            ClosedRunAdmissionErrorKind::MalformedInput,
            "grantID",
            POSITION_KEY,
        ));
    }
    if boundary.grant.len() != width {
        return Err(error(
            ClosedRunAdmissionErrorKind::MalformedInput,
            "boundary.grantID",
            POSITION_KEY,
        ));
    }
    if boundary.terminal_op.len() != width {
        return Err(error(
            ClosedRunAdmissionErrorKind::MalformedInput,
            "terminalOp",
            POSITION_KEY,
        ));
    }
    let Some(repo) = boundary.ctx.repo else {
        return Err(error(
            ClosedRunAdmissionErrorKind::ScopeMismatch,
            "ctx.repo",
            POSITION_KEY,
        ));
    };
    let scope = RunTerminalScope {
        domain: boundary.ctx.domain,
        repo,
        run: boundary.run,
        native,
        grant: boundary.grant.clone(),
    };
    let key = ClosedRunConsumptionKey {
        scope,
        terminal_op: boundary.terminal_op.clone(),
    };
    let boundary_preimage = boundary.consumption_key(native).map_err(|_| {
        error(
            ClosedRunAdmissionErrorKind::MalformedInput,
            "consumptionKey",
            POSITION_KEY,
        )
    })?;
    let key_preimage = key.preimage().map_err(|_| {
        error(
            ClosedRunAdmissionErrorKind::MalformedInput,
            "consumptionKey",
            POSITION_KEY,
        )
    })?;
    if key_preimage != boundary_preimage {
        return Err(error(
            ClosedRunAdmissionErrorKind::MalformedInput,
            "consumptionKey",
            POSITION_KEY,
        ));
    }
    let terminal_preimage = key.scope.preimage().map_err(|_| {
        error(
            ClosedRunAdmissionErrorKind::MalformedInput,
            "terminalKey",
            POSITION_KEY,
        )
    })?;
    Ok((key.scope.clone(), key, key_preimage, terminal_preimage))
}

fn check_key_form(
    input: &ClosedRunAdmissionInput<'_>,
) -> Result<(RunTerminalScope, ClosedRunConsumptionKey, Vec<u8>, Vec<u8>), ClosedRunAdmissionError>
{
    if !typed_id_matches(input.action_id, input.native_hash) {
        return Err(error(
            ClosedRunAdmissionErrorKind::MalformedInput,
            "actionID",
            POSITION_KEY,
        ));
    }
    key_pair(input.boundary, input.grant_id, input.native_hash)
}

fn check_guard(
    input: &ClosedRunAdmissionInput<'_>,
    key_preimage: &[u8],
) -> Result<(), ClosedRunAdmissionError> {
    let Some(guard) = input.guard else {
        return Err(error(
            ClosedRunAdmissionErrorKind::GuardMismatch,
            "guard",
            POSITION_GUARD,
        ));
    };
    if !matches!(guard.policy_level, 2..=4) {
        return Err(error(
            ClosedRunAdmissionErrorKind::GuardMismatch,
            "policyLevel",
            POSITION_GUARD,
        ));
    }
    if !guard.content_available {
        return Err(error(
            ClosedRunAdmissionErrorKind::GuardMismatch,
            "contentAvailable",
            POSITION_GUARD,
        ));
    }
    if guard.consumption_key_preimage != key_preimage {
        return Err(error(
            ClosedRunAdmissionErrorKind::GuardMismatch,
            "consumptionKey",
            POSITION_GUARD,
        ));
    }
    if guard.guarded_action != *input.action
        || guard.guarded_boundary != *input.boundary
        || guard.guarded_acceptance != input.acceptance
    {
        return Err(error(
            ClosedRunAdmissionErrorKind::GuardMismatch,
            "candidate",
            POSITION_GUARD,
        ));
    }
    Ok(())
}

fn check_device_shape(input: &ClosedRunAdmissionInput<'_>) -> Result<(), ClosedRunAdmissionError> {
    if input.action.action_type != ActionType::Land.code()
        || !input.action.delegation.is_empty()
        || !input.action.run.is_empty()
    {
        return Err(error(
            ClosedRunAdmissionErrorKind::NotDeviceSubmission,
            "action",
            POSITION_SHAPE,
        ));
    }
    Ok(())
}

fn check_scope(input: &ClosedRunAdmissionInput<'_>) -> Result<(), ClosedRunAdmissionError> {
    let Some(scope) = input.delegation.scopes.first() else {
        return Err(error(
            ClosedRunAdmissionErrorKind::MalformedInput,
            "delegation.scopes",
            POSITION_SCOPE,
        ));
    };
    if input.delegation.scopes.len() != 1 {
        return Err(error(
            ClosedRunAdmissionErrorKind::MalformedInput,
            "delegation.scopes",
            POSITION_SCOPE,
        ));
    }
    let delegation = input.delegation;
    let boundary = input.boundary;
    let action = input.action;
    let scope_ok = delegation.run_id.len() == 16
        && delegation.run_id.as_slice() == boundary.run.as_slice()
        && boundary.grant == input.grant_id
        && scope.repo_id == delegation.ctx.repo
        && action.scope.repo_id == scope.repo_id
        && boundary.ctx.domain == delegation.ctx.domain
        && boundary.ctx.journal == delegation.ctx.journal
        && boundary.ctx.repo == Some(scope.repo_id)
        && boundary.ctx.target_log == delegation.ctx.target_log
        && boundary.ctx.policy_epoch == delegation.ctx.policy_epoch
        && action.domain == delegation.ctx.domain
        && action.repo_log == delegation.ctx.target_log
        && action.device_or_workload == delegation.workload_id;
    if !scope_ok {
        return Err(error(
            ClosedRunAdmissionErrorKind::ScopeMismatch,
            "delegator-device/agent scope",
            POSITION_SCOPE,
        ));
    }
    Ok(())
}

fn check_current_scope(input: &ClosedRunAdmissionInput<'_>) -> Result<(), ClosedRunAdmissionError> {
    if input.delegation_revoked_at_acceptance {
        return Err(error(
            ClosedRunAdmissionErrorKind::DelegationRevoked,
            "grant",
            POSITION_CURRENT,
        ));
    }
    if input.delegation.not_before_ms > input.acceptance.start_ms()
        || input.acceptance.end_ms() >= input.delegation.expiry_ms
    {
        return Err(error(
            ClosedRunAdmissionErrorKind::DelegationWindow,
            "acceptance",
            POSITION_CURRENT,
        ));
    }
    if !input.agent.enrolled_before_run || !input.agent.active_at_acceptance {
        return Err(error(
            ClosedRunAdmissionErrorKind::KeyNotValid {
                role: ClosedRunKeyRole::Agent,
            },
            "agentKey",
            POSITION_CURRENT,
        ));
    }
    if !input.submission_device.enrolled_before_run
        || !input.submission_device.active_at_land
        || input.acceptance.end_ms() >= input.submission_device.not_after_ms
    {
        return Err(error(
            ClosedRunAdmissionErrorKind::KeyNotValid {
                role: ClosedRunKeyRole::DelegatorDevice,
            },
            "submissionDevice",
            POSITION_CURRENT,
        ));
    }
    Ok(())
}

fn check_submitting_device(
    input: &ClosedRunAdmissionInput<'_>,
) -> Result<(), ClosedRunAdmissionError> {
    if input.submission_device.key_id != input.delegation.delegator
        || input.action.actor_key != input.submission_device.key_id
        || input.action.signed_header.key_ids != input.submission_device.signed_header_key_ids
    {
        return Err(error(
            ClosedRunAdmissionErrorKind::SignerMismatch,
            "submissionDevice",
            POSITION_DEVICE,
        ));
    }
    Ok(())
}

fn check_terminal(input: &ClosedRunAdmissionInput<'_>) -> Result<(), ClosedRunAdmissionError> {
    let expected_signer = match input.terminal.close_type {
        TERMINAL_RUN_END => input.agent.key_id,
        TERMINAL_RUN_CLOSED => input.submission_device.key_id,
        _ => {
            return Err(error(
                ClosedRunAdmissionErrorKind::TerminalEvidenceInvalid,
                "closeType",
                POSITION_TERMINAL,
            ))
        }
    };
    if input.terminal.signer != expected_signer {
        return Err(error(
            ClosedRunAdmissionErrorKind::TerminalEvidenceInvalid,
            "signer",
            POSITION_TERMINAL,
        ));
    }
    if input.terminal.close_type != input.boundary.terminal_type {
        return Err(error(
            ClosedRunAdmissionErrorKind::TerminalEvidenceInvalid,
            "boundary.terminalType",
            POSITION_TERMINAL,
        ));
    }
    if input.terminal.post_terminal_agent_operations != 0 {
        return Err(error(
            ClosedRunAdmissionErrorKind::PostTerminalOperation,
            "postTerminalAgentOperations",
            POSITION_TERMINAL,
        ));
    }
    Ok(())
}

fn valid_key(key: &ClosedRunConsumptionKey) -> bool {
    let width = key.scope.native.width();
    key.scope.grant.len() == width && key.terminal_op.len() == width
}

fn valid_record(record: &ClosedRunConsumptionRecord) -> bool {
    valid_key(&record.key) && typed_id_matches(&record.action_id, record.key.scope.native)
}

/// Deterministic closed-run consumption indexes.
///
/// One map is keyed by the canonical five-field consumption key and one by the
/// exclusive four-field terminal slot. Both are compare-before-insert indexes;
/// no method overwrites a winner.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClosedRunAdmission {
    by_key: BTreeMap<ClosedRunConsumptionKey, ClosedRunConsumptionRecord>,
    by_terminal: BTreeMap<RunTerminalScope, ClosedRunConsumptionRecord>,
}

impl ClosedRunAdmission {
    /// Number of consumed runs.
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    /// Whether no run has consumed.
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    /// Looks up a record by its full one-use consumption key.
    pub fn get(&self, key: &ClosedRunConsumptionKey) -> Option<&ClosedRunConsumptionRecord> {
        self.by_key.get(key)
    }

    /// Pure compare-before-mutate admission transition.
    pub fn transition(
        &self,
        input: ClosedRunAdmissionInput<'_>,
    ) -> Result<ClosedRunTransition, ClosedRunAdmissionError> {
        if let Some(non_consumption) = input.disposition.non_consumption() {
            return Ok(ClosedRunTransition::NotConsumed(non_consumption));
        }

        let (scope, key, key_preimage, terminal_preimage) = check_key_form(&input)?;
        check_device_shape(&input)?;
        check_scope(&input)?;
        check_submitting_device(&input)?;

        // Exact retry is not a new exercise of delegator or agent authority. It
        // returns the original outcome even if current key/grant validity has
        // since changed; a different action still receives the full current-scope
        // check before conflict classification below.
        if let Some(existing) = self.by_key.get(&key) {
            if existing.action_id == *input.action_id {
                return Ok(ClosedRunTransition::Retry(existing.clone()));
            }
            return Err(error(
                ClosedRunAdmissionErrorKind::RunAlreadyConsumed {
                    existing_action_id: existing.action_id.clone(),
                    attempted_action_id: input.action_id.clone(),
                },
                "actionID",
                POSITION_CONSUMPTION,
            ));
        }
        if let Some(existing) = self.by_terminal.get(&scope) {
            return Err(error(
                ClosedRunAdmissionErrorKind::ConflictingTerminal {
                    existing_terminal_op: existing.key.terminal_op.clone(),
                    attempted_terminal_op: key.terminal_op.clone(),
                },
                "terminalOp",
                POSITION_CONSUMPTION,
            ));
        }

        check_guard(&input, &key_preimage)?;
        check_current_scope(&input)?;
        check_terminal(&input)?;

        let record = ClosedRunConsumptionRecord {
            key,
            action_id: input.action_id.clone(),
            journal_seq: input.journal_seq,
            request_outcome: input.request_outcome,
        };
        Ok(ClosedRunTransition::Consume(ClosedRunConsumptionPlan {
            record,
            key_preimage,
            terminal_preimage,
        }))
    }

    /// Applies a previously returned first-consumption plan.
    ///
    /// The compare is repeated here so an inconsistent caller cannot overwrite
    /// a winner. The caller remains responsible for applying this plan under
    /// the same serialized land CAS/HWM transition owned by task 3.20.
    pub fn apply(
        &mut self,
        plan: &ClosedRunConsumptionPlan,
    ) -> Result<(), ClosedRunAdmissionError> {
        if !valid_record(&plan.record) {
            return Err(error(
                ClosedRunAdmissionErrorKind::MalformedInput,
                "record",
                POSITION_APPLY,
            ));
        }
        let key_preimage = plan.record.key.preimage().map_err(|_| {
            error(
                ClosedRunAdmissionErrorKind::MalformedInput,
                "keyPreimage",
                POSITION_APPLY,
            )
        })?;
        let terminal_preimage = plan.record.key.scope.preimage().map_err(|_| {
            error(
                ClosedRunAdmissionErrorKind::MalformedInput,
                "terminalPreimage",
                POSITION_APPLY,
            )
        })?;
        if key_preimage != plan.key_preimage || terminal_preimage != plan.terminal_preimage {
            return Err(error(
                ClosedRunAdmissionErrorKind::ApplyConflict,
                "preimage",
                POSITION_APPLY,
            ));
        }
        if self.by_key.contains_key(&plan.record.key)
            || self.by_terminal.contains_key(&plan.record.key.scope)
        {
            return Err(error(
                ClosedRunAdmissionErrorKind::ApplyConflict,
                "consumptionKey",
                POSITION_APPLY,
            ));
        }
        self.by_key
            .insert(plan.record.key.clone(), plan.record.clone());
        self.by_terminal
            .insert(plan.record.key.scope.clone(), plan.record.clone());
        Ok(())
    }

    /// Inserts one consumption while rebuilding from immutable accepted
    /// projection facts. Exact duplicate or conflicting replay input is a
    /// rebuild error; replay never uses it to create a second consumption.
    pub fn insert_replayed(
        &mut self,
        record: ClosedRunConsumptionRecord,
    ) -> Result<(), ClosedRunAdmissionError> {
        if !valid_record(&record) {
            return Err(error(
                ClosedRunAdmissionErrorKind::MalformedInput,
                "record",
                POSITION_APPLY,
            ));
        }
        if self.by_key.contains_key(&record.key) || self.by_terminal.contains_key(&record.key.scope)
        {
            return Err(error(
                ClosedRunAdmissionErrorKind::RebuildConflict,
                "consumptionKey",
                POSITION_APPLY,
            ));
        }
        self.by_key.insert(record.key.clone(), record.clone());
        self.by_terminal.insert(record.key.scope.clone(), record);
        Ok(())
    }

    /// Rebuilds deterministic indexes from immutable accepted facts after restart.
    pub fn rebuild(
        records: impl IntoIterator<Item = ClosedRunConsumptionRecord>,
    ) -> Result<Self, ClosedRunAdmissionError> {
        let mut out = Self::default();
        for record in records {
            out.insert_replayed(record)?;
        }
        Ok(out)
    }
}
