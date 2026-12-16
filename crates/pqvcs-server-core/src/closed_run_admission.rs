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

use crate::action_v2::ActionV2;
use crate::agentrun::{AgentRun, TERMINAL_RUN_CLOSED, TERMINAL_RUN_END};
use crate::delegation_v2::{ActionType, DelegationV2};
use crate::observed_run_recorder::MATCHES_DEVICE_BOUNDARY;
use crate::rec_codec::{put_b, HashAlg, RecordError, TypedId};
use crate::run_delegation_guard::{DeviceKeyFacts, GuardVerdict, TerminalEvidence};
use crate::time::TimeIntervalMs;

/// HTTP status for both terminal conflicts and second consumption.
pub const RUN_ALREADY_CONSUMED_HTTP_STATUS: u16 = 409;
/// Exact durable state-error label required for those conflicts.
pub const RUN_ALREADY_CONSUMED_STATE_ERROR: &str = "RunAlreadyConsumed";
/// Attribution of a device-submitted closed-run Land.
pub const SIGNED_BY_DEVICE_FOR_AGENT: &str = "SignedByDeviceForAgent";

const POSITION_KEY: usize = 0;
const POSITION_GUARD: usize = 1;
const POSITION_SHAPE: usize = 2;
const POSITION_SCOPE: usize = 3;
const POSITION_CURRENT: usize = 4;
const POSITION_DEVICE: usize = 5;
const POSITION_TERMINAL: usize = 6;
const POSITION_CONSUMPTION: usize = 7;
const POSITION_APPLY: usize = 8;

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
    record: ClosedRunConsumptionRecord,
    /// Canonical one-use-key bytes.
    key_preimage: Vec<u8>,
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

    /// Looks up the winning record for one exclusive terminal slot.
    pub fn terminal_record(&self, scope: &RunTerminalScope) -> Option<&ClosedRunConsumptionRecord> {
        self.by_terminal.get(scope)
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

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-16/AT-17/AT-C19: closed-run admission positive and intended mutants

    use super::*;
    use crate::action_v2::Scope;
    use crate::agentrun::{TERMINAL_RUN_CLOSED, TERMINAL_RUN_END};
    use crate::config::Profile;
    use crate::delegation_v2::{
        AgentKey, Ctx as DelegationCtx, DelegationScope, SignatureAlgorithm,
        SignedHeader as DelegationHeader,
    };
    use crate::rec_codec::{Ctx, SignedHeader};

    const POLICY_EPOCH: u64 = 7;
    const OUTCOME: u64 = 41;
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
        run: [u8; 16],
        device: [u8; 48],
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
        let guard = GuardVerdict {
            order_count_verified: true,
            policy_level: 2,
            consumption_key_preimage: boundary.consumption_key(HashAlg::Sha384).unwrap(),
            content_available: true,
            guarded_action: action.clone(),
            guarded_boundary: boundary.clone(),
            guarded_acceptance: TimeIntervalMs::new(200, 500).unwrap(),
        };
        Fixture {
            run,
            device,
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
            acceptance: TimeIntervalMs::new(200, 500).unwrap(),
        }
    }

    impl Fixture {
        fn input(&self, disposition: RunAttemptDisposition) -> ClosedRunAdmissionInput<'_> {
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
                request_outcome: OUTCOME,
                native_hash: HashAlg::Sha384,
            }
        }
    }

    fn consume_first(
        index: &mut ClosedRunAdmission,
        fixture: &Fixture,
    ) -> ClosedRunConsumptionPlan {
        let decision = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap();
        let ClosedRunTransition::Consume(plan) = decision else {
            panic!("first land must consume");
        };
        index.apply(&plan).unwrap();
        plan
    }

    #[test]
    fn at16_at17_atc19_positive_device_land_consumes_once_and_exact_retry_replays() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        let before = index.clone();
        let plan = consume_first(&mut index, &fixture);

        assert_eq!(index.len(), 1);
        assert_eq!(plan.record.journal_seq, JSEQ);
        assert_eq!(plan.record.request_outcome, OUTCOME);
        assert_eq!(plan.record.attribution(), SIGNED_BY_DEVICE_FOR_AGENT);
        assert_eq!(plan.record.assurance(), MATCHES_DEVICE_BOUNDARY);
        assert!(!plan.record.independent_observation());
        assert_ne!(index, before);
        assert_eq!(
            plan.key_preimage,
            fixture.boundary.consumption_key(HashAlg::Sha384).unwrap()
        );

        let state_after_first = index.clone();
        let retry = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap();
        let ClosedRunTransition::Retry(record) = retry else {
            panic!("same action ID must return the original outcome");
        };
        assert_eq!(record, plan.record);
        assert_eq!(record.request_outcome, OUTCOME);
        assert_eq!(index, state_after_first);
    }

    #[test]
    fn at17_atc19_device_closed_terminal_positive_consumes() {
        let mut fixture = fixture();
        fixture.boundary.terminal_type = TERMINAL_RUN_CLOSED;
        fixture.terminal.close_type = TERMINAL_RUN_CLOSED;
        fixture.terminal.signer = fixture.device;
        fixture.guard.guarded_boundary = fixture.boundary.clone();
        let mut index = ClosedRunAdmission::default();

        let plan = consume_first(&mut index, &fixture);
        assert_eq!(plan.record.key.scope.run, fixture.run);
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn atc19_released_hold_then_land_consumes_once() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        let held = index
            .transition(fixture.input(RunAttemptDisposition::Held))
            .unwrap();
        assert_eq!(
            held,
            ClosedRunTransition::NotConsumed(ClosedRunNonConsumption::Held)
        );
        assert!(index.is_empty());

        consume_first(&mut index, &fixture);
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn atc19_two_action_ids_at_same_terminal_return_distinct_run_already_consumed_conflict() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        let plan = consume_first(&mut index, &fixture);
        let before = index.clone();

        let mut different_action = fixture.action_id.clone();
        different_action.digest = bytes(81, HashAlg::Sha384.width());
        let mut input = fixture.input(RunAttemptDisposition::Land);
        input.action_id = &different_action;
        let refusal = index.transition(input).unwrap_err();

        assert_eq!(refusal.position, POSITION_CONSUMPTION);
        assert_eq!(refusal.field, "actionID");
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::RunAlreadyConsumed {
                existing_action_id: plan.record.action_id.clone(),
                attempted_action_id: different_action,
            }
        );
        assert_eq!(
            refusal.conflict_http_status(),
            Some(RUN_ALREADY_CONSUMED_HTTP_STATUS)
        );
        assert_eq!(
            refusal.conflict_state_error(),
            Some(RUN_ALREADY_CONSUMED_STATE_ERROR)
        );
        assert_eq!(index, before);
    }

    #[test]
    fn atc19_conflicting_terminal_same_run_grant_is_exclusive_and_does_not_consume() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        consume_first(&mut index, &fixture);
        let before = index.clone();

        let mut conflicting_boundary = fixture.boundary.clone();
        conflicting_boundary.terminal_op = bytes(19, HashAlg::Sha384.width());
        let mut guard = fixture.guard.clone();
        guard.consumption_key_preimage = conflicting_boundary
            .consumption_key(HashAlg::Sha384)
            .unwrap();
        let mut input = fixture.input(RunAttemptDisposition::Land);
        input.boundary = &conflicting_boundary;
        input.guard = Some(&guard);
        let refusal = index.transition(input).unwrap_err();

        assert_eq!(refusal.position, POSITION_CONSUMPTION);
        assert_eq!(refusal.field, "terminalOp");
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::ConflictingTerminal {
                existing_terminal_op: fixture.boundary.terminal_op.clone(),
                attempted_terminal_op: conflicting_boundary.terminal_op.clone(),
            }
        );
        assert_eq!(
            refusal.conflict_http_status(),
            Some(RUN_ALREADY_CONSUMED_HTTP_STATUS)
        );
        assert_eq!(
            refusal.conflict_state_error(),
            Some(RUN_ALREADY_CONSUMED_STATE_ERROR)
        );
        assert_eq!(index, before);
    }

    #[test]
    fn at16_held_prepared_vetoed_timed_out_and_pre_hwm_abort_do_not_consume() {
        let fixture = fixture();
        let index = ClosedRunAdmission::default();
        let cases = [
            (RunAttemptDisposition::Held, ClosedRunNonConsumption::Held),
            (
                RunAttemptDisposition::Prepared,
                ClosedRunNonConsumption::Prepared,
            ),
            (
                RunAttemptDisposition::Vetoed,
                ClosedRunNonConsumption::Vetoed,
            ),
            (
                RunAttemptDisposition::TimedOut,
                ClosedRunNonConsumption::TimedOut,
            ),
            (
                RunAttemptDisposition::PreHwmAbort,
                ClosedRunNonConsumption::PreHwmAbort,
            ),
        ];
        for (disposition, expected) in cases {
            let before = index.clone();
            let decision = index.transition(fixture.input(disposition)).unwrap();
            assert_eq!(
                decision,
                ClosedRunTransition::NotConsumed(expected),
                "{disposition:?}"
            );
            assert_eq!(index, before, "{disposition:?}");
        }
        assert!(index.is_empty());
    }

    #[test]
    fn mutant_agent_signed_or_delegation_scoped_land_is_not_device_submission() {
        let mut fixture = fixture();
        fixture.action.delegation = fixture.grant_id.clone();
        let index = ClosedRunAdmission::default();
        let before = index.clone();
        let refusal = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::NotDeviceSubmission
        );
        assert_eq!(refusal.position, POSITION_SHAPE);
        assert_eq!(refusal.field, "action");
        assert_eq!(index, before);
    }

    #[test]
    fn mutant_wrong_delegator_device_is_refused_without_consumption() {
        let mut fixture = fixture();
        fixture.device_facts.key_id = key48(90);
        let index = ClosedRunAdmission::default();
        let before = index.clone();
        let refusal = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::SignerMismatch);
        assert_eq!(refusal.position, POSITION_DEVICE);
        assert_eq!(index, before);
    }

    #[test]
    fn mutant_inactive_agent_or_device_key_is_refused_at_current_scope() {
        let index = ClosedRunAdmission::default();

        let mut agent_inactive = fixture();
        agent_inactive.agent_facts.active_at_acceptance = false;
        let before = index.clone();
        let refusal = index
            .transition(agent_inactive.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::KeyNotValid {
                role: ClosedRunKeyRole::Agent
            }
        );
        assert_eq!(refusal.position, POSITION_CURRENT);
        assert_eq!(index, before);

        let mut device_expired = fixture();
        device_expired.device_facts.not_after_ms = 500;
        let refusal = index
            .transition(device_expired.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::KeyNotValid {
                role: ClosedRunKeyRole::DelegatorDevice
            }
        );
        assert_eq!(refusal.position, POSITION_CURRENT);
        assert_eq!(index, before);
    }

    #[test]
    fn mutant_revoked_or_outside_window_delegation_does_not_consume() {
        let index = ClosedRunAdmission::default();
        let fixture = fixture();
        let before = index.clone();

        let mut revoked = fixture.input(RunAttemptDisposition::Land);
        revoked.delegation_revoked_at_acceptance = true;
        let refusal = index.transition(revoked).unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::DelegationRevoked);
        assert_eq!(refusal.position, POSITION_CURRENT);
        assert_eq!(index, before);

        let mut late = fixture.clone();
        late.acceptance = TimeIntervalMs::new(500, 1_000).unwrap();
        late.guard.guarded_acceptance = late.acceptance;
        let refusal = index
            .transition(late.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::DelegationWindow);
        assert_eq!(refusal.position, POSITION_CURRENT);
        assert_eq!(index, before);
    }

    #[test]
    fn at17_post_terminal_agent_operation_is_refused_and_leaves_usage_unchanged() {
        let mut fixture = fixture();
        fixture.terminal.post_terminal_agent_operations = 1;
        let index = ClosedRunAdmission::default();
        let before = index.clone();
        let refusal = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::PostTerminalOperation
        );
        assert_eq!(refusal.position, POSITION_TERMINAL);
        assert_eq!(refusal.field, "postTerminalAgentOperations");
        assert_eq!(index, before);
    }

    #[test]
    fn mutant_terminal_signed_by_wrong_party_is_refused() {
        let mut fixture = fixture();
        fixture.terminal.signer = fixture.device;
        let index = ClosedRunAdmission::default();
        let before = index.clone();
        let refusal = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::TerminalEvidenceInvalid
        );
        assert_eq!(refusal.position, POSITION_TERMINAL);
        assert_eq!(refusal.field, "signer");
        assert_eq!(index, before);
    }

    #[test]
    fn atc19_exact_retry_returns_original_after_expiry_or_revocation() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        let plan = consume_first(&mut index, &fixture);
        let before = index.clone();

        let mut later = fixture.clone();
        later.acceptance = TimeIntervalMs::new(1_000, 1_001).unwrap();
        later.device_facts.active_at_land = false;
        later.device_facts.not_after_ms = 1_000;
        later.agent_facts.active_at_acceptance = false;
        let mut retry_input = later.input(RunAttemptDisposition::Land);
        retry_input.delegation_revoked_at_acceptance = true;
        retry_input.guard = None;
        let retry = index.transition(retry_input).unwrap();

        assert_eq!(retry, ClosedRunTransition::Retry(plan.record));
        assert_eq!(index, before);
    }

    #[test]
    fn atc19_reduced_order_evidence_verdict_still_consumes_exact_terminal_once() {
        let mut fixture = fixture();
        fixture.guard.order_count_verified = false;
        fixture.guard.policy_level = 3;
        let mut index = ClosedRunAdmission::default();

        consume_first(&mut index, &fixture);
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn mutant_guard_preimage_mismatch_is_refused_before_consumption() {
        let mut fixture = fixture();
        fixture.guard.consumption_key_preimage = vec![0xaa];
        let index = ClosedRunAdmission::default();
        let before = index.clone();
        let refusal = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::GuardMismatch);
        assert_eq!(refusal.position, POSITION_GUARD);
        assert_eq!(refusal.field, "consumptionKey");
        assert_eq!(index, before);
    }

    #[test]
    fn guard_verdict_cannot_be_reused_for_substituted_action_or_boundary() {
        let mut substituted = fixture();
        substituted.action.base_index += 1;
        let index = ClosedRunAdmission::default();
        let refusal = index
            .transition(substituted.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::GuardMismatch);
        assert_eq!(refusal.field, "candidate");

        let mut substituted = fixture();
        substituted.acceptance = TimeIntervalMs::new(300, 500).unwrap();
        let refusal = ClosedRunAdmission::default()
            .transition(substituted.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::GuardMismatch);

        let mut substituted = fixture();
        substituted.boundary.observed_count += 1;
        let refusal = ClosedRunAdmission::default()
            .transition(substituted.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::GuardMismatch);
        assert_eq!(refusal.field, "candidate");
    }

    #[test]
    fn consumed_key_conflict_precedes_expiry_or_revocation_checks() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        consume_first(&mut index, &fixture);
        let mut later = fixture.clone();
        later.action_id = typed(81);
        later.acceptance = TimeIntervalMs::new(1_000, 1_001).unwrap();
        let mut input = later.input(RunAttemptDisposition::Land);
        input.delegation_revoked_at_acceptance = true;
        input.guard = None;
        let refusal = index.transition(input).unwrap_err();
        assert!(matches!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::RunAlreadyConsumed { .. }
        ));
        assert_eq!(refusal.conflict_http_status(), Some(409));
    }

    #[test]
    fn mutant_scope_drift_between_delegation_boundary_and_action_is_refused() {
        let mut fixture = fixture();
        fixture.boundary.ctx.policy_epoch = POLICY_EPOCH.saturating_add(1);
        let index = ClosedRunAdmission::default();
        let before = index.clone();
        let refusal = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::ScopeMismatch);
        assert_eq!(refusal.position, POSITION_SCOPE);
        assert_eq!(index, before);
    }

    #[test]
    fn restart_rebuild_preserves_original_consumption_and_reject_duplicate_replay() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        let plan = consume_first(&mut index, &fixture);

        let rebuilt = ClosedRunAdmission::rebuild(vec![plan.record.clone()]).unwrap();
        assert_eq!(rebuilt, index);
        let retry = rebuilt
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap();
        assert_eq!(ClosedRunTransition::Retry(plan.record.clone()), retry);

        let mut replay = ClosedRunAdmission::default();
        replay.insert_replayed(plan.record.clone()).unwrap();
        let refusal = replay.insert_replayed(plan.record).unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::RebuildConflict);
        assert_eq!(refusal.position, POSITION_APPLY);
    }

    #[test]
    fn apply_conflict_cannot_overwrite_winning_action() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        let winner = consume_first(&mut index, &fixture);
        let before = index.clone();

        let mut losing = winner.clone();
        losing.record.action_id = typed(81);
        let refusal = index.apply(&losing).unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::ApplyConflict);
        assert_eq!(refusal.position, POSITION_APPLY);
        assert_eq!(index, before);
        assert_eq!(
            index.get(&winner.record.key).unwrap().action_id,
            winner.record.action_id
        );
    }
}
