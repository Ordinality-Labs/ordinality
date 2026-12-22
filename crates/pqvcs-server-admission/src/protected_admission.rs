//! Protected admission composition (M4 task 4.39).
//!
//! This is the service-owner seam for an ordinary protected write. It joins the
//! already independent primitives in the only acceptable order: exact internal
//! route scope, pause/recovery admission state, complete affirmative proof
//! composition, hard land authorization, Git privacy closure, complete
//! live-write monitor/cut evidence, and only then the task-3.20 fenced sealed
//! install primitive.
//!
//! The module deliberately exposes no public HTTP route and consumes no request
//! body directly. Authentication, token redemption, object decoding, signature
//! verification, scheduling and storage adaptation remain outside. Every input
//! is exact typed evidence bound to the same pre-state. In particular the
//! monitor evidence is complete only when the live quorum binds the prepared
//! old journal cut and every intake leaf position has its own verified observed
//! stop ticket; omitting even one ticket refuses before any install lane is
//! invoked. Unknown reconciliation, a restricted actor or an inactive mandatory
//! policy are likewise pre-install refusals.

use std::collections::BTreeSet;
use std::fmt;

use aws_lc_rs::digest;

use crate::pause_recovery::{PauseRecoveryController, PauseRecoveryError, PausedAction};
use crate::sealed_install::{
    install_fenced_sealed, SealedInstallError, SealedInstallInput, SealedInstallKind,
    SealedInstallLanes, SealedInstallReport,
};
use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_governance::request_index::RequestScope;
use pqvcs_server_hosted::git_closure_privacy::{
    admit_git_closure_privacy, GitClosureAdmission, GitClosurePrivacyError, GitClosurePrivacyInput,
};
use pqvcs_server_hosted::prepare::PreparedCandidate;
use pqvcs_server_identity::hard_authorization::{
    evaluate_land_authorization, AuthorizationError, LandAuthorizationInput, PolicyDecision,
};
use pqvcs_server_identity::http_request::Ctx;
use pqvcs_server_identity::identity_replay::{KeyIdDerivation, NativeDigest};
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_proofs::intake_fence::{
    verify_intake_quorum, verify_ticket, InclusionProof, IntakeChallenge, IntakeResponse,
    MonitorPins, MonitorTicket, QuorumStatus, VerifyError,
};
use pqvcs_server_proofs::proof_composition::{ProofCompletion, ProofComposition};
use pqvcs_server_proofs::witness_intake_reconciliation::{
    MonitorCheckQuorum, ProtectedWriteEvaluation, ProtectedWriteRefusal,
};
use pqvcs_wire::capsule::SubjectKind;

/// Exact service-internal scope pins for one protected repository write.
///
/// These pins are server configuration/evidence, not client claims. The write
/// itself is repository scoped; domain operations and public unauthenticated
/// routes are outside this composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedAdmissionPins {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal log.
    pub journal_log: [u8; 16],
    /// Repository log authenticated in the exact internal route scope.
    pub repo_log: [u8; 16],
    /// Raw repository identifier.
    pub repo_id: [u8; 16],
    /// Target log for the protected write.
    pub target_log: [u8; 16],
    /// Governing policy epoch at the exact pre-state.
    pub policy_epoch: u64,
    /// Native repository hash.
    pub native_hash: NativeHash,
}

impl ProtectedAdmissionPins {
    fn hash_alg(self) -> HashAlg {
        match self.native_hash {
            NativeHash::Sha384 => HashAlg::Sha384,
            NativeHash::Sha512 => HashAlg::Sha512,
        }
    }

    fn validate(self) -> Result<(), ProtectedAdmissionError> {
        if self.journal_log == self.repo_log {
            return Err(ProtectedAdmissionError::MalformedInput("logScope"));
        }
        Ok(())
    }

    fn scope(self) -> RequestScope {
        RequestScope::new(self.domain, self.repo_log, self.repo_id)
    }
}

/// One observed-stop ticket and its inclusion evidence.
///
/// The ticket is verified against its own signed new tree root. The composition
/// separately requires the complete serial census for the live tree size.
#[derive(Debug, Clone, Copy)]
pub struct ObservedStopEvidence<'a> {
    /// Exact decoded monitor ticket.
    pub ticket: &'a MonitorTicket,
    /// Inclusion proof for the ticket leaf in its signed new tree.
    pub inclusion: &'a InclusionProof,
}

/// Complete live monitor/cut evidence for this exact write.
///
/// `responses` are the decoded exact-cut nonce replies. `check_quorum` and
/// `evaluation` are the already reconciled task-4.33 views of the same facts;
/// the composition cross-pins their cut, note, policy, operators and common
/// interval instead of accepting a bare boolean.
pub struct LiveWriteAdmissionEvidence<'a> {
    /// Decoded exact-cut nonce replies.
    pub responses: &'a [IntakeResponse],
    /// Externally pinned monitor scope and roster.
    pub monitor: MonitorPins<'a>,
    /// Exact one-use challenge and cut pins.
    pub challenge: &'a IntakeChallenge,
    /// Verification time supplied by the caller.
    pub now_ms: u64,
    /// Live monitor-check quorum retained by task 4.33 reconciliation.
    pub check_quorum: &'a MonitorCheckQuorum,
    /// Protected-write evaluation over the same retained evidence.
    pub evaluation: &'a ProtectedWriteEvaluation,
    /// Every observed stop ticket in the live intake tree, ordered by serial.
    pub observed_stops: &'a [ObservedStopEvidence<'a>],
}

impl fmt::Debug for LiveWriteAdmissionEvidence<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveWriteAdmissionEvidence")
            .field("response_count", &self.responses.len())
            .field("challenge", self.challenge)
            .field("now_ms", &self.now_ms)
            .field("check_quorum", self.check_quorum)
            .field("evaluation", self.evaluation)
            .field("observed_stop_count", &self.observed_stops.len())
            .finish_non_exhaustive()
    }
}

/// Exact input to one protected admission attempt.
///
/// `journal_head` is the server-derived current journal-head object ID at the
/// same pre-state as the prepared conditional inputs. `land` and `privacy`
/// must have been constructed from the same pre-state; this composition checks
/// their scope and exact candidate bindings before use.
pub struct ProtectedAdmissionInput<'a> {
    /// Static exact route/repository pins.
    pub pins: ProtectedAdmissionPins,
    /// Authenticated request context for the internal protected operation.
    pub authenticated_ctx: &'a Ctx,
    /// Idempotency/request scope of the exact internal operation.
    pub request_scope: &'a RequestScope,
    /// Current journal-head object ID bound by the monitor challenge.
    pub journal_head: &'a TypedId,
    /// Hard land-authorization input.
    pub land: LandAuthorizationInput<'a>,
    /// Git metadata/closure privacy input.
    pub privacy: GitClosurePrivacyInput<'a>,
    /// Complete live-admission proof result.
    pub proof: &'a ProofComposition,
    /// Complete live-write monitor/cut evidence.
    pub live: LiveWriteAdmissionEvidence<'a>,
    /// Prepared sealed-install input and its fenced conditional evidence.
    pub install: SealedInstallInput<'a>,
}

impl fmt::Debug for ProtectedAdmissionInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtectedAdmissionInput")
            .field("pins", &self.pins)
            .field("authenticated_ctx", self.authenticated_ctx)
            .field("request_scope", self.request_scope)
            .field("journal_head", self.journal_head)
            .field("land", &self.land)
            .field("proof", self.proof)
            .field("live", &self.live)
            .field("install", &self.install)
            .finish_non_exhaustive()
    }
}

/// Successful protected admission and installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedAdmissionReport {
    /// Privacy-closure token bound to the exact prepared candidate.
    pub closure: GitClosureAdmission,
    /// Fenced sealed-install report. This is the only success evidence.
    pub install: SealedInstallReport,
}

impl ProtectedAdmissionReport {
    /// Whether this report is durable success evidence. It is, because it is
    /// constructed only after the complete fenced install returns success.
    pub const fn is_durable_success(&self) -> bool {
        true
    }
}

/// Stable pre-install or install failure of protected admission.
#[derive(Debug)]
pub enum ProtectedAdmissionError {
    /// Input shape is invalid for this composition.
    MalformedInput(&'static str),
    /// Exact route, proof, monitor or install evidence is bound elsewhere.
    ScopeMismatch(&'static str),
    /// The proof composition is incomplete or missing dependencies.
    ProofIncomplete,
    /// The complete proof is not affirmative under live-admission requirements.
    ProofNotAffirmative,
    /// The pause/recovery controller refuses ordinary admission.
    Paused(PauseRecoveryError),
    /// Hard authorization failed.
    Authorization(AuthorizationError),
    /// Authorization produced a hold rather than a plain allow; no install occurs here.
    AuthorizationHeld,
    /// Privacy closure refused before installation.
    Privacy(GitClosurePrivacyError),
    /// Monitor ticket/quorum wire evidence failed verification.
    Monitor(VerifyError),
    /// The live-write monitor quorum is not write-enabling.
    MonitorQuorumUnknown,
    /// The reconciled monitor/cut evidence does not bind the exact live response set.
    MonitorCutMismatch(&'static str),
    /// Task-4.33 reconciliation does not affirmatively allow this write.
    LiveWriteRefused(Vec<ProtectedWriteRefusal>),
    /// At least one live intake position lacks its verified observed-stop ticket.
    ObservedStopIncomplete {
        /// Live intake tree size.
        expected: u64,
        /// Number of tickets supplied.
        supplied: u64,
    },
    /// The observed-stop census has duplicate, unordered or surplus serials.
    ObservedStopCensusMismatch(&'static str),
    /// The fenced storage primitive failed after all pre-install checks passed.
    Install(SealedInstallError),
}

impl ProtectedAdmissionError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_PROTECTED_ADMISSION_MALFORMED_INPUT",
            Self::ScopeMismatch(_) => "ERR_PROTECTED_ADMISSION_SCOPE_MISMATCH",
            Self::ProofIncomplete => "ERR_PROTECTED_ADMISSION_PROOF_INCOMPLETE",
            Self::ProofNotAffirmative => "ERR_PROTECTED_ADMISSION_PROOF_NOT_AFFIRMATIVE",
            Self::Paused(_) => "ERR_PROTECTED_ADMISSION_PAUSED",
            Self::Authorization(error) => error.code(),
            Self::AuthorizationHeld => "ERR_PROTECTED_ADMISSION_AUTHORIZATION_HELD",
            Self::Privacy(error) => error.code(),
            Self::Monitor(_) => "ERR_PROTECTED_ADMISSION_MONITOR",
            Self::MonitorQuorumUnknown => "ERR_PROTECTED_ADMISSION_MONITOR_QUORUM_UNKNOWN",
            Self::MonitorCutMismatch(_) => "ERR_PROTECTED_ADMISSION_MONITOR_CUT_MISMATCH",
            Self::LiveWriteRefused(_) => "ERR_PROTECTED_ADMISSION_LIVE_WRITE_REFUSED",
            Self::ObservedStopIncomplete { .. } => {
                "ERR_PROTECTED_ADMISSION_OBSERVED_STOP_INCOMPLETE"
            }
            Self::ObservedStopCensusMismatch(_) => {
                "ERR_PROTECTED_ADMISSION_OBSERVED_STOP_CENSUS_MISMATCH"
            }
            Self::Install(error) => error.code(),
        }
    }

    /// Broad canonical error class.
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::MalformedInput(_) | Self::ObservedStopCensusMismatch(_) => {
                ErrorClass::InvalidInput
            }
            Self::ScopeMismatch(_) | Self::MonitorCutMismatch(_) => ErrorClass::Conflict,
            Self::ProofIncomplete | Self::ProofNotAffirmative | Self::MonitorQuorumUnknown => {
                ErrorClass::Policy
            }
            Self::Paused(_) => ErrorClass::Policy,
            Self::Authorization(error) => error.class(),
            Self::AuthorizationHeld | Self::LiveWriteRefused(_) => ErrorClass::Policy,
            Self::Privacy(_) => ErrorClass::Policy,
            Self::Monitor(_) => ErrorClass::Authorization,
            Self::ObservedStopIncomplete { .. } => ErrorClass::Policy,
            Self::Install(_) => ErrorClass::Storage,
        }
    }
}

impl fmt::Display for ProtectedAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(field)
            | Self::ScopeMismatch(field)
            | Self::MonitorCutMismatch(field)
            | Self::ObservedStopCensusMismatch(field) => {
                write!(f, "{}:{field}", self.code())
            }
            Self::Paused(error) => write!(f, "{error}"),
            Self::Install(error) => write!(f, "{error}"),
            Self::Authorization(error) => write!(f, "{error}"),
            Self::Privacy(error) => write!(f, "{error}"),
            Self::Monitor(error) => write!(f, "{error}"),
            Self::LiveWriteRefused(refusals) => {
                write!(f, "{}:{}", self.code(), refusals.len())
            }
            Self::ObservedStopIncomplete { expected, supplied } => write!(
                f,
                "{}: expected {expected} supplied {supplied}",
                self.code()
            ),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for ProtectedAdmissionError {}

impl From<SealedInstallError> for ProtectedAdmissionError {
    fn from(value: SealedInstallError) -> Self {
        Self::Install(value)
    }
}

fn scope(field: &'static str) -> ProtectedAdmissionError {
    ProtectedAdmissionError::ScopeMismatch(field)
}

fn typed_id(native: NativeHash, bytes: &[u8]) -> TypedId {
    let (alg, algorithm) = match native {
        NativeHash::Sha384 => (HashAlg::Sha384, &digest::SHA384),
        NativeHash::Sha512 => (HashAlg::Sha512, &digest::SHA512),
    };
    TypedId {
        alg,
        digest: digest::digest(algorithm, bytes).as_ref().to_vec(),
    }
}

fn check_route_scope(input: &ProtectedAdmissionInput<'_>) -> Result<(), ProtectedAdmissionError> {
    let pins = input.pins;
    pins.validate()?;
    if *input.request_scope != pins.scope() {
        return Err(scope("requestScope"));
    }
    let ctx = input.authenticated_ctx;
    if ctx.domain != pins.domain {
        return Err(scope("ctx.domain"));
    }
    if ctx.journal != pins.journal_log {
        return Err(scope("ctx.journal"));
    }
    if ctx.repo != Some(pins.repo_id) {
        return Err(scope("ctx.repo"));
    }
    if ctx.target_log != pins.target_log {
        return Err(scope("ctx.targetLog"));
    }
    if ctx.policy_epoch != pins.policy_epoch {
        return Err(scope("ctx.policyEpoch"));
    }
    if input.privacy.metadata.domain != pins.domain || input.privacy.metadata.repo != pins.repo_id {
        return Err(scope("privacy.metadataScope"));
    }
    if input.install.native != pins.native_hash || input.install.kind != SealedInstallKind::Land {
        return Err(scope("installScope"));
    }
    if input.land.scope.domain != pins.domain
        || input.land.scope.repo != Some(pins.repo_id)
        || input.land.scope.epoch != pins.policy_epoch
    {
        return Err(scope("land.policyScope"));
    }
    Ok(())
}

fn check_controller(
    controller: &PauseRecoveryController,
    pins: ProtectedAdmissionPins,
) -> Result<(), ProtectedAdmissionError> {
    let controller_pins = controller.pins();
    if controller_pins.domain() != pins.domain
        || controller_pins.journal() != pins.journal_log
        || controller_pins.repo_log() != pins.repo_log
    {
        return Err(scope("pauseRecoveryPins"));
    }
    controller
        .authorize_action(PausedAction::OrdinaryAdmission)
        .map_err(ProtectedAdmissionError::Paused)
}

fn check_proof(input: &ProtectedAdmissionInput<'_>) -> Result<(), ProtectedAdmissionError> {
    let proof = input.proof;
    if proof.completion != ProofCompletion::Complete || !proof.missing_dependencies.is_empty() {
        return Err(ProtectedAdmissionError::ProofIncomplete);
    }
    if !proof.requirements.freshness || !proof.requirements.operator_time || !proof.affirmative() {
        return Err(ProtectedAdmissionError::ProofNotAffirmative);
    }
    let pins = input.pins;
    let subject = &proof.subject;
    if subject.kind != SubjectKind::Land {
        return Err(scope("proof.subjectKind"));
    }
    if subject.domain != pins.domain {
        return Err(scope("proof.domain"));
    }
    if subject.repo != pins.repo_id {
        return Err(scope("proof.repo"));
    }
    if subject.journal_log != pins.journal_log {
        return Err(scope("proof.journalLog"));
    }
    if subject.target_log != pins.target_log {
        return Err(scope("proof.targetLog"));
    }
    Ok(())
}

fn authorize_land(input: &ProtectedAdmissionInput<'_>) -> Result<(), ProtectedAdmissionError> {
    let decision =
        evaluate_land_authorization(input.land).map_err(ProtectedAdmissionError::Authorization)?;
    if matches!(decision, PolicyDecision::Allowed { .. }) {
        Ok(())
    } else {
        Err(ProtectedAdmissionError::AuthorizationHeld)
    }
}

fn admit_closure(
    input: &ProtectedAdmissionInput<'_>,
) -> Result<GitClosureAdmission, ProtectedAdmissionError> {
    let admission =
        admit_git_closure_privacy(&input.privacy).map_err(ProtectedAdmissionError::Privacy)?;
    if !admission.matches_prepared(input.install.prepared) {
        return Err(scope("privacy.prepared"));
    }
    Ok(admission)
}

fn response_operators(responses: &[IntakeResponse]) -> BTreeSet<[u8; 16]> {
    responses.iter().map(|response| response.operator).collect()
}

fn common_interval(responses: &[IntakeResponse]) -> Option<TimeIntervalMs> {
    let first = responses.first()?;
    let mut lo = first.lo_ms;
    let mut hi = first.hi_ms;
    for response in responses.iter().skip(1) {
        lo = lo.max(response.lo_ms);
        hi = hi.min(response.hi_ms);
    }
    TimeIntervalMs::new(lo, hi).ok()
}

fn check_response_consensus(
    responses: &[IntakeResponse],
    challenge: &IntakeChallenge,
) -> Result<(), ProtectedAdmissionError> {
    let Some(first) = responses.first() else {
        return Err(ProtectedAdmissionError::MonitorQuorumUnknown);
    };
    for response in responses {
        if response.intake_size != first.intake_size || response.intake_root != first.intake_root {
            return Err(ProtectedAdmissionError::MonitorCutMismatch(
                "intakeTreeConsensus",
            ));
        }
        if response.cut_size != challenge.cut_size
            || response.cut_root != challenge.cut_root
            || response.j_head != challenge.j_head
            || response.policy != challenge.policy
        {
            return Err(ProtectedAdmissionError::MonitorCutMismatch("responseCut"));
        }
    }
    Ok(())
}

fn check_reconciled_cut(
    live: &LiveWriteAdmissionEvidence<'_>,
) -> Result<(), ProtectedAdmissionError> {
    let Some(first) = live.responses.first() else {
        return Err(ProtectedAdmissionError::MonitorQuorumUnknown);
    };
    let quorum = live.check_quorum;
    if quorum.domain != live.monitor.domain || quorum.account != live.monitor.account {
        return Err(ProtectedAdmissionError::MonitorCutMismatch("quorumScope"));
    }
    if quorum.note_digest32 != live.challenge.note_digest32
        || quorum.j_head != live.challenge.j_head
        || quorum.cut_size != live.challenge.cut_size
        || quorum.cut_root != live.challenge.cut_root
        || quorum.policy != live.challenge.policy
    {
        return Err(ProtectedAdmissionError::MonitorCutMismatch("quorumCut"));
    }
    if quorum.operators != response_operators(live.responses) {
        return Err(ProtectedAdmissionError::MonitorCutMismatch(
            "quorumOperators",
        ));
    }
    if first.note_digest32 != live.challenge.note_digest32 {
        return Err(ProtectedAdmissionError::MonitorCutMismatch("responseNote"));
    }
    if common_interval(live.responses) != Some(quorum.interval) {
        return Err(ProtectedAdmissionError::MonitorCutMismatch(
            "quorumInterval",
        ));
    }
    Ok(())
}

fn check_current_cut(input: &ProtectedAdmissionInput<'_>) -> Result<(), ProtectedAdmissionError> {
    let challenge = input.live.challenge;
    let prepared: &PreparedCandidate = input.install.prepared;
    let old_hwm = prepared.conditional_inputs().old_hwm();
    if challenge.cut_size != old_hwm.count {
        return Err(ProtectedAdmissionError::MonitorCutMismatch(
            "currentCutSize",
        ));
    }
    if challenge.cut_root.alg != input.pins.hash_alg() || challenge.cut_root.digest != old_hwm.root
    {
        return Err(ProtectedAdmissionError::MonitorCutMismatch(
            "currentCutRoot",
        ));
    }
    if challenge.j_head != *input.journal_head {
        return Err(ProtectedAdmissionError::MonitorCutMismatch("journalHead"));
    }
    if input.journal_head.alg != input.pins.hash_alg()
        || input.journal_head.digest.len() != input.pins.native_hash.width()
    {
        return Err(ProtectedAdmissionError::MalformedInput("journalHead"));
    }
    let policy_bytes = input
        .land
        .policy
        .encode()
        .map_err(|_| ProtectedAdmissionError::MalformedInput("policy"))?;
    if challenge.policy != typed_id(input.pins.native_hash, &policy_bytes) {
        return Err(ProtectedAdmissionError::MonitorCutMismatch("policy"));
    }
    if challenge.cut_root.digest.len() != input.pins.native_hash.width() {
        return Err(ProtectedAdmissionError::MalformedInput("cutRoot"));
    }
    Ok(())
}

fn verify_observed_stops<D: NativeDigest + ?Sized, K: KeyIdDerivation + ?Sized>(
    live: &LiveWriteAdmissionEvidence<'_>,
    digester: &D,
    keys: &K,
) -> Result<(), ProtectedAdmissionError> {
    let Some(first) = live.responses.first() else {
        return Err(ProtectedAdmissionError::MonitorQuorumUnknown);
    };
    let supplied = u64::try_from(live.observed_stops.len()).unwrap_or(u64::MAX);
    if supplied != first.intake_size {
        return Err(ProtectedAdmissionError::ObservedStopIncomplete {
            expected: first.intake_size,
            supplied,
        });
    }
    for (index, evidence) in live.observed_stops.iter().enumerate() {
        let serial = u64::try_from(index).unwrap_or(u64::MAX);
        if evidence.ticket.leaf.serial != serial {
            return Err(ProtectedAdmissionError::ObservedStopCensusMismatch(
                "serialOrder",
            ));
        }
        if evidence.ticket.new_size > first.intake_size {
            return Err(ProtectedAdmissionError::ObservedStopCensusMismatch(
                "futureTicket",
            ));
        }
        verify_ticket(
            evidence.ticket,
            &live.monitor,
            evidence.inclusion,
            digester,
            keys,
        )
        .map_err(ProtectedAdmissionError::Monitor)?;
    }
    Ok(())
}

fn check_live_reconciliation(
    live: &LiveWriteAdmissionEvidence<'_>,
) -> Result<(), ProtectedAdmissionError> {
    if !live.evaluation.write_allowed() {
        return Err(ProtectedAdmissionError::LiveWriteRefused(
            live.evaluation.refusals.clone(),
        ));
    }
    Ok(())
}

fn verify_live_write<D: NativeDigest + ?Sized, K: KeyIdDerivation + ?Sized>(
    input: &ProtectedAdmissionInput<'_>,
    digester: &D,
    keys: &K,
) -> Result<(), ProtectedAdmissionError> {
    let live = &input.live;
    check_live_reconciliation(live)?;
    if live.monitor.domain != input.pins.domain {
        return Err(scope("monitor.domain"));
    }
    if live.monitor.native_hash != input.pins.hash_alg() {
        return Err(scope("monitor.nativeHash"));
    }
    if live.monitor.account != input.land.actor_account {
        return Err(scope("monitor.account"));
    }
    let quorum = verify_intake_quorum(
        live.responses,
        &live.monitor,
        live.challenge,
        live.now_ms,
        keys,
    )
    .map_err(ProtectedAdmissionError::Monitor)?;
    if quorum != QuorumStatus::WriteEnabling {
        return Err(ProtectedAdmissionError::MonitorQuorumUnknown);
    }
    check_response_consensus(live.responses, live.challenge)?;
    check_reconciled_cut(live)?;
    check_current_cut(input)?;
    verify_observed_stops(live, digester, keys)
}

/// Composes protected admission and performs the fenced install.
///
/// Every conditional, policy, privacy, monitor and route-scope comparison in
/// this function happens before the first install-lane call. A refusal is
/// therefore necessarily pre-install. The returned report is the only success
/// value and exists only after the task-3.20 primitive reports complete
/// installation.
pub fn admit_protected_write<D, K, G, F, Q, U>(
    input: ProtectedAdmissionInput<'_>,
    controller: &PauseRecoveryController,
    lanes: &mut SealedInstallLanes<'_, G, F, Q, U>,
    digester: &D,
    keys: &K,
) -> Result<ProtectedAdmissionReport, ProtectedAdmissionError>
where
    D: NativeDigest + ?Sized,
    K: KeyIdDerivation + ?Sized,
    G: crate::sealed_install::GroupInstallLane,
    F: crate::sealed_install::StopFenceLane,
    Q: crate::sealed_install::QuotaCommitLane,
    U: crate::sealed_install::UsageCommitLane,
{
    check_route_scope(&input)?;
    check_controller(controller, input.pins)?;
    check_proof(&input)?;
    authorize_land(&input)?;
    let closure = admit_closure(&input)?;
    verify_live_write(&input, digester, keys)?;
    let install = install_fenced_sealed(lanes, &input.install)?;
    Ok(ProtectedAdmissionReport { closure, install })
}

#[cfg(test)]
mod tests;
