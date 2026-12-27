//! Proof-checkpoint boundary validation (task 2.28).
//!
//! Sections 3/4, 5/6, 8 and 9/10 each validate their own cold or warm
//! boundary.  This module is the audit-client composition point for those
//! boundaries: a proof is either a cold-complete proof or a warm extension of
//! one exact local snapshot.  It never treats bytes merely obtained from a
//! server cache as a trust root.  The caller supplies the independently
//! installed [`PinFile`] and, for warm validation, the locally retained
//! [`ProofCheckpointPin`].  Server-provided bytes may be inputs to the section
//! verifiers, but they become usable only when every boundary in the verified
//! output matches those independent pins exactly.
//!
//! Missing boundary evidence and checkpoint-resource exhaustion are reported
//! as [`ProofCompletion::Incomplete`].  Contradictory evidence is a hard scope
//! or value refusal; neither path advances the durable checkpoint.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_identity::checkpoint_v2::{CheckpointKind, CheckpointV2};
use pqvcs_server_ops_core::locator::Locator;
use pqvcs_server_proofs_core::cold_trust::VerifiedColdTrust;
use pqvcs_server_proofs_core::native_role_paths::{
    TrustedNativeHead, VerifiedNativeHead, VerifiedNativeRolePaths,
};
use pqvcs_server_proofs_core::note_time::VerifiedNoteTime;
use pqvcs_server_proofs_core::proof_composition::ProofCompletion;
use pqvcs_server_proofs_core::proof_composition::ProofComposition;
use pqvcs_server_proofs_core::publication_roles::VerifiedPublicationRoles;
use pqvcs_server_proofs_core::suffix_preimages::{VerifiedHistory, WarmStart};
use pqvcs_server_proofs_custody::external_pin::PinFile;
use pqvcs_wire::capsule::SubjectKind;

/// Checkpoint resource dimension whose caller budget was exhausted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckpointBudgetDimension {
    /// Canonical locator byte length.
    LocatorBytes,
    /// Number of repository-to-log bindings in the warm replay state.
    WarmBindings,
    /// Number of exact policy payloads in the warm replay state.
    WarmPolicies,
    /// Number of native logs in the publication checkpoint census.
    PublicationLogs,
    /// Number of additional historical native heads.
    HistoricalHeads,
}

/// Caller-configured local checkpoint budget.
///
/// These limits bound only the checkpoint state consumed or produced here.
/// Capsule byte, event, object and Merkle-path limits remain the responsibility
/// of the capsule and section verifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofCheckpointBudget {
    /// Maximum canonical locator length in bytes.
    pub max_locator_bytes: usize,
    /// Maximum repository bindings in the replay snapshot.
    pub max_warm_bindings: usize,
    /// Maximum policy payloads in the replay snapshot.
    pub max_warm_policies: usize,
    /// Maximum native logs in a publication checkpoint census.
    pub max_publication_logs: usize,
    /// Maximum additional historical native heads.
    pub max_historical_heads: usize,
}

impl Default for ProofCheckpointBudget {
    fn default() -> Self {
        Self {
            max_locator_bytes: 8_192,
            max_warm_bindings: 1_024,
            max_warm_policies: 1_024,
            max_publication_logs: 1_024,
            max_historical_heads: 64,
        }
    }
}

/// Missing proof-checkpoint evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProofCheckpointDependency {
    /// The composed proof itself is not complete and affirmative.
    CompleteProof,
    /// A locally authenticated warm snapshot is absent.
    LocalSnapshot,
    /// The prior target native head or its exact consistency evidence is absent.
    NativeTargetBoundary,
    /// The prior journal native head or its exact consistency evidence is absent.
    NativeJournalBoundary,
    /// The exact warm journal replay state is absent.
    HistoryStart,
    /// The verified prior publication note is absent.
    PublicationNote,
    /// The complete prior publication checkpoint census is absent.
    PublicationCensus,
    /// A checkpoint budget dimension overflowed.
    Budget(CheckpointBudgetDimension),
}

/// Which authenticated basis validated the proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofCheckpointBasis {
    /// Every boundary was cold and the complete proof itself authenticated the state.
    ColdComplete,
    /// Every boundary extended the same locally authenticated warm snapshot.
    WarmLocalSnapshot,
}

/// One exact, locally authenticated proof checkpoint.
///
/// The locator is the caller-selected exact reference for the repository state
/// that produced the checkpoint.  The native heads pin the target and journal
/// checkpoint payload IDs, tree sizes and roots.  `history` is the complete
/// replay state needed by a later warm suffix.  The publication fields pin the
/// prior signed note and complete checkpoint census.  `genesis` and
/// `root_key_id` are copied from the independently installed external pin;
/// they are never accepted from server cache bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofCheckpointPin {
    /// Exact canonical locator for the checkpointed repository state.
    pub locator: Locator,
    /// Target repository/artifact log.
    pub target_log: [u8; 16],
    /// Target log kind (`Repo` or `Artifact`).
    pub target_kind: CheckpointKind,
    /// Authority-journal log.
    pub journal_log: [u8; 16],
    /// Trusted target native head at the checkpoint.
    pub target: TrustedNativeHead,
    /// Trusted authority-journal native head at the checkpoint.
    pub journal: TrustedNativeHead,
    /// Complete journal replay state at the checkpoint.
    pub history: WarmStart,
    /// Tree size of the publication note at the checkpoint.
    pub publication_size: u64,
    /// SHA-256 digest of the exact unsigned publication note body.
    pub publication_note_digest: [u8; 32],
    /// Complete native-log checkpoint census under the publication note.
    pub publication_log_states:
        std::collections::BTreeMap<([u8; 16], CheckpointKind), CheckpointV2>,
    /// Independently pinned genesis payload ID.
    pub genesis: TypedId,
    /// Independently pinned authority root Key_ID.
    pub root_key_id: [u8; 48],
}

/// Verified outputs and independent pins consumed by checkpoint assessment.
#[derive(Debug)]
pub struct ProofCheckpointInput<'a> {
    /// Exact canonical locator selected by the audit client.
    pub locator: &'a Locator,
    /// Independently installed authority pin; never a server-cache value.
    pub pin: &'a PinFile,
    /// Composition output for the same validated capsule.
    pub composition: &'a ProofComposition,
    /// Verified sections 3/4.
    pub native: &'a VerifiedNativeRolePaths,
    /// Verified sections 5/6.
    pub history: &'a VerifiedHistory,
    /// Verified section 8.
    pub note_time: &'a VerifiedNoteTime,
    /// Verified sections 9/10.
    pub publication: &'a VerifiedPublicationRoles,
    /// Verified section 7 cold-trust chain.
    pub cold_trust: &'a VerifiedColdTrust,
    /// Complete prior publication output supplied to warm section verification.
    ///
    /// This is input evidence, not a trust root by itself.  It must match the
    /// local checkpoint pin exactly before a warm basis is reported.
    pub prior_publication: Option<&'a VerifiedPublicationRoles>,
    /// Locally retained checkpoint being extended, or `None` for cold audit.
    pub warm_pin: Option<&'a ProofCheckpointPin>,
    /// Local checkpoint resource budget.
    pub budget: ProofCheckpointBudget,
}

/// Checkpoint assessment result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofCheckpointReport {
    /// Completion state.  Missing evidence and budget overflow are incomplete.
    pub completion: ProofCompletion,
    /// Authenticated basis when complete.
    pub basis: Option<ProofCheckpointBasis>,
    /// Exact missing dependencies or exhausted dimensions.
    pub missing_dependencies: BTreeSet<ProofCheckpointDependency>,
    /// Successor checkpoint minted from the covering heads and verified suffix.
    ///
    /// This value is present only for a complete assessment.  An incomplete
    /// result never advances durable checkpoint state.
    pub successor: Option<ProofCheckpointPin>,
}

/// Why checkpoint assessment refused contradictory input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofCheckpointErrorKind {
    /// Two independently pinned scopes differ.
    ScopeMismatch,
    /// Internally invalid checkpoint pin or output shape.
    InvalidValue,
    /// A covering native or publication position moves behind the pinned snapshot.
    MonotonicityViolation,
}

/// Exact contradictory field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofCheckpointError {
    /// Refusal class.
    pub kind: ProofCheckpointErrorKind,
    /// Logical field at which the contradiction was detected.
    pub field: &'static str,
    /// Semantic position of the contradiction. Typed checkpoint inputs have no
    /// wire offsets, so this is zero unless a future wire adapter supplies one.
    pub position: usize,
}

impl fmt::Display for ProofCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} at {} position {}",
            self.kind, self.field, self.position
        )
    }
}

impl Error for ProofCheckpointError {}

fn err(kind: ProofCheckpointErrorKind, field: &'static str) -> ProofCheckpointError {
    ProofCheckpointError {
        kind,
        field,
        position: 0,
    }
}

fn scope(field: &'static str) -> ProofCheckpointError {
    err(ProofCheckpointErrorKind::ScopeMismatch, field)
}

fn invalid(field: &'static str) -> ProofCheckpointError {
    err(ProofCheckpointErrorKind::InvalidValue, field)
}

fn monotonicity(field: &'static str) -> ProofCheckpointError {
    err(ProofCheckpointErrorKind::MonotonicityViolation, field)
}

fn typed_width(id: &TypedId) -> bool {
    id.digest.len() == id.alg.width()
}

fn native_alg(bytes: &[u8]) -> Option<HashAlg> {
    match bytes {
        b"sha384" => Some(HashAlg::Sha384),
        b"sha512" => Some(HashAlg::Sha512),
        _ => None,
    }
}

fn checkpoint_native_root(
    checkpoint: &CheckpointV2,
    field: &'static str,
) -> Result<TypedId, ProofCheckpointError> {
    let alg = native_alg(&checkpoint.native_root.0).ok_or_else(|| invalid(field))?;
    if checkpoint.native_root.1.len() != alg.width() {
        return Err(invalid(field));
    }
    Ok(TypedId {
        alg,
        digest: checkpoint.native_root.1.clone(),
    })
}

fn trusted_head(
    head: &VerifiedNativeHead,
    field: &'static str,
) -> Result<TrustedNativeHead, ProofCheckpointError> {
    Ok(TrustedNativeHead {
        payload: head.payload_id.clone(),
        size: head.checkpoint.size,
        root: checkpoint_native_root(&head.checkpoint, field)?,
    })
}

fn target_kind_for(subject: SubjectKind) -> CheckpointKind {
    match subject {
        SubjectKind::Land => CheckpointKind::Repo,
        SubjectKind::Artifact => CheckpointKind::Artifact,
    }
}

fn validate_typed_id(id: &TypedId, field: &'static str) -> Result<(), ProofCheckpointError> {
    if typed_width(id) {
        Ok(())
    } else {
        Err(invalid(field))
    }
}

fn validate_pin_shape(pin: &ProofCheckpointPin) -> Result<(), ProofCheckpointError> {
    validate_typed_id(&pin.target.payload, "checkpoint.target.payload")?;
    validate_typed_id(&pin.target.root, "checkpoint.target.root")?;
    validate_typed_id(&pin.journal.payload, "checkpoint.journal.payload")?;
    validate_typed_id(&pin.journal.root, "checkpoint.journal.root")?;
    validate_typed_id(&pin.genesis, "checkpoint.genesis")?;
    if pin.target.payload.alg != pin.target.root.alg
        || pin.journal.payload.alg != pin.journal.root.alg
        || pin.target.root.alg != pin.journal.root.alg
    {
        return Err(invalid("checkpoint.nativeHash"));
    }
    if !matches!(
        pin.target_kind,
        CheckpointKind::Repo | CheckpointKind::Artifact
    ) {
        return Err(invalid("checkpoint.targetKind"));
    }
    if pin.target_log == pin.journal_log {
        return Err(invalid("checkpoint.logs"));
    }
    if pin.history.domain != pin.locator.home.to_array()
        || pin.history.journal != pin.journal_log
        || pin.history.native_hash != pin.journal.root.alg
        || pin.history.first_seq != pin.journal.size
    {
        return Err(scope("checkpoint.history"));
    }
    if pin.history.prior_header_digest.len() != pin.history.native_hash.width()
        || pin.history.identity_root.len() != pin.history.native_hash.width()
    {
        return Err(invalid("checkpoint.history.digestWidth"));
    }
    let repository_binding = pin.history.bindings.get(&pin.locator.repository.0);
    if (pin.target_kind == CheckpointKind::Repo && repository_binding != Some(&pin.target_log))
        || (pin.target_kind == CheckpointKind::Artifact && repository_binding.is_none())
    {
        return Err(scope("checkpoint.repositoryBinding"));
    }
    let target_state = pin
        .publication_log_states
        .get(&(pin.target_log, pin.target_kind))
        .ok_or_else(|| scope("checkpoint.publicationCensus"))?;
    let journal_state = pin
        .publication_log_states
        .get(&(pin.journal_log, CheckpointKind::AuthorityJournal))
        .ok_or_else(|| scope("checkpoint.publicationCensus"))?;
    if target_state.size != pin.target.size
        || checkpoint_native_root(target_state, "checkpoint.publicationCensus")? != pin.target.root
        || journal_state.size != pin.journal.size
        || checkpoint_native_root(journal_state, "checkpoint.publicationCensus")?
            != pin.journal.root
    {
        return Err(scope("checkpoint.publicationCensus"));
    }
    Ok(())
}

fn validate_common_scope(input: &ProofCheckpointInput<'_>) -> Result<(), ProofCheckpointError> {
    let subject = &input.composition.subject;
    if input.locator.home.to_array() != subject.domain || input.locator.repository.0 != subject.repo
    {
        return Err(scope("locator"));
    }
    if input.pin.domain != subject.domain {
        return Err(scope("externalPin"));
    }
    let genesis_body = input
        .cold_trust
        .bootstrap
        .genesis
        .body()
        .map_err(|_| invalid("coldTrust.genesis"))?;
    if input.cold_trust.bootstrap.genesis.event.domain != subject.domain
        || genesis_body.journal_log != subject.journal_log
        || genesis_body.root_key_id != input.pin.root_id
    {
        return Err(scope("coldTrust"));
    }
    if input.native.target_cover.checkpoint.domain != subject.domain
        || input.native.target_cover.checkpoint.log != subject.target_log
        || input.native.target_cover.checkpoint.kind != target_kind_for(subject.kind)
        || input.native.journal_cover.checkpoint.domain != subject.domain
        || input.native.journal_cover.checkpoint.log != subject.journal_log
        || input.native.journal_cover.checkpoint.kind != CheckpointKind::AuthorityJournal
    {
        return Err(scope("native.logs"));
    }
    if input.history.end_start.domain != subject.domain
        || input.history.end_start.journal != subject.journal_log
        || input.history.end_start.native_hash.name() != input.pin.native_hash.as_slice()
    {
        return Err(scope("history.scope"));
    }
    if input.note_time.covering_note.note.digest32 != input.publication.covering_note_digest {
        return Err(scope("publication.coveringNote"));
    }
    if input.composition.publication_covering_size != Some(input.publication.covering_size)
        || input.composition.publication_max_cut != input.publication.max_cut
    {
        return Err(scope("publication.composition"));
    }
    if input.native.capsule_binding != input.note_time.capsule_binding {
        return Err(scope("capsuleBinding"));
    }
    Ok(())
}

fn checkpoint_usage(input: &ProofCheckpointInput<'_>) -> BTreeSet<ProofCheckpointDependency> {
    let mut missing = BTreeSet::new();
    let budget = input.budget;
    if input.locator.to_string().len() > budget.max_locator_bytes {
        missing.insert(ProofCheckpointDependency::Budget(
            CheckpointBudgetDimension::LocatorBytes,
        ));
    }
    let mut bindings = input.history.end_start.bindings.len();
    let mut policies = input.history.end_start.policies.len();
    let mut publication_logs = input.publication.log_states.len();
    if let Some(pin) = input.warm_pin {
        bindings = bindings.max(pin.history.bindings.len());
        policies = policies.max(pin.history.policies.len());
        publication_logs = publication_logs.max(pin.publication_log_states.len());
    }
    if let Some(prior) = input.prior_publication {
        publication_logs = publication_logs.max(prior.log_states.len());
    }
    if bindings > budget.max_warm_bindings {
        missing.insert(ProofCheckpointDependency::Budget(
            CheckpointBudgetDimension::WarmBindings,
        ));
    }
    if policies > budget.max_warm_policies {
        missing.insert(ProofCheckpointDependency::Budget(
            CheckpointBudgetDimension::WarmPolicies,
        ));
    }
    if publication_logs > budget.max_publication_logs {
        missing.insert(ProofCheckpointDependency::Budget(
            CheckpointBudgetDimension::PublicationLogs,
        ));
    }
    if input.native.historical_heads.len() > budget.max_historical_heads {
        missing.insert(ProofCheckpointDependency::Budget(
            CheckpointBudgetDimension::HistoricalHeads,
        ));
    }
    missing
}

fn compare_trusted(
    pin: &TrustedNativeHead,
    head: &VerifiedNativeHead,
    field: &'static str,
) -> Result<(), ProofCheckpointError> {
    if head.payload_id != pin.payload
        || head.checkpoint.size != pin.size
        || checkpoint_native_root(&head.checkpoint, field)? != pin.root
    {
        Err(scope(field))
    } else {
        Ok(())
    }
}

fn validate_warm_pin_scope(
    input: &ProofCheckpointInput<'_>,
    pin: &ProofCheckpointPin,
) -> Result<(), ProofCheckpointError> {
    validate_pin_shape(pin)?;
    let subject = &input.composition.subject;
    if pin.locator.home != input.locator.home || pin.locator.repository != input.locator.repository
    {
        return Err(scope("checkpoint.locator"));
    }
    if pin.target_log != subject.target_log
        || pin.journal_log != subject.journal_log
        || pin.target_kind != target_kind_for(subject.kind)
        || pin.genesis != input.pin.genesis
        || pin.root_key_id != input.pin.root_id
    {
        return Err(scope("checkpoint.roots"));
    }
    let prior_target = input
        .native
        .prior_target
        .as_ref()
        .ok_or_else(|| invalid("native.priorTarget"))?;
    let prior_journal = input
        .native
        .prior_journal
        .as_ref()
        .ok_or_else(|| invalid("native.priorJournal"))?;
    if input.native.target_cover.checkpoint.size < pin.target.size {
        return Err(monotonicity("checkpoint.target"));
    }
    if input.native.journal_cover.checkpoint.size < pin.journal.size {
        return Err(monotonicity("checkpoint.journal"));
    }
    if input.publication.covering_size < pin.publication_size {
        return Err(monotonicity("checkpoint.publicationNote"));
    }
    compare_trusted(&pin.target, prior_target, "checkpoint.target")?;
    compare_trusted(&pin.journal, prior_journal, "checkpoint.journal")?;
    if input.history.warm_start.as_ref() != Some(&pin.history) {
        return Err(scope("checkpoint.historyStart"));
    }
    let prior_note = input
        .note_time
        .prior_note
        .as_ref()
        .ok_or_else(|| invalid("noteTime.priorNote"))?;
    if prior_note.note.tree_size != pin.publication_size
        || prior_note.note.digest32 != pin.publication_note_digest
        || input.publication.prior_note_digest != Some(pin.publication_note_digest)
        || input.publication.first_position != pin.publication_size
    {
        return Err(scope("checkpoint.publicationNote"));
    }
    let prior_publication = input
        .prior_publication
        .ok_or_else(|| invalid("publication.priorCensus"))?;
    if prior_publication.covering_size != pin.publication_size
        || prior_publication.covering_note_digest != pin.publication_note_digest
        || prior_publication.log_states != pin.publication_log_states
    {
        return Err(scope("checkpoint.publicationCensus"));
    }
    Ok(())
}

fn successor_pin(
    input: &ProofCheckpointInput<'_>,
) -> Result<Option<ProofCheckpointPin>, ProofCheckpointError> {
    // A future warm replay can start only at the exact journal position whose
    // state was replayed here. If the covering journal checkpoint is ahead of
    // the proof suffix, this proof is still valid but is not a complete local
    // state checkpoint and must not manufacture one.
    if input.history.end_start.first_seq != input.native.journal_cover.checkpoint.size {
        return Ok(None);
    }
    let subject = &input.composition.subject;
    let target = trusted_head(&input.native.target_cover, "successor.target.root")?;
    let journal = trusted_head(&input.native.journal_cover, "successor.journal.root")?;
    let target_kind = target_kind_for(subject.kind);
    let target_state = input
        .publication
        .log_states
        .get(&(subject.target_log, target_kind))
        .ok_or_else(|| scope("checkpoint.publicationCensus"))?;
    let journal_state = input
        .publication
        .log_states
        .get(&(subject.journal_log, CheckpointKind::AuthorityJournal))
        .ok_or_else(|| scope("checkpoint.publicationCensus"))?;
    let target_root = checkpoint_native_root(target_state, "checkpoint.publicationCensus")?;
    let journal_root = checkpoint_native_root(journal_state, "checkpoint.publicationCensus")?;
    let target_newer = target_state.size > target.size;
    let journal_newer = journal_state.size > journal.size;
    let target_aligned = target_state.size == target.size && target_root == target.root;
    let journal_aligned = journal_state.size == journal.size && journal_root == journal.root;
    if (target_aligned || target_newer)
        && (journal_aligned || journal_newer)
        && (target_newer || journal_newer)
    {
        return Ok(None);
    }
    let successor = ProofCheckpointPin {
        locator: input.locator.clone(),
        target_log: subject.target_log,
        target_kind,
        journal_log: subject.journal_log,
        target,
        journal,
        history: input.history.end_start.clone(),
        publication_size: input.publication.covering_size,
        publication_note_digest: input.publication.covering_note_digest,
        publication_log_states: input.publication.log_states.clone(),
        genesis: input.pin.genesis.clone(),
        root_key_id: input.pin.root_id,
    };
    validate_pin_shape(&successor)?;
    Ok(Some(successor))
}

fn report_incomplete(
    missing_dependencies: BTreeSet<ProofCheckpointDependency>,
) -> ProofCheckpointReport {
    ProofCheckpointReport {
        completion: ProofCompletion::Incomplete,
        basis: None,
        missing_dependencies,
        successor: None,
    }
}

/// Assesses whether the verified proof is cold-complete or extends the exact
/// local warm checkpoint.
///
/// The function is deterministic and sans-I/O.  It reads no cache and performs
/// no section re-decoding.  Every input is an independently validated section
/// output or an independent caller pin.  A successful warm result means all
/// warm boundaries name the same snapshot; a successful cold result means none
/// of them does.  Mixed evidence remains incomplete unless it is positively
/// contradictory, in which case a hard refusal is returned.
pub fn assess_proof_checkpoint(
    input: &ProofCheckpointInput<'_>,
) -> Result<ProofCheckpointReport, ProofCheckpointError> {
    validate_common_scope(input)?;
    let mut missing = checkpoint_usage(input);
    if input.composition.completion != ProofCompletion::Complete || !input.composition.affirmative()
    {
        missing.insert(ProofCheckpointDependency::CompleteProof);
    }

    let native_target_warm = input.native.prior_target.is_some();
    let native_journal_warm = input.native.prior_journal.is_some();
    let history_warm = input.history.warm_start.is_some();
    let note_warm = input.note_time.prior_note.is_some();
    let publication_output_warm = input.publication.prior_note_digest.is_some();
    let publication_input_warm = input.prior_publication.is_some();
    let any_warm = native_target_warm
        || native_journal_warm
        || history_warm
        || note_warm
        || publication_output_warm
        || publication_input_warm;
    let all_warm = native_target_warm
        && native_journal_warm
        && history_warm
        && note_warm
        && publication_output_warm
        && publication_input_warm;

    if !any_warm {
        if !missing.is_empty() {
            return Ok(report_incomplete(missing));
        }
        return Ok(ProofCheckpointReport {
            completion: ProofCompletion::Complete,
            basis: Some(ProofCheckpointBasis::ColdComplete),
            missing_dependencies: BTreeSet::new(),
            successor: successor_pin(input)?,
        });
    }

    if !native_target_warm {
        missing.insert(ProofCheckpointDependency::NativeTargetBoundary);
    }
    if !native_journal_warm {
        missing.insert(ProofCheckpointDependency::NativeJournalBoundary);
    }
    if !history_warm {
        missing.insert(ProofCheckpointDependency::HistoryStart);
    }
    if !note_warm || !publication_output_warm {
        missing.insert(ProofCheckpointDependency::PublicationNote);
    }
    if !publication_input_warm {
        missing.insert(ProofCheckpointDependency::PublicationCensus);
    }
    let Some(pin) = input.warm_pin else {
        missing.insert(ProofCheckpointDependency::LocalSnapshot);
        return Ok(report_incomplete(missing));
    };
    if !all_warm || !missing.is_empty() {
        return Ok(report_incomplete(missing));
    }

    validate_warm_pin_scope(input, pin)?;
    Ok(ProofCheckpointReport {
        completion: ProofCompletion::Complete,
        basis: Some(ProofCheckpointBasis::WarmLocalSnapshot),
        missing_dependencies: BTreeSet::new(),
        successor: successor_pin(input)?,
    })
}
