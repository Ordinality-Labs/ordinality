//! Detector provider adapter (task 5.23).
//!
//! This module is the sans-I/O boundary between the signed-rule loader, one
//! selected detector provider and canonical `scanevidence/v1`. It prepares
//! bounded per-file logical inputs with the task-5.8 scanner-input codec,
//! invokes exactly one provider supplied by the caller, validates the typed
//! output it receives, and emits a redacted scan-evidence value plus a precise
//! run report. It does not resolve or measure the provider executable, open a
//! process, read a candidate from storage, decide admission, or retry a scan.
//!
//! Selection is exact and singular: [`ProviderSelection::engine_digest`] must
//! equal the digest in the authorized ruleset before the provider is invoked,
//! and the scan API has no alternate-provider input. A provider crash ends the
//! current run as unknown; later files are accounted as skipped without another
//! invocation. Any provider invocation failure is terminal for the current
//! run. There is no automatic fallback to an embedded or alternate engine.
//! The host may start a new, separately authorized run, but this
//! adapter never substitutes one inside one scan.
//!
//! Provider outcomes remain distinct. A completed engine report whose status
//! is [`EngineStatus::Unknown`] is an engine error, a provider's explicit
//! [`ProviderFileOutcome::Skipped`] is a skip, and complete no-match or match
//! reports are clean or matched respectively. Input-preparation failures,
//! invalid provider output and output-limit exhaustion are also recorded
//! separately. Only the final evidence verdict collapses these causes to the
//! wire format's `Unknown` discriminant.
//!
//! Input is bounded by file count, chunks per file, per-file logical bytes and
//! total accounted bytes. Output is bounded per provider invocation by match
//! and unknown counts, in aggregate by the finding cap, and finally by the
//! canonical evidence byte cap. External provider implementations must enforce
//! the per-invocation bounds before materializing output; the core validates
//! them again after the typed boundary. Errors, `Debug` output and reports carry
//! paths only inside canonical findings, and never carry input bytes, matched
//! secret bytes or rule-pattern bytes (requirements 10.4 and 10.6).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::detector_engine::{
    CompiledRuleSet, DetectorEngine, EngineMatch, EngineReport, EngineStatus, EngineUnknown,
    EngineUnknownKind, DEFAULT_MAX_MATCHES,
};
use crate::signed_rule_loader::AuthorizedRuleSet;
use pqvcs_server_error::error::{DomainError, ErrorClass, RefusalReason};
use pqvcs_server_foundation::rec_codec::{
    put_b, put_u64, Ctx, HashAlg, RecordError, TypedId, MAX_RECORD_BYTES,
};
use pqvcs_server_foundation::seams::{ensure_adapter_profile, AdapterProfile, SeamAdapter};
use pqvcs_server_identity::hard_authorization::PolicyScope;
use pqvcs_server_ops::rule_manifest::RuleTier;
use pqvcs_server_ops::scan_evidence::{
    Finding, FindingTier, ScanEvidence, Verdict, MAX_PATH_BYTES,
};
use pqvcs_server_ops::scan_input::{
    logical_input, reconstruct, LogicalInput, ScanInputErrorKind, MAX_LOGICAL_BYTES,
};

/// Default largest number of candidate files in one scan run.
pub const DEFAULT_MAX_SCAN_FILES: usize = 4_096;
/// Default largest number of byte chunks in one candidate file.
pub const DEFAULT_MAX_CHUNKS_PER_FILE: usize = 1_024;
/// Default largest number of unknown reasons accepted from one provider call.
pub const DEFAULT_MAX_UNKNOWNS_PER_FILE: usize = 64;

/// Bounds applied by the provider adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorAdapterLimits {
    max_files: usize,
    max_chunks_per_file: usize,
    max_file_logical_bytes: usize,
    max_total_logical_bytes: usize,
    max_output_findings: usize,
    max_unknowns_per_file: usize,
    max_evidence_bytes: usize,
}

impl DetectorAdapterLimits {
    /// Constructs nonzero limits.
    ///
    /// Per-file and total logical-input caps may be lower than, but never
    /// above, the scanner-input cap [`MAX_LOGICAL_BYTES`]. `max_evidence_bytes`
    /// may likewise tighten, but never exceed, the record codec cap
    /// [`MAX_RECORD_BYTES`]. `max_output_findings` and
    /// `max_unknowns_per_file` bound one provider invocation; the adapter also
    /// applies `max_output_findings` to the whole run.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        max_files: usize,
        max_chunks_per_file: usize,
        max_file_logical_bytes: usize,
        max_total_logical_bytes: usize,
        max_output_findings: usize,
        max_unknowns_per_file: usize,
        max_evidence_bytes: usize,
    ) -> Result<Self, DomainError> {
        if max_files == 0
            || max_chunks_per_file == 0
            || max_file_logical_bytes == 0
            || max_total_logical_bytes == 0
            || max_output_findings == 0
            || max_unknowns_per_file == 0
            || max_evidence_bytes == 0
            || max_file_logical_bytes > MAX_LOGICAL_BYTES
            || max_total_logical_bytes > MAX_LOGICAL_BYTES
            || max_evidence_bytes > MAX_RECORD_BYTES
        {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(Self {
                max_files,
                max_chunks_per_file,
                max_file_logical_bytes,
                max_total_logical_bytes,
                max_output_findings,
                max_unknowns_per_file,
                max_evidence_bytes,
            })
        }
    }

    /// Conservative interface defaults.
    pub fn interface_default() -> Self {
        Self {
            max_files: DEFAULT_MAX_SCAN_FILES,
            max_chunks_per_file: DEFAULT_MAX_CHUNKS_PER_FILE,
            max_file_logical_bytes: MAX_LOGICAL_BYTES,
            max_total_logical_bytes: MAX_LOGICAL_BYTES,
            max_output_findings: DEFAULT_MAX_MATCHES,
            max_unknowns_per_file: DEFAULT_MAX_UNKNOWNS_PER_FILE,
            max_evidence_bytes: MAX_RECORD_BYTES,
        }
    }

    /// Maximum candidate files in one run.
    pub const fn max_files(self) -> usize {
        self.max_files
    }

    /// Maximum byte chunks in one candidate file.
    pub const fn max_chunks_per_file(self) -> usize {
        self.max_chunks_per_file
    }

    /// Maximum logical bytes accounted for one file.
    pub const fn max_file_logical_bytes(self) -> usize {
        self.max_file_logical_bytes
    }

    /// Maximum accounted input bytes in one run.
    pub const fn max_total_logical_bytes(self) -> usize {
        self.max_total_logical_bytes
    }

    /// Maximum findings emitted for the run and accepted in one invocation.
    pub const fn max_output_findings(self) -> usize {
        self.max_output_findings
    }

    /// Maximum unknown reasons accepted in one invocation.
    pub const fn max_unknowns_per_file(self) -> usize {
        self.max_unknowns_per_file
    }

    /// Maximum canonical scan-evidence bytes emitted by the adapter.
    pub const fn max_evidence_bytes(self) -> usize {
        self.max_evidence_bytes
    }
}

impl Default for DetectorAdapterLimits {
    fn default() -> Self {
        Self::interface_default()
    }
}

/// One candidate file supplied as bounded byte chunks.
///
/// `path` is the server-recomputed post-image path used in scan evidence.
/// `chunks` are concatenated and passed through scanner-input reconstruction;
/// they are never copied into errors or reports.
pub struct AdapterFileInput<'a> {
    /// Canonical `/`-separated path in the scan-evidence W3 grammar.
    pub path: &'a [u8],
    /// Ordered raw byte chunks for this file.
    pub chunks: &'a [&'a [u8]],
}

impl fmt::Debug for AdapterFileInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self
            .chunks
            .iter()
            .fold(0usize, |total, chunk| total.saturating_add(chunk.len()));
        f.debug_struct("AdapterFileInput")
            .field("path_len", &self.path.len())
            .field("chunks", &self.chunks.len())
            .field("len", &len)
            .finish()
    }
}

/// Scan input for one candidate.
///
/// `scan_context` is the exact context that will be carried by the evidence.
/// Its domain, repository and epoch must match `policy_scope`, and the scope
/// epoch must be the epoch in the authorized ruleset version. `candidate` is
/// the exact typed candidate ID supplied by the server pipeline.
#[derive(Debug)]
pub struct AdapterScanInput<'a> {
    /// Exact scan-evidence context.
    pub scan_context: Ctx,
    /// Exact candidate payload ID.
    pub candidate: TypedId,
    /// Exact policy pre-state scope to which the ruleset was authorized.
    pub policy_scope: PolicyScope,
    /// Candidate files in server canonical delta order.
    pub files: Vec<AdapterFileInput<'a>>,
}

/// Output bounds the adapter requires for one provider invocation.
///
/// External providers or process adapters must enforce these bounds before
/// allocating or returning output. The core validates the typed response again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderOutputBounds {
    /// Maximum matches accepted from this invocation.
    pub max_matches: usize,
    /// Maximum unknown reasons accepted from this invocation.
    pub max_unknowns: usize,
}

/// Confidence state for a provider actual-use fact.
///
/// Provider adapters are trusted to report whether live verification or
/// candidate-controlled suppression was actually used. A crash or timeout can
/// make that impossible to establish; that state is explicit and is never a
/// confirmed negative fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ActualUseFact {
    /// A trusted provider or host established that the action did not occur.
    ConfirmedAbsent,
    /// A trusted provider or host established that the action did occur.
    ConfirmedPresent,
    /// Neither presence nor absence was established for the action.
    Unestablished,
}

impl ActualUseFact {
    /// Combines per-file facts into one run fact.
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::ConfirmedPresent, _) | (_, Self::ConfirmedPresent) => Self::ConfirmedPresent,
            (Self::Unestablished, _) | (_, Self::Unestablished) => Self::Unestablished,
            (Self::ConfirmedAbsent, Self::ConfirmedAbsent) => Self::ConfirmedAbsent,
        }
    }
}

/// One bounded provider invocation.
#[derive(Debug)]
pub struct ProviderScanRequest<'a, 'rules> {
    /// Exact authorized ruleset selected by signed policy.
    pub rules: &'a AuthorizedRuleSet<'rules>,
    /// Logical input bytes for this one file.
    pub input: &'a LogicalInput,
    /// Zero-based file index in the adapter input.
    pub file_index: usize,
    /// Output bounds for this invocation.
    pub output_bounds: ProviderOutputBounds,
}

/// Why a provider deliberately skipped an input before matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProviderSkipReason {
    /// The provider does not support the declared input coverage or encoding.
    UnsupportedInput,
    /// The input exceeds the provider's own stricter input bound.
    InputTooLarge,
    /// The provider declined because its internal resource budget was exhausted.
    ResourceExhausted,
}

impl ProviderSkipReason {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnsupportedInput => "ERR_DETECTOR_PROVIDER_UNSUPPORTED_INPUT",
            Self::InputTooLarge => "ERR_DETECTOR_PROVIDER_INPUT_TOO_LARGE",
            Self::ResourceExhausted => "ERR_DETECTOR_PROVIDER_RESOURCE_EXHAUSTED",
        }
    }
}

/// Why the selected provider invocation itself failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProviderRunError {
    /// The selected provider crashed, exited abnormally or violated its process boundary.
    Crashed,
    /// The selected provider could not be started or its channel became unavailable.
    Unavailable,
    /// The selected provider did not finish inside its externally imposed deadline.
    TimedOut,
}

impl ProviderRunError {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Crashed => "ERR_DETECTOR_PROVIDER_CRASHED",
            Self::Unavailable => "ERR_DETECTOR_PROVIDER_UNAVAILABLE",
            Self::TimedOut => "ERR_DETECTOR_PROVIDER_TIMED_OUT",
        }
    }
}

/// A failed provider invocation together with the actual-use facts the trusted
/// host or provider boundary could still establish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderRunFailure {
    /// Why the invocation failed.
    pub kind: ProviderRunError,
    /// Whether live credential verification was used before the failure.
    pub live_verification_used: ActualUseFact,
    /// Whether candidate-controlled inline suppression was applied before the failure.
    pub inline_suppression_applied: ActualUseFact,
}

impl ProviderRunFailure {
    /// Constructs a failure with explicit actual-use fact states.
    pub const fn new(
        kind: ProviderRunError,
        live_verification_used: ActualUseFact,
        inline_suppression_applied: ActualUseFact,
    ) -> Self {
        Self {
            kind,
            live_verification_used,
            inline_suppression_applied,
        }
    }

    /// Constructs a failure whose actual-use facts could not be established.
    pub const fn unestablished(kind: ProviderRunError) -> Self {
        Self::new(
            kind,
            ActualUseFact::Unestablished,
            ActualUseFact::Unestablished,
        )
    }
}

/// A completed or deliberately skipped provider scan of one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderFileOutcome {
    /// The provider completed and returned the engine report.
    Completed(EngineReport),
    /// The provider deliberately skipped before matching. This is not an
    /// engine error and is never a clean result.
    Skipped(ProviderSkipReason),
}

/// Typed response to one file scan.
///
/// The two negative facts are actual-use facts reported by the trusted provider
/// adapter. They are carried forward for quarantine evaluation; they never
/// make unknown output clean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderFileResponse {
    /// File outcome.
    pub outcome: ProviderFileOutcome,
    /// Whether live credential verification was used in this scan.
    pub live_verification_used: ActualUseFact,
    /// Whether candidate-controlled inline suppression was applied.
    pub inline_suppression_applied: ActualUseFact,
}

impl ProviderFileResponse {
    /// A completed response whose negative actual-use facts are confirmed absent.
    pub const fn completed(report: EngineReport) -> Self {
        Self {
            outcome: ProviderFileOutcome::Completed(report),
            live_verification_used: ActualUseFact::ConfirmedAbsent,
            inline_suppression_applied: ActualUseFact::ConfirmedAbsent,
        }
    }

    /// A deliberate provider skip whose negative actual-use facts are confirmed absent.
    pub const fn skipped(reason: ProviderSkipReason) -> Self {
        Self {
            outcome: ProviderFileOutcome::Skipped(reason),
            live_verification_used: ActualUseFact::ConfirmedAbsent,
            inline_suppression_applied: ActualUseFact::ConfirmedAbsent,
        }
    }
}

/// Detector provider seam. Implementations outside this crate may wrap a
/// process or service, but must enforce the invocation output bounds before
/// materializing a response and must return typed crash/unavailable/timeout
/// outcomes rather than substituting another engine.
pub trait DetectorProvider: SeamAdapter {
    /// Scans one bounded logical input with the exact authorized ruleset.
    fn scan_file(
        &mut self,
        request: ProviderScanRequest<'_, '_>,
    ) -> Result<ProviderFileResponse, ProviderRunFailure>;
}

/// The embedded task-5.9 matcher exposed as one provider implementation.
///
/// The adapter still binds selection, input, output and crash behavior. Whether
/// this provider is the policy-selected executable is established independently
/// by [`ProviderSelection`] and later promotion evidence.
///
/// The provider caches at most one [`CompiledRuleSet`] keyed by the incoming
/// ruleset's `(manifest_digest, engine_digest)` pair so multi-file scans avoid
/// recompiling every rule per file. [`fmt::Debug`] emits only limits, counts,
/// and digests, never NFA states or rule-pattern bytes.
pub struct EmbeddedDetectorProvider {
    engine: DetectorEngine,
    cached_rules: Option<CompiledRuleSet>,
    #[cfg(test)]
    compile_count: usize,
}

impl fmt::Debug for EmbeddedDetectorProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmbeddedDetectorProvider")
            .field("engine", &self.engine)
            .field("cached_rules", &self.cached_rules)
            .finish()
    }
}

impl EmbeddedDetectorProvider {
    /// Creates an embedded provider around an engine with explicit limits.
    pub const fn new(engine: DetectorEngine) -> Self {
        Self {
            engine,
            cached_rules: None,
            #[cfg(test)]
            compile_count: 0,
        }
    }

    /// Engine used by this provider.
    pub const fn engine(&self) -> DetectorEngine {
        self.engine
    }

    #[cfg(test)]
    pub(crate) const fn compile_count(&self) -> usize {
        self.compile_count
    }
}

impl Default for EmbeddedDetectorProvider {
    fn default() -> Self {
        Self::new(DetectorEngine::default())
    }
}

impl SeamAdapter for EmbeddedDetectorProvider {
    const ADAPTER_KIND: pqvcs_server_foundation::seams::AdapterKind =
        pqvcs_server_foundation::seams::AdapterKind::Production;
}

impl DetectorProvider for EmbeddedDetectorProvider {
    fn scan_file(
        &mut self,
        request: ProviderScanRequest<'_, '_>,
    ) -> Result<ProviderFileResponse, ProviderRunFailure> {
        let version = request.rules.version();
        let cache_hit = self.cached_rules.as_ref().is_some_and(|cached| {
            cached.manifest_digest() == version.manifest_digest
                && cached.engine_digest() == version.engine_digest
        });
        if !cache_hit {
            self.cached_rules = None;
        }
        let compiled = self.cached_rules.get_or_insert_with(|| {
            #[cfg(test)]
            {
                self.compile_count = self.compile_count.saturating_add(1);
            }
            self.engine.compile_rules(request.rules)
        });
        let base = self.engine.limits();
        let max_matches = base.max_matches().min(request.output_bounds.max_matches);
        let adjusted = match crate::detector_engine::DetectorLimits::new(
            base.window_bytes(),
            base.max_rule_bytes(),
            base.max_states(),
            base.max_work_units(),
            max_matches,
        ) {
            Ok(limits) => limits,
            Err(_) => base,
        };
        let report = DetectorEngine::new(adjusted).scan_compiled(compiled, request.input);
        Ok(ProviderFileResponse::completed(report))
    }
}

/// Host-established facts about the one selected provider.
///
/// The digest must come from the host's independent measurement of the exact
/// provider executable selected for this run. This adapter compares it with
/// the signed-policy ruleset before invocation; it does not measure the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderSelection {
    /// SHA-384 of the exact selected provider executable.
    pub engine_digest: [u8; 48],
    /// Whether that provider possesses any signing capability.
    pub provider_has_signing_capability: bool,
}

/// Provider facts carried forward to quarantine evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderRunFacts {
    /// Whether the selected provider had any signing capability.
    pub provider_has_signing_capability: bool,
    /// Whether live credential verification was used in any file scan.
    pub live_verification_used: ActualUseFact,
    /// Whether candidate-controlled inline suppression was applied in any file scan.
    pub inline_suppression_applied: ActualUseFact,
}

/// Why adapter input preparation skipped a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InputSkipReason {
    /// Reconstruction or logical input exceeded the configured input bound.
    InputTooLarge,
    /// Declared UTF-16 input was malformed and was never scanned as clean.
    MalformedUtf16,
    /// The configured total logical-input budget would be exceeded.
    TotalInputBudget,
}

/// Per-file scan disposition. Engine unknowns, provider skips and input skips
/// remain distinct in the report even though evidence uses verdict `Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FileScanOutcome {
    /// The provider completed the file with no match.
    Clean,
    /// The provider completed the file with at least one match.
    Matched,
    /// The engine completed only partially or reported malformed/unsupported rules.
    EngineUnknown,
    /// The provider explicitly skipped the file before matching.
    ProviderSkipped(ProviderSkipReason),
    /// Adapter input preparation skipped the file before provider invocation.
    InputSkipped(InputSkipReason),
    /// The selected provider invocation failed.
    ProviderFailed(ProviderRunError),
    /// The provider returned structurally inconsistent or over-budget output.
    InvalidProviderOutput,
    /// The file was not scanned because a preceding invocation failed.
    NotScannedAfterProviderFailure,
}

/// Redacted per-file report. Paths are not duplicated here; canonical findings
/// in the evidence carry the only path references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileScanReport {
    /// Zero-based input file index.
    pub file_index: usize,
    /// Exact file outcome.
    pub outcome: FileScanOutcome,
    /// Logical bytes accounted for the file, or raw bytes when logical input
    /// could not be constructed.
    pub accounted_bytes: u64,
    /// Bytes counted as scanned in evidence.
    pub scanned_bytes: u64,
    /// Accounted bytes counted as skipped in evidence.
    pub skipped_bytes: u64,
    /// Valid matches returned by the provider before aggregate output capping.
    pub provider_match_count: usize,
    /// Bounded engine unknowns returned by the provider.
    pub unknowns: Vec<EngineUnknown>,
}

/// Causes that make the whole run unknown. Several may be true at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterUnknownCauses {
    /// At least one completed engine report had status `Unknown`.
    pub engine_unknown: bool,
    /// At least one provider explicitly skipped a file.
    pub provider_skipped: bool,
    /// Input preparation or the total input budget skipped a file.
    pub input_skipped: bool,
    /// A provider returned structurally invalid or over-budget output.
    pub invalid_provider_output: bool,
    /// A provider or adapter output bound was exhausted.
    pub output_limit: bool,
    /// The selected provider invocation failed, if one did.
    pub provider_failure: Option<ProviderRunError>,
}

impl AdapterUnknownCauses {
    const fn new() -> Self {
        Self {
            engine_unknown: false,
            provider_skipped: false,
            input_skipped: false,
            invalid_provider_output: false,
            output_limit: false,
            provider_failure: None,
        }
    }

    /// Whether any cause makes the run unknown.
    pub const fn any(self) -> bool {
        self.engine_unknown
            || self.provider_skipped
            || self.input_skipped
            || self.invalid_provider_output
            || self.output_limit
            || self.provider_failure.is_some()
    }
}

/// Aggregate adapter outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdapterRunStatus {
    /// Every file completed with no findings and no unknown cause.
    Clean,
    /// Every file completed, no unknown cause exists, and findings are present.
    Matched,
    /// At least one input, provider, engine or output dimension is unknown.
    Unknown,
}

/// Complete redacted adapter result.
#[derive(Debug, Clone)]
pub struct AdapterRunReport {
    /// Canonical `scanevidence/v1` value generated by the adapter.
    pub evidence: ScanEvidence,
    /// Aggregate status corresponding to the evidence verdict.
    pub status: AdapterRunStatus,
    /// Exact unknown causes distinguished before wire encoding.
    pub causes: AdapterUnknownCauses,
    /// Per-file redacted outcomes in input order.
    pub files: Vec<FileScanReport>,
    /// Provider facts for quarantine evaluation.
    pub provider_facts: ProviderRunFacts,
    /// Number of times the selected provider was invoked.
    pub provider_invocations: usize,
    /// Total accounted input bytes. This is exact logical bytes when
    /// `exact_logical_input` is true; otherwise raw bytes are included for
    /// files whose logical form could not be constructed.
    pub accounted_input_bytes: u64,
    /// Whether every file's logical input was constructed exactly. Files
    /// skipped only because the total input budget was exhausted still have a
    /// known logical length.
    pub exact_logical_input: bool,
    /// Whether all files were reconstructed inside the configured input bounds.
    pub bounded_input_validated: bool,
    /// Deterministic work units reported by completed provider invocations.
    pub work_units: u64,
}

/// Why an adapter scan was refused before or rejected after invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdapterErrorKind {
    /// The selected provider digest differs from the authorized ruleset.
    ProviderSelectionMismatch,
    /// A simulation provider was offered where production policy was required.
    SimulationProviderInProduction,
    /// Scan context, policy scope or ruleset epoch disagree.
    ScanContextMismatch,
    /// The candidate typed ID digest width is malformed.
    InvalidCandidateId,
    /// A file path is outside the canonical scan-evidence W3 grammar.
    InvalidInputPath,
    /// Two input files use the same path, making finding attribution ambiguous.
    DuplicateInputPath,
    /// The number of files exceeds the configured bound.
    TooManyFiles,
    /// A file has more chunks than the configured bound.
    TooManyChunks,
    /// Even empty canonical evidence exceeds the configured output byte bound.
    OutputBoundTooSmall,
    /// The output bounds cannot carry at least one tier-1 finding for every
    /// affected path, so faithful evidence cannot be represented.
    Tier1OutputUnrepresentable,
    /// The adapter could not construct canonical evidence from validated facts.
    EvidenceNotCanonical,
}

impl AdapterErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ProviderSelectionMismatch => "ERR_DETECTOR_PROVIDER_SELECTION_MISMATCH",
            Self::SimulationProviderInProduction => {
                "ERR_DETECTOR_SIMULATION_PROVIDER_IN_PRODUCTION"
            }
            Self::ScanContextMismatch => "ERR_DETECTOR_SCAN_CONTEXT_MISMATCH",
            Self::InvalidCandidateId => "ERR_DETECTOR_INVALID_CANDIDATE_ID",
            Self::InvalidInputPath => "ERR_DETECTOR_INVALID_INPUT_PATH",
            Self::DuplicateInputPath => "ERR_DETECTOR_DUPLICATE_INPUT_PATH",
            Self::TooManyFiles => "ERR_DETECTOR_TOO_MANY_FILES",
            Self::TooManyChunks => "ERR_DETECTOR_TOO_MANY_CHUNKS",
            Self::OutputBoundTooSmall => "ERR_DETECTOR_OUTPUT_BOUND_TOO_SMALL",
            Self::Tier1OutputUnrepresentable => "ERR_DETECTOR_TIER1_OUTPUT_UNREPRESENTABLE",
            Self::EvidenceNotCanonical => "ERR_DETECTOR_EVIDENCE_NOT_CANONICAL",
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::InvalidCandidateId
            | Self::InvalidInputPath
            | Self::DuplicateInputPath
            | Self::TooManyFiles
            | Self::TooManyChunks
            | Self::OutputBoundTooSmall
            | Self::EvidenceNotCanonical => ErrorClass::InvalidInput,
            Self::Tier1OutputUnrepresentable => ErrorClass::ResourceExhausted,
            Self::ProviderSelectionMismatch
            | Self::SimulationProviderInProduction
            | Self::ScanContextMismatch => ErrorClass::Policy,
        }
    }
}

/// Exact adapter refusal. `position` is the relevant file index for file-shape
/// errors and zero otherwise. No path, input, secret or rule bytes are exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AdapterError {
    kind: AdapterErrorKind,
    position: usize,
}

impl AdapterError {
    const fn new(kind: AdapterErrorKind, position: usize) -> Self {
        Self { kind, position }
    }

    /// Refusal kind.
    pub const fn kind(self) -> AdapterErrorKind {
        self.kind
    }

    /// Zero-based file index where relevant, or zero.
    pub const fn position(self) -> usize {
        self.position
    }

    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        self.kind.code()
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        self.kind.class()
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at item {}", self.code(), self.position)
    }
}

impl std::error::Error for AdapterError {}

/// Detector provider adapter bound to input/output limits and adapter policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorProviderAdapter {
    limits: DetectorAdapterLimits,
    profile: AdapterProfile,
}

impl DetectorProviderAdapter {
    /// Creates an adapter. `profile` is enforced before the first invocation.
    pub const fn new(limits: DetectorAdapterLimits, profile: AdapterProfile) -> Self {
        Self { limits, profile }
    }

    /// Limits used by this adapter.
    pub const fn limits(self) -> DetectorAdapterLimits {
        self.limits
    }

    /// Adapter profile required by this adapter.
    pub const fn profile(self) -> AdapterProfile {
        self.profile
    }

    /// Scans `input` through exactly the selected `provider`.
    ///
    /// The method returns a report for every provider outcome, including crash
    /// and skip. It returns `Err` only when the scan request itself is not
    /// authorized or cannot yield canonical evidence. A provider error is data
    /// in the report, never a hidden retry or fallback.
    pub fn scan<P: DetectorProvider + ?Sized>(
        &self,
        provider: &mut P,
        selection: ProviderSelection,
        rules: &AuthorizedRuleSet<'_>,
        input: AdapterScanInput<'_>,
    ) -> Result<AdapterRunReport, AdapterError> {
        if ensure_adapter_profile(provider, self.profile).is_err() {
            return Err(AdapterError::new(
                AdapterErrorKind::SimulationProviderInProduction,
                0,
            ));
        }
        if selection.engine_digest != rules.version().engine_digest {
            return Err(AdapterError::new(
                AdapterErrorKind::ProviderSelectionMismatch,
                0,
            ));
        }
        self.validate_request(rules, &input)?;

        let rule_manifest = TypedId {
            alg: HashAlg::Sha384,
            digest: rules.version().manifest_digest.to_vec(),
        };
        let base = ScanEvidence {
            ctx: input.scan_context.clone(),
            candidate: input.candidate.clone(),
            rule_manifest,
            verdict: Verdict::Unknown,
            scanned_bytes: 0,
            skipped_bytes: 0,
            findings: Vec::new(),
        };
        let base_len = encoded_canonical_evidence_len(&base)
            .map_err(|_| AdapterError::new(AdapterErrorKind::EvidenceNotCanonical, 0))?;
        if base_len > self.limits.max_evidence_bytes {
            return Err(AdapterError::new(AdapterErrorKind::OutputBoundTooSmall, 0));
        }

        let output_bounds = ProviderOutputBounds {
            max_matches: self.limits.max_output_findings,
            max_unknowns: self.limits.max_unknowns_per_file,
        };
        let mut runner = ScanRunner::new(base, base_len, self.limits, selection);
        runner.run(provider, rules, &input, output_bounds);
        runner.finish()
    }

    fn validate_request(
        &self,
        rules: &AuthorizedRuleSet<'_>,
        input: &AdapterScanInput<'_>,
    ) -> Result<(), AdapterError> {
        if input.scan_context.domain != input.policy_scope.domain
            || input.scan_context.repo != input.policy_scope.repo
            || input.scan_context.policy_epoch != input.policy_scope.epoch
            || rules.scope() != input.policy_scope
            || rules.version().policy_epoch != input.policy_scope.epoch
        {
            return Err(AdapterError::new(AdapterErrorKind::ScanContextMismatch, 0));
        }
        if input.candidate.digest.len() != input.candidate.alg.width() {
            return Err(AdapterError::new(AdapterErrorKind::InvalidCandidateId, 0));
        }
        validate_scan_input_shape(self.limits, input)
    }
}

pub(crate) fn validate_scan_input_shape(
    limits: DetectorAdapterLimits,
    input: &AdapterScanInput<'_>,
) -> Result<(), AdapterError> {
    if input.files.len() > limits.max_files {
        return Err(AdapterError::new(AdapterErrorKind::TooManyFiles, 0));
    }
    let mut paths = BTreeSet::new();
    for (file_index, file) in input.files.iter().enumerate() {
        if !valid_scan_path(file.path) {
            return Err(AdapterError::new(
                AdapterErrorKind::InvalidInputPath,
                file_index,
            ));
        }
        if !paths.insert(file.path) {
            return Err(AdapterError::new(
                AdapterErrorKind::DuplicateInputPath,
                file_index,
            ));
        }
        if file.chunks.len() > limits.max_chunks_per_file {
            return Err(AdapterError::new(
                AdapterErrorKind::TooManyChunks,
                file_index,
            ));
        }
    }
    Ok(())
}

impl Default for DetectorProviderAdapter {
    fn default() -> Self {
        Self::new(DetectorAdapterLimits::default(), AdapterProfile::Production)
    }
}

fn valid_scan_path(path: &[u8]) -> bool {
    path.len() <= MAX_PATH_BYTES
        && path.split(|byte| *byte == b'/').all(|segment| {
            (1..=255).contains(&segment.len())
                && segment != b"."
                && segment != b".."
                && segment
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        })
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn encoded_finding(finding: &Finding) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::new();
    put_b(&mut out, &finding.rule_id)?;
    put_u64(&mut out, finding.tier as u64);
    put_b(&mut out, &finding.path)?;
    put_u64(&mut out, finding.start_offset);
    put_u64(&mut out, finding.end_offset);
    Ok(out)
}

fn encoded_canonical_evidence_len(evidence: &ScanEvidence) -> Result<usize, RecordError> {
    let bytes = evidence.encode()?;
    let decoded = ScanEvidence::decode(&bytes)?;
    if decoded == *evidence {
        Ok(bytes.len())
    } else {
        Err(RecordError::new(
            pqvcs_server_foundation::rec_codec::RecordErrorKind::InvalidValue,
            0,
        ))
    }
}

fn validate_engine_report(
    report: &EngineReport,
    logical_len: usize,
    rules: &AuthorizedRuleSet<'_>,
    output_bounds: ProviderOutputBounds,
) -> Result<Vec<EngineMatch>, ()> {
    if report.logical_bytes != logical_len
        || report.matches.len() > output_bounds.max_matches
        || report.unknowns.len() > output_bounds.max_unknowns
        || report.windows_planned > pqvcs_server_ops::scan_input::MAX_WINDOWS
    {
        return Err(());
    }
    if logical_len != 0
        && report.windows_planned == 0
        && matches!(report.status, EngineStatus::Clean | EngineStatus::Matched)
    {
        return Err(());
    }
    let expected = if !report.unknowns.is_empty() {
        EngineStatus::Unknown
    } else if report.matches.is_empty() {
        EngineStatus::Clean
    } else {
        EngineStatus::Matched
    };
    if report.status != expected {
        return Err(());
    }
    let overlap = rules.manifest().overlap_bytes;
    let mut seen = BTreeSet::new();
    for finding in &report.matches {
        let Some(rule) = rules.rules().get(finding.rule_index) else {
            return Err(());
        };
        if finding.rule_id.as_slice() != rule.rule_id()
            || finding.tier != rule.tier()
            || finding.end <= finding.start
            || finding.end > logical_len
            || usize_to_u64(finding.end.saturating_sub(finding.start)) > overlap
        {
            return Err(());
        }
        if !seen.insert((finding.rule_index, finding.start, finding.end)) {
            return Err(());
        }
    }
    for unknown in &report.unknowns {
        if unknown
            .rule_index
            .is_some_and(|rule_index| rule_index >= rules.rules().len())
        {
            return Err(());
        }
    }
    let mut matches = report.matches.clone();
    matches.sort_by_key(|finding| (finding.start, finding.end, finding.rule_index));
    Ok(matches)
}

fn finding_from_match(path: &[u8], finding: &EngineMatch) -> Finding {
    Finding {
        rule_id: finding.rule_id.clone(),
        tier: match finding.tier {
            RuleTier::Quarantine => FindingTier::Tier1,
            RuleTier::Advisory => FindingTier::Tier2,
        },
        path: path.to_vec(),
        start_offset: usize_to_u64(finding.start),
        end_offset: usize_to_u64(finding.end),
    }
}

enum PreparedFile {
    Prepared(LogicalInput, u64),
    Skipped(InputSkipReason, u64),
}

fn prepare_file(file: &AdapterFileInput<'_>, limits: DetectorAdapterLimits) -> PreparedFile {
    let raw_len = file.chunks.iter().fold(0u64, |total, chunk| {
        total.saturating_add(usize_to_u64(chunk.len()))
    });
    let raw = match reconstruct(file.chunks) {
        Ok(raw) => raw,
        Err(_) => {
            return PreparedFile::Skipped(InputSkipReason::InputTooLarge, raw_len);
        }
    };
    let input = match logical_input(&raw) {
        Ok(input) => input,
        Err(error) => {
            let reason = match error.kind {
                ScanInputErrorKind::Utf16OddLength | ScanInputErrorKind::Utf16Unpaired => {
                    InputSkipReason::MalformedUtf16
                }
                _ => InputSkipReason::InputTooLarge,
            };
            return PreparedFile::Skipped(reason, raw_len);
        }
    };
    let logical_len = input.bytes().len();
    if logical_len > limits.max_file_logical_bytes {
        PreparedFile::Skipped(InputSkipReason::InputTooLarge, usize_to_u64(logical_len))
    } else {
        PreparedFile::Prepared(input, usize_to_u64(logical_len))
    }
}

struct CandidateFinding {
    encoded: Vec<u8>,
    finding: Finding,
}

struct ScanRunner {
    base: ScanEvidence,
    base_len: usize,
    limits: DetectorAdapterLimits,
    causes: AdapterUnknownCauses,
    files: Vec<FileScanReport>,
    tier1_by_path: BTreeMap<Vec<u8>, CandidateFinding>,
    filler_candidates: BTreeMap<Vec<u8>, CandidateFinding>,
    evidence_encoding_failed: bool,
    scanned_bytes: u64,
    skipped_bytes: u64,
    accounted_input_bytes: u64,
    exact_logical_input: bool,
    bounded_input_validated: bool,
    provider_failed: bool,
    provider_invocations: usize,
    provider_facts: ProviderRunFacts,
    work_units: u64,
}

impl ScanRunner {
    fn new(
        base: ScanEvidence,
        base_len: usize,
        limits: DetectorAdapterLimits,
        selection: ProviderSelection,
    ) -> Self {
        Self {
            base,
            base_len,
            limits,
            causes: AdapterUnknownCauses::new(),
            files: Vec::new(),
            tier1_by_path: BTreeMap::new(),
            filler_candidates: BTreeMap::new(),
            evidence_encoding_failed: false,
            scanned_bytes: 0,
            skipped_bytes: 0,
            accounted_input_bytes: 0,
            exact_logical_input: true,
            bounded_input_validated: true,
            provider_failed: false,
            provider_invocations: 0,
            provider_facts: ProviderRunFacts {
                provider_has_signing_capability: selection.provider_has_signing_capability,
                live_verification_used: ActualUseFact::ConfirmedAbsent,
                inline_suppression_applied: ActualUseFact::ConfirmedAbsent,
            },
            work_units: 0,
        }
    }

    fn run<P: DetectorProvider + ?Sized>(
        &mut self,
        provider: &mut P,
        rules: &AuthorizedRuleSet<'_>,
        input: &AdapterScanInput<'_>,
        output_bounds: ProviderOutputBounds,
    ) {
        for (file_index, file) in input.files.iter().enumerate() {
            let prepared = prepare_file(file, self.limits);
            let (logical, accounted_bytes, preparation_skip) = match prepared {
                PreparedFile::Prepared(input, accounted) => (Some(input), accounted, None),
                PreparedFile::Skipped(reason, accounted) => (None, accounted, Some(reason)),
            };
            self.accounted_input_bytes = self.accounted_input_bytes.saturating_add(accounted_bytes);
            if preparation_skip.is_some() {
                self.exact_logical_input = false;
                self.bounded_input_validated = false;
            }

            if let Some(reason) = preparation_skip {
                self.input_skip(file_index, reason, accounted_bytes);
                continue;
            }
            if usize_to_u64(self.limits.max_total_logical_bytes) < self.accounted_input_bytes {
                self.bounded_input_validated = false;
                self.input_skip(
                    file_index,
                    InputSkipReason::TotalInputBudget,
                    accounted_bytes,
                );
                continue;
            }
            if self.provider_failed {
                self.not_scanned(file_index, accounted_bytes);
                continue;
            }
            let Some(logical_input) = logical else {
                self.input_skip(file_index, InputSkipReason::InputTooLarge, accounted_bytes);
                continue;
            };

            self.provider_invocations = self.provider_invocations.saturating_add(1);
            let request = ProviderScanRequest {
                rules,
                input: &logical_input,
                file_index,
                output_bounds,
            };
            match provider.scan_file(request) {
                Err(failure) => {
                    self.provider_facts.live_verification_used = self
                        .provider_facts
                        .live_verification_used
                        .join(failure.live_verification_used);
                    self.provider_facts.inline_suppression_applied = self
                        .provider_facts
                        .inline_suppression_applied
                        .join(failure.inline_suppression_applied);
                    let error = failure.kind;
                    if self.causes.provider_failure.is_none() {
                        self.causes.provider_failure = Some(error);
                    }
                    self.provider_failed = true;
                    self.provider_failure(file_index, error, accounted_bytes);
                }
                Ok(response) => {
                    self.provider_facts.live_verification_used = self
                        .provider_facts
                        .live_verification_used
                        .join(response.live_verification_used);
                    self.provider_facts.inline_suppression_applied = self
                        .provider_facts
                        .inline_suppression_applied
                        .join(response.inline_suppression_applied);
                    match response.outcome {
                        ProviderFileOutcome::Skipped(reason) => {
                            self.causes.provider_skipped = true;
                            self.provider_skip(file_index, reason, accounted_bytes);
                        }
                        ProviderFileOutcome::Completed(report) => self.completed(
                            file_index,
                            file.path,
                            &logical_input,
                            accounted_bytes,
                            report,
                            rules,
                            output_bounds,
                        ),
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_file(
        &mut self,
        file_index: usize,
        outcome: FileScanOutcome,
        accounted_bytes: u64,
        scanned_bytes: u64,
        skipped_bytes: u64,
        provider_match_count: usize,
        unknowns: Vec<EngineUnknown>,
    ) {
        self.scanned_bytes = self.scanned_bytes.saturating_add(scanned_bytes);
        self.skipped_bytes = self.skipped_bytes.saturating_add(skipped_bytes);
        self.files.push(FileScanReport {
            file_index,
            outcome,
            accounted_bytes,
            scanned_bytes,
            skipped_bytes,
            provider_match_count,
            unknowns,
        });
    }

    fn input_skip(&mut self, file_index: usize, reason: InputSkipReason, accounted_bytes: u64) {
        self.causes.input_skipped = true;
        self.push_file(
            file_index,
            FileScanOutcome::InputSkipped(reason),
            accounted_bytes,
            0,
            accounted_bytes,
            0,
            Vec::new(),
        );
    }

    fn provider_skip(
        &mut self,
        file_index: usize,
        reason: ProviderSkipReason,
        accounted_bytes: u64,
    ) {
        self.push_file(
            file_index,
            FileScanOutcome::ProviderSkipped(reason),
            accounted_bytes,
            0,
            accounted_bytes,
            0,
            Vec::new(),
        );
    }

    fn provider_failure(
        &mut self,
        file_index: usize,
        error: ProviderRunError,
        accounted_bytes: u64,
    ) {
        self.push_file(
            file_index,
            FileScanOutcome::ProviderFailed(error),
            accounted_bytes,
            0,
            accounted_bytes,
            0,
            Vec::new(),
        );
    }

    fn not_scanned(&mut self, file_index: usize, accounted_bytes: u64) {
        self.push_file(
            file_index,
            FileScanOutcome::NotScannedAfterProviderFailure,
            accounted_bytes,
            0,
            accounted_bytes,
            0,
            Vec::new(),
        );
    }

    fn insert_filler(&mut self, candidate: CandidateFinding) {
        if self.filler_candidates.len() >= self.limits.max_output_findings {
            let canonically_later = self
                .filler_candidates
                .keys()
                .next_back()
                .is_some_and(|largest| candidate.encoded.as_slice() >= largest.as_slice());
            if canonically_later {
                self.causes.output_limit = true;
                return;
            }
            self.filler_candidates.pop_last();
            self.causes.output_limit = true;
        }
        self.filler_candidates
            .insert(candidate.encoded.clone(), candidate);
    }

    fn add_match(&mut self, path: &[u8], engine_match: &EngineMatch) {
        let finding = finding_from_match(path, engine_match);
        let encoded = match encoded_finding(&finding) {
            Ok(encoded) => encoded,
            Err(_) => {
                self.evidence_encoding_failed = true;
                return;
            }
        };
        let candidate = CandidateFinding { encoded, finding };
        if candidate.finding.tier != FindingTier::Tier1 {
            self.insert_filler(candidate);
            return;
        }
        match self.tier1_by_path.get(path) {
            None => {
                self.tier1_by_path.insert(path.to_vec(), candidate);
            }
            Some(existing) if candidate.encoded < existing.encoded => {
                if let Some(demoted) = self.tier1_by_path.insert(path.to_vec(), candidate) {
                    self.insert_filler(demoted);
                }
            }
            Some(_) => self.insert_filler(candidate),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn completed(
        &mut self,
        file_index: usize,
        path: &[u8],
        logical_input: &LogicalInput,
        accounted_bytes: u64,
        report: EngineReport,
        rules: &AuthorizedRuleSet<'_>,
        output_bounds: ProviderOutputBounds,
    ) {
        let valid_matches = match validate_engine_report(
            &report,
            logical_input.bytes().len(),
            rules,
            output_bounds,
        ) {
            Ok(matches) => matches,
            Err(()) => {
                self.causes.invalid_provider_output = true;
                self.push_file(
                    file_index,
                    FileScanOutcome::InvalidProviderOutput,
                    accounted_bytes,
                    0,
                    accounted_bytes,
                    report.matches.len(),
                    Vec::new(),
                );
                return;
            }
        };
        self.work_units = self
            .work_units
            .saturating_add(usize_to_u64(report.work_units));
        if report
            .unknowns
            .iter()
            .any(|unknown| unknown.kind == EngineUnknownKind::OutputLimit)
        {
            self.causes.output_limit = true;
        }
        let provider_match_count = valid_matches.len();
        for engine_match in &valid_matches {
            self.add_match(path, engine_match);
        }
        let outcome = match report.status {
            EngineStatus::Clean => FileScanOutcome::Clean,
            EngineStatus::Matched => FileScanOutcome::Matched,
            EngineStatus::Unknown => FileScanOutcome::EngineUnknown,
        };
        if report.status == EngineStatus::Unknown {
            self.causes.engine_unknown = true;
        }
        let complete = matches!(report.status, EngineStatus::Clean | EngineStatus::Matched);
        self.push_file(
            file_index,
            outcome,
            accounted_bytes,
            if complete { accounted_bytes } else { 0 },
            if complete { 0 } else { accounted_bytes },
            provider_match_count,
            report.unknowns,
        );
    }

    fn finish(mut self) -> Result<AdapterRunReport, AdapterError> {
        if self.evidence_encoding_failed {
            return Err(AdapterError::new(AdapterErrorKind::EvidenceNotCanonical, 0));
        }
        let tier1_by_path = std::mem::take(&mut self.tier1_by_path);
        let filler_candidates = std::mem::take(&mut self.filler_candidates);
        let mut tier1_representatives: Vec<_> = tier1_by_path.into_values().collect();
        tier1_representatives.sort_by(|left, right| left.encoded.cmp(&right.encoded));
        if tier1_representatives.len() > self.limits.max_output_findings {
            return Err(AdapterError::new(
                AdapterErrorKind::Tier1OutputUnrepresentable,
                0,
            ));
        }

        let mut retained_candidates = Vec::new();
        let mut evidence_len = self.base_len;
        for candidate in tier1_representatives {
            let next = evidence_len.saturating_add(candidate.encoded.len());
            if next > self.limits.max_evidence_bytes {
                return Err(AdapterError::new(
                    AdapterErrorKind::Tier1OutputUnrepresentable,
                    0,
                ));
            }
            evidence_len = next;
            retained_candidates.push(candidate);
        }

        let filler_slots = self
            .limits
            .max_output_findings
            .saturating_sub(retained_candidates.len());
        let mut filler_candidates = filler_candidates.into_values();
        for candidate in filler_candidates.by_ref().take(filler_slots) {
            let next = evidence_len.saturating_add(candidate.encoded.len());
            if next > self.limits.max_evidence_bytes {
                self.causes.output_limit = true;
                break;
            }
            evidence_len = next;
            retained_candidates.push(candidate);
        }
        if filler_candidates.next().is_some() {
            self.causes.output_limit = true;
        }

        retained_candidates.sort_by(|left, right| left.encoded.cmp(&right.encoded));
        let retained: Vec<_> = retained_candidates
            .into_iter()
            .map(|candidate| candidate.finding)
            .collect();
        let has_tier1 = retained
            .iter()
            .any(|finding| finding.tier == FindingTier::Tier1);
        let verdict = if self.causes.any() {
            Verdict::Unknown
        } else if has_tier1 {
            Verdict::HitTier1
        } else if retained.is_empty() {
            Verdict::Clean
        } else {
            Verdict::HitTier2Only
        };
        let status = match verdict {
            Verdict::Clean => AdapterRunStatus::Clean,
            Verdict::HitTier1 | Verdict::HitTier2Only => AdapterRunStatus::Matched,
            Verdict::Unknown => AdapterRunStatus::Unknown,
        };
        let evidence = ScanEvidence {
            findings: retained,
            verdict,
            scanned_bytes: self.scanned_bytes,
            skipped_bytes: self.skipped_bytes,
            ..self.base
        };
        let canonical_len = encoded_canonical_evidence_len(&evidence)
            .map_err(|_| AdapterError::new(AdapterErrorKind::EvidenceNotCanonical, 0))?;
        if canonical_len > self.limits.max_evidence_bytes {
            return Err(AdapterError::new(AdapterErrorKind::EvidenceNotCanonical, 0));
        }
        Ok(AdapterRunReport {
            evidence,
            status,
            causes: self.causes,
            files: self.files,
            provider_facts: self.provider_facts,
            provider_invocations: self.provider_invocations,
            accounted_input_bytes: self.accounted_input_bytes,
            exact_logical_input: self.exact_logical_input,
            bounded_input_validated: self.bounded_input_validated,
            work_units: self.work_units,
        })
    }
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property 11/AT-C07/AT-C09: detector provider adapter
    use super::*;
    use crate::signed_rule_loader::{RuleBytes, RuleResolution, SignedRuleLoader};
    use aws_lc_rs::digest;
    use pqvcs_server_foundation::rec_codec::{put_b, HashAlg};
    use pqvcs_server_foundation::seams::AdapterKind;
    use pqvcs_server_ops::rule_manifest::{RuleEntry, RuleManifest};
    use pqvcs_server_ops::scan_input::logical_input;
    use pqvcs_wire::policy::{Policy, Rule, Voter};
    use std::collections::VecDeque;

    const ENGINE: [u8; 48] = [0x51; 48];
    const TOKEN_RULE: &[u8] = br"\btok_[A-Z0-9]{8}\b";
    const UNSUPPORTED_RULE: &[u8] = br"abc*";

    fn sha384(bytes: &[u8]) -> [u8; 48] {
        let digest = digest::digest(&digest::SHA384, bytes);
        let mut out = [0u8; 48];
        out.copy_from_slice(digest.as_ref());
        out
    }

    fn strict_pk(fill: u8) -> Vec<u8> {
        let mut out = Vec::new();
        put_b(&mut out, b"ML-DSA-87").unwrap();
        put_b(&mut out, &vec![fill; 2_592]).unwrap();
        out
    }

    fn scope() -> PolicyScope {
        PolicyScope {
            domain: [1; 16],
            repo: Some([2; 16]),
            epoch: 7,
        }
    }

    fn policy(manifest_digest: [u8; 48]) -> Policy {
        Policy {
            domain: scope().domain,
            repo: scope().repo,
            epoch: scope().epoch,
            previous: vec![3; 48],
            proposer_account: [4; 16],
            proposer_key: [5; 48],
            update_threshold: 1,
            voters: vec![Voter {
                account: [6; 16],
                typed_pk: strict_pk(7),
                role: 1,
            }],
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: true,
            max_requests: 1,
            request_lifetime_ms: 1,
            rules: vec![Rule::Detector {
                engine: ENGINE,
                rule_set: manifest_digest,
            }],
        }
    }

    fn ruleset(
        specs: &[(&'static [u8], RuleTier, &'static [u8])],
        overlap: u64,
    ) -> AuthorizedRuleSet<'static> {
        let mut ordered: Vec<_> = specs.to_vec();
        ordered.sort_by(|left, right| left.0.cmp(right.0));
        let manifest = RuleManifest {
            engine_id: b"embedded-test-0".to_vec(),
            engine_digest: ENGINE,
            overlap_bytes: overlap,
            rules: ordered
                .iter()
                .map(|(rule_id, tier, bytes)| RuleEntry {
                    rule_id: rule_id.to_vec(),
                    tier: *tier,
                    rule_digest: sha384(bytes),
                })
                .collect(),
        };
        let manifest_bytes: &'static [u8] =
            Box::leak(manifest.encode().unwrap().into_boxed_slice());
        let artifacts: &'static [RuleBytes<'static>] = Box::leak(
            ordered
                .iter()
                .map(|(rule_id, _, bytes)| RuleBytes { rule_id, bytes })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        let policy = policy(sha384(manifest_bytes));
        SignedRuleLoader::new(&policy, scope())
            .unwrap()
            .load(RuleResolution {
                engine_digest: ENGINE,
                manifest_bytes,
                rules: artifacts,
            })
            .unwrap()
    }

    fn token_ruleset() -> AuthorizedRuleSet<'static> {
        ruleset(&[(b"runtime-token", RuleTier::Quarantine, TOKEN_RULE)], 64)
    }

    fn advisory_token_ruleset() -> AuthorizedRuleSet<'static> {
        ruleset(&[(b"runtime-token", RuleTier::Advisory, TOKEN_RULE)], 64)
    }

    fn runtime_token() -> Vec<u8> {
        let mut token = b"tok_".to_vec();
        for index in 0..8u8 {
            token.push(b'A'.saturating_add(index));
        }
        token
    }

    fn leaked_file(path: &'static [u8], bytes: &[u8]) -> AdapterFileInput<'static> {
        let bytes: &'static [u8] = Box::leak(bytes.to_vec().into_boxed_slice());
        let chunks: &'static [&[u8]] = Box::leak(vec![bytes].into_boxed_slice());
        AdapterFileInput { path, chunks }
    }

    fn scan_input(files: Vec<AdapterFileInput<'static>>) -> AdapterScanInput<'static> {
        AdapterScanInput {
            scan_context: Ctx {
                domain: scope().domain,
                journal: [9; 16],
                repo: scope().repo,
                target_log: [10; 16],
                policy_epoch: scope().epoch,
            },
            candidate: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![8; 48],
            },
            policy_scope: scope(),
            files,
        }
    }

    fn selection() -> ProviderSelection {
        ProviderSelection {
            engine_digest: ENGINE,
            provider_has_signing_capability: false,
        }
    }

    fn sim_adapter(limits: DetectorAdapterLimits) -> DetectorProviderAdapter {
        DetectorProviderAdapter::new(limits, AdapterProfile::Simulation)
    }

    fn embedded_scan(
        rules: &AuthorizedRuleSet<'_>,
        files: Vec<AdapterFileInput<'static>>,
    ) -> AdapterRunReport {
        let mut provider = EmbeddedDetectorProvider::default();
        DetectorProviderAdapter::default()
            .scan(&mut provider, selection(), rules, scan_input(files))
            .unwrap()
    }

    enum Step {
        Response(ProviderFileResponse),
        Failure(ProviderRunError),
        FailureWithFacts(ProviderRunFailure),
    }

    struct ScriptProvider {
        steps: VecDeque<Step>,
        calls: usize,
    }

    impl ScriptProvider {
        fn new(steps: Vec<Step>) -> Self {
            Self {
                steps: steps.into(),
                calls: 0,
            }
        }
    }

    impl SeamAdapter for ScriptProvider {
        const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
    }

    impl DetectorProvider for ScriptProvider {
        fn scan_file(
            &mut self,
            _request: ProviderScanRequest<'_, '_>,
        ) -> Result<ProviderFileResponse, ProviderRunFailure> {
            self.calls = self.calls.saturating_add(1);
            match self.steps.pop_front().unwrap() {
                Step::Response(response) => Ok(response),
                Step::Failure(error) => Err(ProviderRunFailure::unestablished(error)),
                Step::FailureWithFacts(failure) => Err(failure),
            }
        }
    }

    fn unknown_report(logical_len: usize) -> EngineReport {
        EngineReport {
            status: EngineStatus::Unknown,
            matches: Vec::new(),
            unknowns: vec![EngineUnknown {
                kind: EngineUnknownKind::Timeout,
                rule_index: Some(0),
                position: 0,
            }],
            logical_bytes: logical_len,
            windows_planned: 1,
            work_units: 1,
        }
    }

    fn completed_report(
        logical_len: usize,
        matches: Vec<EngineMatch>,
        windows_planned: usize,
    ) -> EngineReport {
        EngineReport {
            status: if matches.is_empty() {
                EngineStatus::Clean
            } else {
                EngineStatus::Matched
            },
            matches,
            unknowns: Vec::new(),
            logical_bytes: logical_len,
            windows_planned,
            work_units: 1,
        }
    }

    fn engine_match(
        rules: &AuthorizedRuleSet<'_>,
        rule_index: usize,
        start: usize,
        end: usize,
    ) -> EngineMatch {
        let rule = &rules.rules()[rule_index];
        EngineMatch {
            rule_index,
            rule_id: rule.rule_id().to_vec(),
            tier: rule.tier(),
            start,
            end,
        }
    }

    fn mixed_ruleset() -> AuthorizedRuleSet<'static> {
        ruleset(
            &[
                (b"advisory-rule", RuleTier::Advisory, br"adv"),
                (b"quarantine-rule", RuleTier::Quarantine, br"tok"),
            ],
            64,
        )
    }

    #[test]
    fn matched_and_clean_are_distinct_and_canonical() {
        let token = runtime_token();
        let matched = embedded_scan(
            &token_ruleset(),
            vec![leaked_file(
                b"src/config.txt",
                &[b"prefix ".as_slice(), &token].concat(),
            )],
        );
        assert_eq!(matched.status, AdapterRunStatus::Matched);
        assert_eq!(matched.evidence.verdict, Verdict::HitTier1);
        assert!(!matched.causes.any());
        assert_eq!(matched.evidence.findings.len(), 1);
        let finding = &matched.evidence.findings[0];
        assert_eq!(finding.rule_id, b"runtime-token");
        assert_eq!(finding.path, b"src/config.txt");
        assert_eq!(finding.start_offset, 7);
        assert_eq!(
            finding.end_offset,
            finding.start_offset + u64::try_from(token.len()).unwrap()
        );
        assert_eq!(
            matched.evidence.scanned_bytes,
            matched.accounted_input_bytes
        );
        assert_eq!(matched.evidence.skipped_bytes, 0);
        let encoded = matched.evidence.encode().unwrap();
        assert_eq!(ScanEvidence::decode(&encoded).unwrap(), matched.evidence);

        let clean = embedded_scan(
            &token_ruleset(),
            vec![leaked_file(b"src/config.txt", b"clean")],
        );
        assert_eq!(clean.status, AdapterRunStatus::Clean);
        assert_eq!(clean.evidence.verdict, Verdict::Clean);
        assert!(clean.evidence.findings.is_empty());
        assert!(clean.evidence.is_clean());
    }

    #[test]
    fn engine_unknown_and_provider_skip_are_distinct_and_never_clean() {
        let unsupported = ruleset(
            &[(b"unsupported", RuleTier::Quarantine, UNSUPPORTED_RULE)],
            64,
        );
        let engine_report = embedded_scan(&unsupported, vec![leaked_file(b"src/lib.rs", b"abc")]);
        assert_eq!(engine_report.status, AdapterRunStatus::Unknown);
        assert_eq!(engine_report.evidence.verdict, Verdict::Unknown);
        assert!(engine_report.causes.engine_unknown);
        assert!(!engine_report.causes.provider_skipped);
        assert!(!engine_report.evidence.is_clean());
        assert_eq!(
            engine_report.files[0].outcome,
            FileScanOutcome::EngineUnknown
        );

        let mut provider = ScriptProvider::new(vec![Step::Response(
            ProviderFileResponse::skipped(ProviderSkipReason::UnsupportedInput),
        )]);
        let report = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut provider,
                selection(),
                &token_ruleset(),
                scan_input(vec![leaked_file(b"src/lib.rs", b"abc")]),
            )
            .unwrap();
        assert_eq!(report.status, AdapterRunStatus::Unknown);
        assert!(report.causes.provider_skipped);
        assert!(!report.causes.engine_unknown);
        assert_eq!(
            report.files[0].outcome,
            FileScanOutcome::ProviderSkipped(ProviderSkipReason::UnsupportedInput)
        );
        assert_eq!(report.evidence.scanned_bytes, 0);
        assert_eq!(report.evidence.skipped_bytes, report.accounted_input_bytes);
    }

    #[test]
    fn provider_crash_stops_invocations_and_never_falls_back() {
        let mut primary = ScriptProvider::new(vec![Step::Failure(ProviderRunError::Crashed)]);
        let fallback = ScriptProvider::new(vec![]);
        let files = vec![
            leaked_file(b"a.txt", b"aaaa"),
            leaked_file(b"b.txt", b"bbbb"),
            leaked_file(b"c.txt", b"cccc"),
        ];
        let report = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut primary,
                selection(),
                &token_ruleset(),
                scan_input(files),
            )
            .unwrap();

        assert_eq!(primary.calls, 1);
        assert_eq!(fallback.calls, 0);
        assert_eq!(report.provider_invocations, 1);
        assert_eq!(report.status, AdapterRunStatus::Unknown);
        assert_eq!(
            report.causes.provider_failure,
            Some(ProviderRunError::Crashed)
        );
        assert_eq!(
            report.files[0].outcome,
            FileScanOutcome::ProviderFailed(ProviderRunError::Crashed)
        );
        assert_eq!(
            report.files[1].outcome,
            FileScanOutcome::NotScannedAfterProviderFailure
        );
        assert_eq!(
            report.files[2].outcome,
            FileScanOutcome::NotScannedAfterProviderFailure
        );
        assert_eq!(report.evidence.scanned_bytes, 0);
        assert_eq!(report.evidence.skipped_bytes, 12);
    }

    #[test]
    fn timeout_with_unestablished_use_facts_does_not_confirm_nonuse_or_invoke_later_files() {
        let mut provider = ScriptProvider::new(vec![Step::FailureWithFacts(
            ProviderRunFailure::unestablished(ProviderRunError::TimedOut),
        )]);
        let report = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut provider,
                selection(),
                &token_ruleset(),
                scan_input(vec![
                    leaked_file(b"a.txt", b"aaaa"),
                    leaked_file(b"b.txt", b"bbbb"),
                ]),
            )
            .unwrap();

        assert_eq!(provider.calls, 1);
        assert_eq!(report.provider_invocations, 1);
        assert_eq!(
            report.causes.provider_failure,
            Some(ProviderRunError::TimedOut)
        );
        assert_eq!(
            report.provider_facts.live_verification_used,
            ActualUseFact::Unestablished
        );
        assert_eq!(
            report.provider_facts.inline_suppression_applied,
            ActualUseFact::Unestablished
        );
        assert_eq!(
            report.files[1].outcome,
            FileScanOutcome::NotScannedAfterProviderFailure
        );
    }

    #[test]
    fn failure_preserves_independently_established_actual_use_facts() {
        let mut provider =
            ScriptProvider::new(vec![Step::FailureWithFacts(ProviderRunFailure::new(
                ProviderRunError::Crashed,
                ActualUseFact::ConfirmedPresent,
                ActualUseFact::ConfirmedAbsent,
            ))]);
        let report = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut provider,
                selection(),
                &token_ruleset(),
                scan_input(vec![leaked_file(b"a.txt", b"aaaa")]),
            )
            .unwrap();

        assert_eq!(
            report.provider_facts.live_verification_used,
            ActualUseFact::ConfirmedPresent
        );
        assert_eq!(
            report.provider_facts.inline_suppression_applied,
            ActualUseFact::ConfirmedAbsent
        );
    }

    #[test]
    fn selection_mismatch_wrong_context_and_simulation_policy_do_not_invoke() {
        let mut wrong = selection();
        wrong.engine_digest = [0x52; 48];
        let mut provider = ScriptProvider::new(vec![]);
        let error = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut provider,
                wrong,
                &token_ruleset(),
                scan_input(vec![leaked_file(b"a.txt", b"aaaa")]),
            )
            .unwrap_err();
        assert_eq!(error.kind(), AdapterErrorKind::ProviderSelectionMismatch);
        assert_eq!(provider.calls, 0);

        let mut input = scan_input(vec![leaked_file(b"a.txt", b"aaaa")]);
        input.scan_context.policy_epoch = input.scan_context.policy_epoch.saturating_add(1);
        let error = sim_adapter(DetectorAdapterLimits::default())
            .scan(&mut provider, selection(), &token_ruleset(), input)
            .unwrap_err();
        assert_eq!(error.kind(), AdapterErrorKind::ScanContextMismatch);
        assert_eq!(provider.calls, 0);

        let error = DetectorProviderAdapter::default()
            .scan(
                &mut provider,
                selection(),
                &token_ruleset(),
                scan_input(vec![leaked_file(b"a.txt", b"aaaa")]),
            )
            .unwrap_err();
        assert_eq!(
            error.kind(),
            AdapterErrorKind::SimulationProviderInProduction
        );
        assert_eq!(provider.calls, 0);
    }

    #[test]
    fn same_epoch_ruleset_from_another_scope_is_rejected_before_invocation() {
        for mutate in 0..2u8 {
            let mut input = scan_input(vec![leaked_file(b"a.txt", b"aaaa")]);
            if mutate == 0 {
                input.policy_scope.repo = Some([3; 16]);
            } else {
                input.policy_scope.domain = [4; 16];
            }
            input.scan_context.domain = input.policy_scope.domain;
            input.scan_context.repo = input.policy_scope.repo;
            input.scan_context.policy_epoch = input.policy_scope.epoch;
            assert_eq!(input.policy_scope.epoch, scope().epoch);

            let mut provider = ScriptProvider::new(vec![]);
            let error = sim_adapter(DetectorAdapterLimits::default())
                .scan(&mut provider, selection(), &token_ruleset(), input)
                .unwrap_err();
            assert_eq!(error.kind(), AdapterErrorKind::ScanContextMismatch);
            assert_eq!(provider.calls, 0);
        }
    }

    #[test]
    fn input_size_and_total_bounds_are_skips_not_clean() {
        let limits = DetectorAdapterLimits::new(16, 4, 5, 9, 16, 8, MAX_RECORD_BYTES).unwrap();
        let mut provider = EmbeddedDetectorProvider::default();
        let report = DetectorProviderAdapter::new(limits, AdapterProfile::Production)
            .scan(
                &mut provider,
                selection(),
                &token_ruleset(),
                scan_input(vec![
                    leaked_file(b"a.txt", b"123456"),
                    leaked_file(b"b.txt", b"1234"),
                ]),
            )
            .unwrap();
        assert_eq!(report.status, AdapterRunStatus::Unknown);
        assert!(report.causes.input_skipped);
        assert_eq!(
            report.files[0].outcome,
            FileScanOutcome::InputSkipped(InputSkipReason::InputTooLarge)
        );
        assert_eq!(
            report.files[1].outcome,
            FileScanOutcome::InputSkipped(InputSkipReason::TotalInputBudget)
        );
        assert_eq!(report.evidence.verdict, Verdict::Unknown);
        assert!(!report.evidence.is_clean());
        assert!(!report.bounded_input_validated);
    }

    #[test]
    fn malformed_utf16_is_input_skip_not_clean() {
        let report = embedded_scan(
            &token_ruleset(),
            vec![leaked_file(b"utf16.txt", &[0xff, 0xfe, b'a'])],
        );
        assert_eq!(report.status, AdapterRunStatus::Unknown);
        assert!(report.causes.input_skipped);
        assert_eq!(
            report.files[0].outcome,
            FileScanOutcome::InputSkipped(InputSkipReason::MalformedUtf16)
        );
        assert!(!report.exact_logical_input);
        assert!(!report.evidence.is_clean());
    }

    #[test]
    fn output_bound_preserves_bounded_prefix_and_makes_unknown() {
        let token_one = runtime_token();
        let mut token_two = runtime_token();
        token_two[4] = b'Z';
        let limits = DetectorAdapterLimits::new(16, 4, 1024, 2048, 1, 8, MAX_RECORD_BYTES).unwrap();
        let mut provider = EmbeddedDetectorProvider::default();
        let report = DetectorProviderAdapter::new(limits, AdapterProfile::Production)
            .scan(
                &mut provider,
                selection(),
                &advisory_token_ruleset(),
                scan_input(vec![
                    leaked_file(b"a.txt", &token_one),
                    leaked_file(b"b.txt", &token_two),
                ]),
            )
            .unwrap();
        assert_eq!(report.status, AdapterRunStatus::Unknown);
        assert_eq!(report.evidence.verdict, Verdict::Unknown);
        assert!(report.causes.output_limit);
        assert!(!report.causes.engine_unknown);
        assert_eq!(report.evidence.findings.len(), 1);
        assert_eq!(report.files.len(), 2);
        assert!(report
            .files
            .iter()
            .all(|file| file.outcome == FileScanOutcome::Matched));
    }

    #[test]
    fn count_cap_preserves_one_tier1_finding_per_path_over_advisory() {
        let rules = mixed_ruleset();
        let advisory = engine_match(&rules, 0, 0, 3);
        let tier1 = engine_match(&rules, 1, 0, 3);
        let mut provider = ScriptProvider::new(vec![
            Step::Response(ProviderFileResponse::completed(completed_report(
                3,
                vec![advisory],
                1,
            ))),
            Step::Response(ProviderFileResponse::completed(completed_report(
                3,
                vec![tier1],
                1,
            ))),
        ]);
        let limits = DetectorAdapterLimits::new(16, 4, 1024, 2048, 1, 8, MAX_RECORD_BYTES).unwrap();
        let report = sim_adapter(limits)
            .scan(
                &mut provider,
                selection(),
                &rules,
                scan_input(vec![
                    leaked_file(b"a.txt", b"abc"),
                    leaked_file(b"z.txt", b"abc"),
                ]),
            )
            .unwrap();

        assert_eq!(report.status, AdapterRunStatus::Unknown);
        assert!(report.causes.output_limit);
        assert_eq!(report.evidence.findings.len(), 1);
        assert_eq!(report.evidence.findings[0].tier, FindingTier::Tier1);
        assert_eq!(report.evidence.findings[0].path, b"z.txt");
    }

    #[test]
    fn byte_cap_preserves_one_tier1_finding_per_path_over_advisory() {
        let rules = mixed_ruleset();
        let input = scan_input(vec![
            leaked_file(b"a.txt", b"abc"),
            leaked_file(b"z.txt", b"abc"),
        ]);
        let base = ScanEvidence {
            ctx: input.scan_context.clone(),
            candidate: input.candidate.clone(),
            rule_manifest: TypedId {
                alg: HashAlg::Sha384,
                digest: rules.version().manifest_digest.to_vec(),
            },
            verdict: Verdict::Unknown,
            scanned_bytes: 0,
            skipped_bytes: 0,
            findings: Vec::new(),
        };
        let base_len = encoded_canonical_evidence_len(&base).unwrap();
        let tier1 = engine_match(&rules, 1, 0, 3);
        let tier1_finding = finding_from_match(b"z.txt", &tier1);
        let tier1_len = encoded_finding(&tier1_finding).unwrap().len();
        let byte_cap = base_len.saturating_add(tier1_len);

        let advisory = engine_match(&rules, 0, 0, 3);
        let mut provider = ScriptProvider::new(vec![
            Step::Response(ProviderFileResponse::completed(completed_report(
                3,
                vec![advisory],
                1,
            ))),
            Step::Response(ProviderFileResponse::completed(completed_report(
                3,
                vec![tier1],
                1,
            ))),
        ]);
        let limits = DetectorAdapterLimits::new(16, 4, 1024, 2048, 8, 8, byte_cap).unwrap();
        let report = sim_adapter(limits)
            .scan(&mut provider, selection(), &rules, input)
            .unwrap();

        assert_eq!(report.status, AdapterRunStatus::Unknown);
        assert!(report.causes.output_limit);
        assert_eq!(report.evidence.findings.len(), 1);
        assert_eq!(report.evidence.findings[0].tier, FindingTier::Tier1);
        assert_eq!(report.evidence.findings[0].path, b"z.txt");
        assert_eq!(report.evidence.encode().unwrap().len(), byte_cap);
    }

    #[test]
    fn unrepresentable_tier1_paths_fail_closed_under_count_cap() {
        let rules = mixed_ruleset();
        let first = engine_match(&rules, 1, 0, 3);
        let second = engine_match(&rules, 1, 0, 3);
        let mut provider = ScriptProvider::new(vec![
            Step::Response(ProviderFileResponse::completed(completed_report(
                3,
                vec![first],
                1,
            ))),
            Step::Response(ProviderFileResponse::completed(completed_report(
                3,
                vec![second],
                1,
            ))),
        ]);
        let limits = DetectorAdapterLimits::new(16, 4, 1024, 2048, 1, 8, MAX_RECORD_BYTES).unwrap();
        let error = sim_adapter(limits)
            .scan(
                &mut provider,
                selection(),
                &rules,
                scan_input(vec![
                    leaked_file(b"a.txt", b"abc"),
                    leaked_file(b"z.txt", b"abc"),
                ]),
            )
            .unwrap_err();

        assert_eq!(error.kind(), AdapterErrorKind::Tier1OutputUnrepresentable);
        assert_eq!(error.class(), ErrorClass::ResourceExhausted);
    }

    #[test]
    fn inconsistent_or_overbudget_provider_output_is_unknown() {
        let token = runtime_token();
        let input_len = token.len();
        let logical = logical_input(&token).unwrap();
        let good_report = EmbeddedDetectorProvider::default()
            .scan_file(ProviderScanRequest {
                rules: &token_ruleset(),
                input: &logical,
                file_index: 0,
                output_bounds: ProviderOutputBounds {
                    max_matches: 10,
                    max_unknowns: 10,
                },
            })
            .unwrap();
        let ProviderFileOutcome::Completed(mut bad_report) = good_report.outcome else {
            panic!("embedded provider must complete");
        };
        bad_report.status = EngineStatus::Clean;
        let mut provider = ScriptProvider::new(vec![Step::Response(
            ProviderFileResponse::completed(bad_report),
        )]);
        let report = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut provider,
                selection(),
                &token_ruleset(),
                scan_input(vec![leaked_file(b"a.txt", &token)]),
            )
            .unwrap();
        assert_eq!(
            input_len,
            usize::try_from(report.accounted_input_bytes).unwrap()
        );
        assert_eq!(report.status, AdapterRunStatus::Unknown);
        assert!(report.causes.invalid_provider_output);
        assert_eq!(
            report.files[0].outcome,
            FileScanOutcome::InvalidProviderOutput
        );
        assert!(report.evidence.findings.is_empty());
    }

    #[test]
    fn zero_window_completion_is_invalid_for_nonempty_input_but_valid_when_empty() {
        let mut provider = ScriptProvider::new(vec![Step::Response(
            ProviderFileResponse::completed(completed_report(4, Vec::new(), 0)),
        )]);
        let report = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut provider,
                selection(),
                &token_ruleset(),
                scan_input(vec![leaked_file(b"a.txt", b"abcd")]),
            )
            .unwrap();
        assert_eq!(report.status, AdapterRunStatus::Unknown);
        assert!(report.causes.invalid_provider_output);
        assert_eq!(
            report.files[0].outcome,
            FileScanOutcome::InvalidProviderOutput
        );
        assert_eq!(report.evidence.scanned_bytes, 0);

        let mut provider = ScriptProvider::new(vec![Step::Response(
            ProviderFileResponse::completed(completed_report(0, Vec::new(), 0)),
        )]);
        let report = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut provider,
                selection(),
                &token_ruleset(),
                scan_input(vec![leaked_file(b"empty.txt", b"")]),
            )
            .unwrap();
        assert_eq!(report.status, AdapterRunStatus::Clean);
        assert_eq!(report.evidence.verdict, Verdict::Clean);
        assert!(!report.causes.any());
        assert_eq!(report.provider_invocations, 1);
    }

    #[test]
    fn invalid_input_shape_is_refused_before_invocation() {
        let limits = DetectorAdapterLimits::new(1, 1, 1024, 2048, 16, 8, MAX_RECORD_BYTES).unwrap();
        let mut provider = ScriptProvider::new(vec![]);
        let files = vec![leaked_file(b"a.txt", b"a"), leaked_file(b"b.txt", b"b")];
        let error = sim_adapter(limits)
            .scan(
                &mut provider,
                selection(),
                &token_ruleset(),
                scan_input(files),
            )
            .unwrap_err();
        assert_eq!(error.kind(), AdapterErrorKind::TooManyFiles);
        assert_eq!(provider.calls, 0);

        let error = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut provider,
                selection(),
                &token_ruleset(),
                scan_input(vec![leaked_file(b"../escape", b"a")]),
            )
            .unwrap_err();
        assert_eq!(error.kind(), AdapterErrorKind::InvalidInputPath);
        assert_eq!(error.position(), 0);
        assert_eq!(provider.calls, 0);

        let error = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut provider,
                selection(),
                &token_ruleset(),
                scan_input(vec![
                    leaked_file(b"same.txt", b"a"),
                    leaked_file(b"same.txt", b"b"),
                ]),
            )
            .unwrap_err();
        assert_eq!(error.kind(), AdapterErrorKind::DuplicateInputPath);
        assert_eq!(error.position(), 1);
    }

    #[test]
    fn negative_provider_facts_are_carried_without_changing_scan_verdict() {
        let token = runtime_token();
        let logical = logical_input(&token).unwrap();
        let report = EmbeddedDetectorProvider::default()
            .scan_file(ProviderScanRequest {
                rules: &token_ruleset(),
                input: &logical,
                file_index: 0,
                output_bounds: ProviderOutputBounds {
                    max_matches: 10,
                    max_unknowns: 10,
                },
            })
            .unwrap();
        let mut response = report;
        response.live_verification_used = ActualUseFact::ConfirmedPresent;
        response.inline_suppression_applied = ActualUseFact::ConfirmedPresent;
        let mut provider = ScriptProvider::new(vec![Step::Response(response)]);
        let mut selected = selection();
        selected.provider_has_signing_capability = true;
        let report = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut provider,
                selected,
                &token_ruleset(),
                scan_input(vec![leaked_file(b"a.txt", &token)]),
            )
            .unwrap();
        assert_eq!(report.evidence.verdict, Verdict::HitTier1);
        assert!(report.provider_facts.provider_has_signing_capability);
        assert_eq!(
            report.provider_facts.live_verification_used,
            ActualUseFact::ConfirmedPresent
        );
        assert_eq!(
            report.provider_facts.inline_suppression_applied,
            ActualUseFact::ConfirmedPresent
        );
    }

    #[test]
    fn report_and_error_debug_output_never_contains_input_or_rule_bytes() {
        let token = runtime_token();
        let report = embedded_scan(
            &token_ruleset(),
            vec![leaked_file(
                b"src/config.txt",
                &[b"value=".as_slice(), &token].concat(),
            )],
        );
        let rendered = format!("{report:?}");
        let token_text = std::str::from_utf8(&token).unwrap();
        assert!(!rendered.contains(token_text));
        assert!(!rendered.contains("tok_[A-Z0-9]"));

        let mut wrong = selection();
        wrong.engine_digest = [0x53; 48];
        let error = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut EmbeddedDetectorProvider::default(),
                wrong,
                &token_ruleset(),
                scan_input(vec![leaked_file(b"src/config.txt", &token)]),
            )
            .unwrap_err();
        let error_text = format!("{error}");
        assert!(!error_text.contains(token_text));
        assert!(!error_text.contains("src/config.txt"));
    }

    #[test]
    fn manual_engine_unknown_response_is_reported_as_engine_error() {
        let len = 4usize;
        let mut provider = ScriptProvider::new(vec![Step::Response(
            ProviderFileResponse::completed(unknown_report(len)),
        )]);
        let report = sim_adapter(DetectorAdapterLimits::default())
            .scan(
                &mut provider,
                selection(),
                &token_ruleset(),
                scan_input(vec![leaked_file(b"a.txt", b"abcd")]),
            )
            .unwrap();
        assert_eq!(report.status, AdapterRunStatus::Unknown);
        assert!(report.causes.engine_unknown);
        assert!(!report.causes.provider_skipped);
        assert_eq!(report.files[0].unknowns[0].kind, EngineUnknownKind::Timeout);
        assert_eq!(report.evidence.verdict, Verdict::Unknown);
    }

    #[test]
    fn embedded_provider_compiles_ruleset_once_across_multifile_batch() {
        const FILE_COUNT: usize = 40;
        let rules = token_ruleset();
        let token = runtime_token();
        let mut files = Vec::with_capacity(FILE_COUNT);
        for index in 0..FILE_COUNT {
            let path: &'static [u8] = Box::leak(
                format!("src/file_{index:02}.txt")
                    .into_bytes()
                    .into_boxed_slice(),
            );
            let body = if index == 17 {
                [b"secret=".as_slice(), &token].concat()
            } else {
                format!("clean content for file {index}").into_bytes()
            };
            files.push(leaked_file(path, &body));
        }

        let mut provider = EmbeddedDetectorProvider::default();
        let report = DetectorProviderAdapter::default()
            .scan(&mut provider, selection(), &rules, scan_input(files))
            .unwrap();

        assert_eq!(provider.compile_count(), 1);
        assert_eq!(report.provider_invocations, FILE_COUNT);
        assert_eq!(report.files.len(), FILE_COUNT);
        assert_eq!(report.status, AdapterRunStatus::Matched);
        assert_eq!(report.evidence.verdict, Verdict::HitTier1);
        assert_eq!(report.evidence.findings.len(), 1);
        assert_eq!(report.evidence.findings[0].path, b"src/file_17.txt");
    }

    fn assert_reports_equal(left: &AdapterRunReport, right: &AdapterRunReport) {
        assert_eq!(
            left.evidence.encode().unwrap(),
            right.evidence.encode().unwrap()
        );
        assert_eq!(left.status, right.status);
        assert_eq!(left.causes, right.causes);
        assert_eq!(left.files, right.files);
        assert_eq!(left.provider_facts, right.provider_facts);
        assert_eq!(left.provider_invocations, right.provider_invocations);
        assert_eq!(left.accounted_input_bytes, right.accounted_input_bytes);
        assert_eq!(left.exact_logical_input, right.exact_logical_input);
        assert_eq!(left.bounded_input_validated, right.bounded_input_validated);
        assert_eq!(left.work_units, right.work_units);
    }

    #[test]
    fn embedded_provider_invalidates_cache_on_manifest_digest_change() {
        let rules_a = ruleset(
            &[
                (b"01-runtime-token", RuleTier::Quarantine, TOKEN_RULE),
                (b"02-unsupported", RuleTier::Advisory, br"unbounded*"),
            ],
            64,
        );
        let rules_b = ruleset(
            &[(b"01-alt-token", RuleTier::Quarantine, br"\balt_[0-9]{6}\b")],
            64,
        );
        assert_ne!(
            rules_a.version().manifest_digest,
            rules_b.version().manifest_digest
        );

        let token_a = runtime_token();
        let combined = [b"a=".as_slice(), &token_a, b" b=alt_123456"].concat();
        let adapter = DetectorProviderAdapter::default();
        let mut provider = EmbeddedDetectorProvider::default();

        // First scan with rules_a: compiles rules_a (count = 1), hits tok_ and records Unknown.
        let report_a1 = adapter
            .scan(
                &mut provider,
                selection(),
                &rules_a,
                scan_input(vec![leaked_file(b"a1.txt", &combined)]),
            )
            .unwrap();
        assert_eq!(provider.compile_count(), 1);
        assert_eq!(report_a1.status, AdapterRunStatus::Unknown);
        assert_eq!(report_a1.evidence.findings.len(), 1);
        assert_eq!(report_a1.evidence.findings[0].rule_id, b"01-runtime-token");
        assert_reports_equal(
            &report_a1,
            &embedded_scan(&rules_a, vec![leaked_file(b"a1.txt", &combined)]),
        );

        // Second scan with rules_a: cache hit (count stays 1).
        let report_a2 = adapter
            .scan(
                &mut provider,
                selection(),
                &rules_a,
                scan_input(vec![leaked_file(b"a2.txt", &combined)]),
            )
            .unwrap();
        assert_eq!(provider.compile_count(), 1);
        assert_reports_equal(
            &report_a2,
            &embedded_scan(&rules_a, vec![leaked_file(b"a2.txt", &combined)]),
        );

        // Third scan rotates to rules_b: cache invalidated (count = 2), no stale matches or unknowns.
        let report_b1 = adapter
            .scan(
                &mut provider,
                selection(),
                &rules_b,
                scan_input(vec![leaked_file(b"b1.txt", &combined)]),
            )
            .unwrap();
        assert_eq!(provider.compile_count(), 2);
        assert_eq!(report_b1.status, AdapterRunStatus::Matched);
        assert_eq!(report_b1.evidence.verdict, Verdict::HitTier1);
        assert_eq!(report_b1.evidence.findings.len(), 1);
        assert_eq!(report_b1.evidence.findings[0].rule_id, b"01-alt-token");
        assert!(report_b1.files[0].unknowns.is_empty());
        assert_reports_equal(
            &report_b1,
            &embedded_scan(&rules_b, vec![leaked_file(b"b1.txt", &combined)]),
        );

        // Fourth scan with rules_b: cache hit (count stays 2).
        let _ = adapter
            .scan(
                &mut provider,
                selection(),
                &rules_b,
                scan_input(vec![leaked_file(b"b2.txt", b"clean")]),
            )
            .unwrap();
        assert_eq!(provider.compile_count(), 2);

        // Fifth scan rotates back to rules_a: single-entry cache recompiles rules_a (count = 3).
        let report_a3 = adapter
            .scan(
                &mut provider,
                selection(),
                &rules_a,
                scan_input(vec![leaked_file(b"a3.txt", &combined)]),
            )
            .unwrap();
        assert_eq!(provider.compile_count(), 3);
        assert_reports_equal(
            &report_a3,
            &embedded_scan(&rules_a, vec![leaked_file(b"a3.txt", &combined)]),
        );
    }

    #[test]
    fn embedded_provider_debug_never_contains_rule_pattern_bytes() {
        let rules = ruleset(
            &[
                (b"runtime-token", RuleTier::Quarantine, TOKEN_RULE),
                (
                    b"sentinel-rule",
                    RuleTier::Advisory,
                    br"PROVIDER_SENTINEL_PATTERN_[0-9]{4}",
                ),
            ],
            64,
        );
        let mut provider = EmbeddedDetectorProvider::default();
        let before = format!("{provider:?}");
        assert!(before.contains("EmbeddedDetectorProvider"));
        assert!(!before.contains("tok_[A-Z0-9]"));
        assert!(!before.contains("PROVIDER_SENTINEL_PATTERN"));

        let token = runtime_token();
        let _ = DetectorProviderAdapter::default()
            .scan(
                &mut provider,
                selection(),
                &rules,
                scan_input(vec![leaked_file(b"secret.txt", &token)]),
            )
            .unwrap();
        let after = format!("{provider:?}");
        assert!(after.contains("EmbeddedDetectorProvider"));
        assert!(after.contains("CompiledRuleSet"));
        assert!(!after.contains("tok_[A-Z0-9]"));
        assert!(!after.contains("PROVIDER_SENTINEL_PATTERN"));
        assert!(!after.contains(std::str::from_utf8(&token).unwrap()));
    }

    #[test]
    #[ignore = "repeatable performance benchmark; run with --ignored --nocapture"]
    fn benchmark_multifile_batch_scan() {
        const FILE_COUNT: usize = 100;
        const ITERATIONS: usize = 7;
        const BENCH_RULES: &[(&[u8], RuleTier, &[u8])] = &[
            (
                b"rule-01-aws",
                RuleTier::Quarantine,
                br"\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b",
            ),
            (
                b"rule-02-ghp",
                RuleTier::Quarantine,
                br"\bghp_[A-Za-z0-9]{36}\b",
            ),
            (
                b"rule-03-gho",
                RuleTier::Quarantine,
                br"\bgho_[A-Za-z0-9]{36}\b",
            ),
            (
                b"rule-04-ghs",
                RuleTier::Quarantine,
                br"\bghs_[A-Za-z0-9]{36}\b",
            ),
            (
                b"rule-05-slack-bot",
                RuleTier::Quarantine,
                br"\bxoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}\b",
            ),
            (
                b"rule-06-slack-user",
                RuleTier::Quarantine,
                br"\bxoxp-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}\b",
            ),
            (
                b"rule-07-pem-rsa",
                RuleTier::Advisory,
                br"-----BEGIN RSA PRIVATE KEY-----",
            ),
            (
                b"rule-08-pem-ec",
                RuleTier::Advisory,
                br"-----BEGIN EC PRIVATE KEY-----",
            ),
            (
                b"rule-09-pem-openssh",
                RuleTier::Advisory,
                br"-----BEGIN OPENSSH PRIVATE KEY-----",
            ),
            (
                b"rule-10-stripe-live",
                RuleTier::Quarantine,
                br"\bsk_live_[A-Za-z0-9]{24,32}\b",
            ),
            (
                b"rule-11-stripe-test",
                RuleTier::Advisory,
                br"\bsk_test_[A-Za-z0-9]{24,32}\b",
            ),
            (
                b"rule-12-twilio",
                RuleTier::Quarantine,
                br"\bSK[0-9a-f]{32}\b",
            ),
            (
                b"rule-13-sendgrid",
                RuleTier::Quarantine,
                br"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{32}\b",
            ),
            (
                b"rule-14-npm",
                RuleTier::Quarantine,
                br"\bnpm_[A-Za-z0-9]{36}\b",
            ),
            (
                b"rule-15-pypi",
                RuleTier::Quarantine,
                br"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,36}\b",
            ),
            (
                b"rule-16-gcp-key",
                RuleTier::Quarantine,
                br"\bAIza[0-9A-Za-z_-]{35}\b",
            ),
            (
                b"rule-17-bearer",
                RuleTier::Advisory,
                br"(?i)\bbearer[ \t]{1,4}[A-Za-z0-9._-]{24,40}\b",
            ),
            (
                b"rule-18-jwt-hdr",
                RuleTier::Advisory,
                br"\beyJ[A-Za-z0-9_-]{16,32}\.eyJ[A-Za-z0-9_-]{16,32}\b",
            ),
            (
                b"rule-19-runtime-tok",
                RuleTier::Quarantine,
                br"\btok_[A-Z0-9]{8}\b",
            ),
            (
                b"rule-20-api-hex",
                RuleTier::Advisory,
                br"\bapi_key_[0-9a-f]{32}\b",
            ),
        ];

        let rules = ruleset(BENCH_RULES, 128);
        let token = runtime_token();
        let mut files = Vec::with_capacity(FILE_COUNT);
        for index in 0..FILE_COUNT {
            let path: &'static [u8] = Box::leak(
                format!("src/module_{index:03}.rs")
                    .into_bytes()
                    .into_boxed_slice(),
            );
            let mut body = Vec::with_capacity(2048);
            for line in 0..32 {
                body.extend_from_slice(
                    format!("// module {index} line {line}: ordinary source code payload\n")
                        .as_bytes(),
                );
            }
            if index % 25 == 0 {
                body.extend_from_slice(b"let sample = \"");
                body.extend_from_slice(&token);
                body.extend_from_slice(b"\";\n");
            }
            files.push(leaked_file(path, &body));
        }

        let adapter = DetectorProviderAdapter::default();
        let mut durations = Vec::with_capacity(ITERATIONS);
        for _ in 0..ITERATIONS {
            let batch: Vec<_> = files
                .iter()
                .map(|file| AdapterFileInput {
                    path: file.path,
                    chunks: file.chunks,
                })
                .collect();
            let mut provider = EmbeddedDetectorProvider::default();
            let start = std::time::Instant::now();
            let report = adapter
                .scan(&mut provider, selection(), &rules, scan_input(batch))
                .unwrap();
            durations.push(start.elapsed());
            assert_eq!(provider.compile_count(), 1);
            assert_eq!(report.status, AdapterRunStatus::Matched);
            assert_eq!(report.files.len(), FILE_COUNT);
            assert_eq!(report.evidence.verdict, Verdict::HitTier1);
        }
        durations.sort();
        let median = durations[ITERATIONS / 2];
        eprintln!(
            "benchmark_multifile_batch_scan: files={FILE_COUNT}, rules={}, compiles_per_batch=1, median={median:?}, all={durations:?}",
            BENCH_RULES.len()
        );
    }
}
