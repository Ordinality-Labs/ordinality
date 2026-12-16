//! Operations automation for restore and export lanes (M4 task 6.12).
//!
//! This is the sans-I/O control plane for high-risk maintenance operations. It
//! does not reimplement backup closure, offline capsule or floor-quorum
//! cryptography; those remain owned by `closure_backup`, `offline_bundle`,
//! `floor_custody` and witness intake. The automation owns their ordering:
//! read-only preflight, finite bounded floor recovery, fail-closed handling of
//! uncertain floor evidence, scratch-only dry run, and live mutation only after
//! preflight pin, certain floor and exact dry-run facts all agree.

use std::fmt;

use crate::error::{ErrorClass, StorageFailure};
use crate::group_boundary::Tuple;
use crate::storage::{PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath};

/// Largest total number of floor-probe attempts accepted by this controller.
pub const MAX_OPERATIONS_PROBE_ATTEMPTS: u32 = 8;

/// Maintenance operation being automated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OperationKind {
    /// Restore a verified backup into the exclusive restore area.
    Restore,
    /// Produce an offline proof export.
    Export,
}

impl OperationKind {
    /// Stable machine-readable operation name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Restore => "restore",
            Self::Export => "export",
        }
    }
}

/// Finite bounded exponential backoff policy.
///
/// `max_attempts` counts the initial attempt. The delay before the first retry
/// is `base_ms`; each later retry doubles it, capped at `cap_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationsBackoffPolicy {
    /// Total attempts including the first attempt.
    pub max_attempts: u32,
    /// Delay before the first retry in milliseconds.
    pub base_ms: u64,
    /// Maximum retry delay in milliseconds.
    pub cap_ms: u64,
}

impl OperationsBackoffPolicy {
    /// Validates finite nonzero bounds.
    pub fn validate(&self) -> Result<(), OperationsAutomationError> {
        if self.max_attempts == 0 || self.max_attempts > MAX_OPERATIONS_PROBE_ATTEMPTS {
            return Err(OperationsAutomationError::InvalidConfiguration(
                "maxAttempts",
            ));
        }
        if self.base_ms == 0 {
            return Err(OperationsAutomationError::InvalidConfiguration("baseMs"));
        }
        if self.cap_ms == 0 || self.cap_ms < self.base_ms {
            return Err(OperationsAutomationError::InvalidConfiguration("capMs"));
        }
        Ok(())
    }

    /// Delay before retry number `retry_index` (0-based), capped and saturating.
    pub fn delay_before_retry(&self, retry_index: u32) -> u64 {
        let scaled = 1u64
            .checked_shl(retry_index)
            .and_then(|factor| self.base_ms.checked_mul(factor))
            .unwrap_or(u64::MAX);
        scaled.min(self.cap_ms)
    }
}

/// Host-injected backoff wait. The core never reads a wall clock.
pub trait BackoffSleeper {
    /// Waits or schedules a wait for exactly `delay_ms` logical milliseconds.
    fn sleep_ms(&mut self, delay_ms: u64);
}

/// No-op sleeper for hosts whose scheduler already separated attempts.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopBackoffSleeper;

impl BackoffSleeper for NoopBackoffSleeper {
    fn sleep_ms(&mut self, _delay_ms: u64) {}
}

/// Exact retry history used by one automation run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationsBackoffTrace {
    /// Floor-probe attempts actually made.
    pub attempts: u32,
    /// Backoff waits invoked between attempts, in order.
    pub delays_ms: Vec<u64>,
}

/// A floor reading strong enough to authorize mutation-side work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertainFloor {
    /// Greatest floor fence recovered from fresh intersecting quorum evidence.
    pub floor_fence: u64,
    /// Authenticated pinned journal high-water mark.
    pub pinned_hwm: Tuple,
    /// Distinct operators in the quorum supporting this floor.
    pub quorum_operators: u64,
    /// Distinct operators observed in the required quorum intersection.
    pub intersection_operators: u64,
}

impl CertainFloor {
    /// Validates the closed structural predicates owned by this controller.
    pub fn validate(&self) -> Result<(), OperationsAutomationError> {
        if self.pinned_hwm.root.is_empty() {
            return Err(OperationsAutomationError::MalformedFloor("pinnedHwm.root"));
        }
        if self.quorum_operators == 0 {
            return Err(OperationsAutomationError::MalformedFloor("quorumOperators"));
        }
        if self.intersection_operators == 0 || self.intersection_operators > self.quorum_operators {
            return Err(OperationsAutomationError::MalformedFloor(
                "intersectionOperators",
            ));
        }
        Ok(())
    }
}

/// Why floor evidence cannot authorize mutation-side work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UncertainFloor {
    /// Fewer than the required distinct operators answered freshly.
    QuorumUnavailable,
    /// Signed statements conflict at the same floor or watermark.
    ConflictingStatements,
    /// A floor statement references an entry absent from the exact chain prefix.
    MissingEntry,
    /// A candidate floor is lower than the retained durable watermark.
    StaleFloor,
    /// Durable storage rollback could not be excluded.
    RollbackSuspected,
    /// Required closure or tombstone evidence is incomplete.
    IncompleteClosure,
}

impl UncertainFloor {
    /// Stable machine-readable reason code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::QuorumUnavailable => "ERR_FLOOR_QUORUM_UNAVAILABLE",
            Self::ConflictingStatements => "ERR_FLOOR_CONFLICTING_STATEMENTS",
            Self::MissingEntry => "ERR_FLOOR_MISSING_ENTRY",
            Self::StaleFloor => "ERR_FLOOR_STALE",
            Self::RollbackSuspected => "ERR_FLOOR_ROLLBACK_UNCERTAIN",
            Self::IncompleteClosure => "ERR_FLOOR_CLOSURE_INCOMPLETE",
        }
    }
}

/// Evidence returned by one floor probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloorEvidence {
    /// Exact floor evidence satisfies the mutation precondition.
    Certain(CertainFloor),
    /// The domain must remain closed to mutation-side work.
    Uncertain(UncertainFloor),
}

/// Probe transport/adaptor failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationsProbeError {
    /// Quorum members could not be reached or did not answer in time. Only this
    /// failure is eligible for bounded retry.
    Unreachable,
    /// Probe evidence was malformed or scoped to the wrong operation.
    Malformed(&'static str),
    /// Reading local floor evidence failed.
    Storage(StorageFailure),
}

/// Caller-injected floor evidence probe.
///
/// `attempt` is 1-based. The probe owner supplies nonce freshness, signatures,
/// exact chain binding and quorum arithmetic. Certainty asserts those checks
/// passed for this operation; uncertainty is terminal fail-closed evidence,
/// while unreachable transport may be retried within the finite policy.
pub trait OperationsFloorProbe {
    /// Collects one floor-evidence attempt for `operation`.
    fn probe_floor(
        &mut self,
        operation: OperationKind,
        attempt: u32,
    ) -> Result<FloorEvidence, OperationsProbeError>;
}

/// Read-only storage facade used for restore/export preflight.
///
/// Reads and metadata listing delegate to the inner adapter. Every mutation or
/// durability-side-effect method fails locally without reaching the inner
/// adapter, so a mistaken preflight implementation cannot write through it.
#[derive(Debug)]
pub struct ReadOnlyStorage<'a, S: StorageFs + ?Sized> {
    inner: &'a mut S,
}

impl<'a, S: StorageFs + ?Sized> ReadOnlyStorage<'a, S> {
    /// Borrows `inner` through a read-only facade.
    pub const fn new(inner: &'a mut S) -> Self {
        Self { inner }
    }
}

impl<S: StorageFs + ?Sized> StorageFs for ReadOnlyStorage<'_, S> {
    fn max_read_bytes(&self) -> usize {
        self.inner.max_read_bytes()
    }

    fn max_object_bytes(&self) -> usize {
        self.inner.max_object_bytes()
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.inner.read_at(path, offset, buf)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }

    fn create_exclusive(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        Err(StorageFailure::PermissionDenied)
    }

    fn publish(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
        _mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        Err(StorageFailure::PermissionDenied)
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Err(StorageFailure::PermissionDenied)
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        self.inner.list_prefix(prefix, max_entries)
    }
}

/// Required read-only restore facts supplied by the backup-closure owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePreflightReport {
    /// Backup manifest and selected backup head are complete and authenticated.
    pub manifest_validated: bool,
    /// Pinned journal high-water mark carried by the verified backup.
    pub pinned_hwm: Tuple,
    /// Current tombstones/redaction closure needed by the backup are closed.
    pub tombstones_closed: bool,
    /// Every referenced object, receipt and dependency closure is complete.
    pub closure_complete: bool,
    /// Objects the restore plan must materialize.
    pub object_count: u64,
    /// Receipts the restore plan must materialize.
    pub receipt_count: u64,
    /// Digest binding the exact atomic restore plan.
    pub plan_digest: [u8; 48],
}

/// Result of an isolated restore dry run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreDryRunReport {
    /// Objects materialized in scratch storage.
    pub object_count: u64,
    /// Receipts materialized in scratch storage.
    pub receipt_count: u64,
    /// Digest of the exact atomic restore plan exercised in scratch storage.
    pub plan_digest: [u8; 48],
}

/// Required read-only export facts supplied by the offline-export owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportPreflightReport {
    /// Export manifest is complete and authenticated.
    pub manifest_validated: bool,
    /// Strict section and proof-closure inputs are complete.
    pub closure_complete: bool,
    /// Every strict section required for offline verification is present.
    pub strict_sections_complete: bool,
    /// Pinned journal high-water mark carried by the export.
    pub pinned_hwm: Tuple,
    /// Conservative exact projected encoded export bytes.
    pub projected_bytes: u64,
    /// Verified manifest hash expected from the dry run.
    pub manifest_hash: [u8; 48],
    /// Whole-capsule transport digest expected from the dry run.
    pub bundle_digest: [u8; 48],
}

/// Result of an isolated export dry run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportDryRunReport {
    /// Exact encoded export bytes produced in scratch storage.
    pub projected_bytes: u64,
    /// Independently reread manifest hash.
    pub manifest_hash: [u8; 48],
    /// Independently reread whole-capsule transport digest.
    pub bundle_digest: [u8; 48],
}

/// Configured operation-size limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationsAutomationLimits {
    /// Maximum restore objects accepted in a preflight plan.
    pub max_restore_objects: u64,
    /// Maximum restore receipts accepted in a preflight plan.
    pub max_restore_receipts: u64,
    /// Maximum projected encoded export bytes.
    pub max_export_bytes: u64,
}

impl OperationsAutomationLimits {
    /// Validates nonzero finite limits.
    pub fn validate(&self) -> Result<(), OperationsAutomationError> {
        if self.max_restore_objects == 0 {
            return Err(OperationsAutomationError::InvalidConfiguration(
                "maxRestoreObjects",
            ));
        }
        if self.max_restore_receipts == 0 {
            return Err(OperationsAutomationError::InvalidConfiguration(
                "maxRestoreReceipts",
            ));
        }
        if self.max_export_bytes == 0 {
            return Err(OperationsAutomationError::InvalidConfiguration(
                "maxExportBytes",
            ));
        }
        Ok(())
    }
}

/// Caller-supplied restore operation composed by the automation controller.
pub trait RestoreOperation {
    /// Operation-specific successful result.
    type Output;

    /// Performs read-only semantic restore preflight.
    fn preflight_restore(
        &mut self,
        storage: &mut dyn StorageFs,
    ) -> Result<RestorePreflightReport, OperationsAutomationError>;

    /// Exercises the exact restore plan in isolated scratch storage.
    fn dry_run_restore(
        &mut self,
        scratch: &mut dyn StorageFs,
        preflight: &RestorePreflightReport,
    ) -> Result<RestoreDryRunReport, OperationsAutomationError>;

    /// Performs the live restore after all automation preconditions pass.
    fn execute_restore(
        &mut self,
        live: &mut dyn StorageFs,
        preflight: &RestorePreflightReport,
        floor: &CertainFloor,
    ) -> Result<Self::Output, OperationsAutomationError>;
}

/// Caller-supplied export operation composed by the automation controller.
pub trait ExportOperation {
    /// Operation-specific successful result.
    type Output;

    /// Performs read-only semantic export preflight.
    fn preflight_export(
        &mut self,
        storage: &mut dyn StorageFs,
    ) -> Result<ExportPreflightReport, OperationsAutomationError>;

    /// Encodes and independently rereads the exact export in scratch storage.
    fn dry_run_export(
        &mut self,
        scratch: &mut dyn StorageFs,
        preflight: &ExportPreflightReport,
    ) -> Result<ExportDryRunReport, OperationsAutomationError>;

    /// Performs the live export after all automation preconditions pass.
    fn execute_export(
        &mut self,
        live: &mut dyn StorageFs,
        preflight: &ExportPreflightReport,
        floor: &CertainFloor,
    ) -> Result<Self::Output, OperationsAutomationError>;
}

/// Successful restore automation evidence and operation output.
#[derive(Debug)]
pub struct RestoreAutomationOutcome<O> {
    /// Certain floor that authorized mutation-side work.
    pub floor: CertainFloor,
    /// Read-only preflight report.
    pub preflight: RestorePreflightReport,
    /// Exact isolated dry-run report.
    pub dry_run: RestoreDryRunReport,
    /// Probe retry history.
    pub backoff: OperationsBackoffTrace,
    /// Operation-specific output.
    pub output: O,
}

/// Successful export automation evidence and operation output.
#[derive(Debug)]
pub struct ExportAutomationOutcome<O> {
    /// Certain floor that authorized mutation-side work.
    pub floor: CertainFloor,
    /// Read-only preflight report.
    pub preflight: ExportPreflightReport,
    /// Exact isolated dry-run report.
    pub dry_run: ExportDryRunReport,
    /// Probe retry history.
    pub backoff: OperationsBackoffTrace,
    /// Operation-specific output.
    pub output: O,
}

/// Automation failure with exact stable machine-readable coding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationsAutomationError {
    /// Controller policy or limits are invalid at the named field.
    InvalidConfiguration(&'static str),
    /// Probe returned malformed or internally inconsistent certain floor evidence.
    MalformedFloor(&'static str),
    /// A preflight report omitted a required predicate or exceeded a limit.
    InvalidPreflight(&'static str),
    /// Probe evidence was malformed or scoped incorrectly.
    ProbeMalformed(&'static str),
    /// Reading local floor evidence failed.
    ProbeStorage(StorageFailure),
    /// Every finite probe attempt ended unreachable; no mutation-side operation ran.
    QuorumUnreachable {
        /// Total attempts made.
        attempts: u32,
        /// Backoff waits invoked, in order.
        delays_ms: Vec<u64>,
    },
    /// Floor evidence was uncertain; no mutation-side operation ran.
    UncertainFloor {
        /// Exact uncertainty reason.
        reason: UncertainFloor,
        /// Total attempts made.
        attempts: u32,
        /// Backoff waits invoked before the terminal answer, in order.
        delays_ms: Vec<u64>,
    },
    /// Certain floor does not match the pin established by read-only preflight.
    FloorPinMismatch(&'static str),
    /// Restore preflight failed with a stable owner error code.
    RestorePreflightFailed(&'static str),
    /// Restore dry run failed with a stable owner error code.
    RestoreDryRunFailed(&'static str),
    /// Restore execution failed with a stable owner error code.
    RestoreExecuteFailed(&'static str),
    /// Export preflight failed with a stable owner error code.
    ExportPreflightFailed(&'static str),
    /// Export dry run failed with a stable owner error code.
    ExportDryRunFailed(&'static str),
    /// Export execution failed with a stable owner error code.
    ExportExecuteFailed(&'static str),
    /// Isolated dry-run facts differ from read-only preflight at the named field.
    DryRunMismatch(&'static str),
}

impl OperationsAutomationError {
    /// Stable machine-readable refusal/failure code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfiguration(_) => "ERR_OPERATIONS_AUTOMATION_CONFIG",
            Self::MalformedFloor(_) => "ERR_OPERATIONS_FLOOR_MALFORMED",
            Self::InvalidPreflight(_) => "ERR_OPERATIONS_PREFLIGHT_INVALID",
            Self::ProbeMalformed(_) => "ERR_OPERATIONS_PROBE_MALFORMED",
            Self::ProbeStorage(error) => error.code(),
            Self::QuorumUnreachable { .. } => "ERR_OPERATIONS_QUORUM_UNREACHABLE",
            Self::UncertainFloor { reason, .. } => reason.code(),
            Self::FloorPinMismatch(_) => "ERR_OPERATIONS_FLOOR_PIN_MISMATCH",
            Self::RestorePreflightFailed(code)
            | Self::RestoreDryRunFailed(code)
            | Self::RestoreExecuteFailed(code)
            | Self::ExportPreflightFailed(code)
            | Self::ExportDryRunFailed(code)
            | Self::ExportExecuteFailed(code) => code,
            Self::DryRunMismatch(_) => "ERR_OPERATIONS_DRY_RUN_MISMATCH",
        }
    }

    /// Broad canonical error class.
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfiguration(_)
            | Self::MalformedFloor(_)
            | Self::InvalidPreflight(_)
            | Self::ProbeMalformed(_) => ErrorClass::InvalidInput,
            Self::ProbeStorage(_) => ErrorClass::Storage,
            Self::QuorumUnreachable { .. } | Self::UncertainFloor { .. } => ErrorClass::Backend,
            Self::FloorPinMismatch(_) | Self::DryRunMismatch(_) => ErrorClass::Conflict,
            Self::RestorePreflightFailed(_)
            | Self::RestoreDryRunFailed(_)
            | Self::RestoreExecuteFailed(_)
            | Self::ExportPreflightFailed(_)
            | Self::ExportDryRunFailed(_)
            | Self::ExportExecuteFailed(_) => ErrorClass::Backend,
        }
    }
}

impl fmt::Display for OperationsAutomationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for OperationsAutomationError {}

/// Sans-I/O restore/export automation controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationsAutomation {
    retry: OperationsBackoffPolicy,
    limits: OperationsAutomationLimits,
}

impl OperationsAutomation {
    /// Constructs a validated controller.
    pub fn new(
        retry: OperationsBackoffPolicy,
        limits: OperationsAutomationLimits,
    ) -> Result<Self, OperationsAutomationError> {
        retry.validate()?;
        limits.validate()?;
        Ok(Self { retry, limits })
    }

    /// Returns the configured finite retry policy.
    pub const fn retry_policy(&self) -> OperationsBackoffPolicy {
        self.retry
    }

    /// Returns configured operation limits.
    pub const fn limits(&self) -> OperationsAutomationLimits {
        self.limits
    }

    /// Runs a restore through read-only preflight, bounded floor recovery,
    /// scratch dry run and only then live mutation.
    pub fn run_restore<P, O, L, T, W>(
        &self,
        probe: &mut P,
        operation: &mut O,
        live: &mut L,
        scratch: &mut T,
        sleeper: &mut W,
    ) -> Result<RestoreAutomationOutcome<O::Output>, OperationsAutomationError>
    where
        P: OperationsFloorProbe + ?Sized,
        O: RestoreOperation + ?Sized,
        L: StorageFs,
        T: StorageFs,
        W: BackoffSleeper + ?Sized,
    {
        let preflight = {
            let mut read_only = ReadOnlyStorage::new(&mut *live);
            operation.preflight_restore(&mut read_only)?
        };
        self.validate_restore_preflight(&preflight)?;
        let (floor, backoff) = self.recover_floor(OperationKind::Restore, probe, sleeper)?;
        require_floor_pin(&preflight.pinned_hwm, &floor)?;
        let dry_run = operation.dry_run_restore(&mut *scratch, &preflight)?;
        if dry_run.object_count != preflight.object_count {
            return Err(OperationsAutomationError::DryRunMismatch("objectCount"));
        }
        if dry_run.receipt_count != preflight.receipt_count {
            return Err(OperationsAutomationError::DryRunMismatch("receiptCount"));
        }
        if dry_run.plan_digest != preflight.plan_digest {
            return Err(OperationsAutomationError::DryRunMismatch("planDigest"));
        }
        let output = operation.execute_restore(&mut *live, &preflight, &floor)?;
        Ok(RestoreAutomationOutcome {
            floor,
            preflight,
            dry_run,
            backoff,
            output,
        })
    }

    /// Runs an export through read-only preflight, bounded floor recovery,
    /// scratch dry run and only then live mutation.
    pub fn run_export<P, O, L, T, W>(
        &self,
        probe: &mut P,
        operation: &mut O,
        live: &mut L,
        scratch: &mut T,
        sleeper: &mut W,
    ) -> Result<ExportAutomationOutcome<O::Output>, OperationsAutomationError>
    where
        P: OperationsFloorProbe + ?Sized,
        O: ExportOperation + ?Sized,
        L: StorageFs,
        T: StorageFs,
        W: BackoffSleeper + ?Sized,
    {
        let preflight = {
            let mut read_only = ReadOnlyStorage::new(&mut *live);
            operation.preflight_export(&mut read_only)?
        };
        self.validate_export_preflight(&preflight)?;
        let (floor, backoff) = self.recover_floor(OperationKind::Export, probe, sleeper)?;
        require_floor_pin(&preflight.pinned_hwm, &floor)?;
        let dry_run = operation.dry_run_export(&mut *scratch, &preflight)?;
        if dry_run.projected_bytes != preflight.projected_bytes {
            return Err(OperationsAutomationError::DryRunMismatch("projectedBytes"));
        }
        if dry_run.manifest_hash != preflight.manifest_hash {
            return Err(OperationsAutomationError::DryRunMismatch("manifestHash"));
        }
        if dry_run.bundle_digest != preflight.bundle_digest {
            return Err(OperationsAutomationError::DryRunMismatch("bundleDigest"));
        }
        let output = operation.execute_export(&mut *live, &preflight, &floor)?;
        Ok(ExportAutomationOutcome {
            floor,
            preflight,
            dry_run,
            backoff,
            output,
        })
    }

    fn recover_floor<P, W>(
        &self,
        operation: OperationKind,
        probe: &mut P,
        sleeper: &mut W,
    ) -> Result<(CertainFloor, OperationsBackoffTrace), OperationsAutomationError>
    where
        P: OperationsFloorProbe + ?Sized,
        W: BackoffSleeper + ?Sized,
    {
        let mut delays_ms = Vec::new();
        let mut attempts = 0u32;
        for attempt in 1..=self.retry.max_attempts {
            attempts = attempt;
            match probe.probe_floor(operation, attempt) {
                Ok(FloorEvidence::Certain(floor)) => {
                    floor.validate()?;
                    return Ok((
                        floor,
                        OperationsBackoffTrace {
                            attempts,
                            delays_ms,
                        },
                    ));
                }
                Ok(FloorEvidence::Uncertain(reason)) => {
                    return Err(OperationsAutomationError::UncertainFloor {
                        reason,
                        attempts,
                        delays_ms,
                    });
                }
                Err(OperationsProbeError::Unreachable) => {
                    if attempt < self.retry.max_attempts {
                        let retry_index = attempt.saturating_sub(1);
                        let delay = self.retry.delay_before_retry(retry_index);
                        sleeper.sleep_ms(delay);
                        delays_ms.push(delay);
                    }
                }
                Err(OperationsProbeError::Malformed(field)) => {
                    return Err(OperationsAutomationError::ProbeMalformed(field));
                }
                Err(OperationsProbeError::Storage(error)) => {
                    return Err(OperationsAutomationError::ProbeStorage(error));
                }
            }
        }
        Err(OperationsAutomationError::QuorumUnreachable {
            attempts,
            delays_ms,
        })
    }

    fn validate_restore_preflight(
        &self,
        report: &RestorePreflightReport,
    ) -> Result<(), OperationsAutomationError> {
        if !report.manifest_validated {
            return Err(OperationsAutomationError::InvalidPreflight(
                "manifestValidated",
            ));
        }
        if !report.tombstones_closed {
            return Err(OperationsAutomationError::InvalidPreflight(
                "tombstonesClosed",
            ));
        }
        if !report.closure_complete {
            return Err(OperationsAutomationError::InvalidPreflight(
                "closureComplete",
            ));
        }
        if report.pinned_hwm.root.is_empty() {
            return Err(OperationsAutomationError::InvalidPreflight(
                "pinnedHwm.root",
            ));
        }
        if report.object_count > self.limits.max_restore_objects {
            return Err(OperationsAutomationError::InvalidPreflight("objectCount"));
        }
        if report.receipt_count > self.limits.max_restore_receipts {
            return Err(OperationsAutomationError::InvalidPreflight("receiptCount"));
        }
        Ok(())
    }

    fn validate_export_preflight(
        &self,
        report: &ExportPreflightReport,
    ) -> Result<(), OperationsAutomationError> {
        if !report.manifest_validated {
            return Err(OperationsAutomationError::InvalidPreflight(
                "manifestValidated",
            ));
        }
        if !report.closure_complete {
            return Err(OperationsAutomationError::InvalidPreflight(
                "closureComplete",
            ));
        }
        if !report.strict_sections_complete {
            return Err(OperationsAutomationError::InvalidPreflight(
                "strictSectionsComplete",
            ));
        }
        if report.pinned_hwm.root.is_empty() {
            return Err(OperationsAutomationError::InvalidPreflight(
                "pinnedHwm.root",
            ));
        }
        if report.projected_bytes == 0 || report.projected_bytes > self.limits.max_export_bytes {
            return Err(OperationsAutomationError::InvalidPreflight(
                "projectedBytes",
            ));
        }
        Ok(())
    }
}

fn require_floor_pin(
    preflight_hwm: &Tuple,
    floor: &CertainFloor,
) -> Result<(), OperationsAutomationError> {
    if *preflight_hwm != floor.pinned_hwm {
        return Err(OperationsAutomationError::FloorPinMismatch("pinnedHwm"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::FenceToken;

    fn tuple(fill: u8) -> Tuple {
        Tuple {
            count: 7,
            end: 700,
            root: vec![fill; 48],
        }
    }

    fn floor(fill: u8) -> CertainFloor {
        CertainFloor {
            floor_fence: 9,
            pinned_hwm: tuple(fill),
            quorum_operators: 3,
            intersection_operators: 2,
        }
    }

    fn policy(max_attempts: u32) -> OperationsBackoffPolicy {
        OperationsBackoffPolicy {
            max_attempts,
            base_ms: 100,
            cap_ms: 250,
        }
    }

    fn controller(max_attempts: u32) -> OperationsAutomation {
        OperationsAutomation::new(
            policy(max_attempts),
            OperationsAutomationLimits {
                max_restore_objects: 4,
                max_restore_receipts: 4,
                max_export_bytes: 4096,
            },
        )
        .expect("valid controller")
    }

    #[derive(Debug, Default)]
    struct Sleeps(Vec<u64>);

    impl BackoffSleeper for Sleeps {
        fn sleep_ms(&mut self, delay_ms: u64) {
            self.0.push(delay_ms);
        }
    }

    #[derive(Debug)]
    struct Probe {
        answers: Vec<Result<FloorEvidence, OperationsProbeError>>,
        attempts: Vec<(OperationKind, u32)>,
    }

    impl OperationsFloorProbe for Probe {
        fn probe_floor(
            &mut self,
            operation: OperationKind,
            attempt: u32,
        ) -> Result<FloorEvidence, OperationsProbeError> {
            self.attempts.push((operation, attempt));
            self.answers.remove(0)
        }
    }

    #[derive(Debug, Default)]
    struct MemoryFs;

    impl StorageFs for MemoryFs {
        fn read_at(
            &mut self,
            _path: &StoragePath,
            _offset: u64,
            _buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            Ok(0)
        }

        fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn create_exclusive(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            Ok(())
        }

        fn publish(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
            _mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            Ok(PublishReceipt {
                generation: 1,
                fence: FenceToken::new(1),
            })
        }

        fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }
    }

    fn restore_preflight(fill: u8) -> RestorePreflightReport {
        RestorePreflightReport {
            manifest_validated: true,
            pinned_hwm: tuple(fill),
            tombstones_closed: true,
            closure_complete: true,
            object_count: 2,
            receipt_count: 1,
            plan_digest: [fill; 48],
        }
    }

    #[derive(Debug)]
    struct RestoreOp {
        report: RestorePreflightReport,
        dry_run: RestoreDryRunReport,
        stages: Vec<&'static str>,
    }

    impl RestoreOp {
        fn new(fill: u8) -> Self {
            let report = restore_preflight(fill);
            let dry_run = RestoreDryRunReport {
                object_count: report.object_count,
                receipt_count: report.receipt_count,
                plan_digest: report.plan_digest,
            };
            Self {
                report,
                dry_run,
                stages: Vec::new(),
            }
        }
    }

    impl RestoreOperation for RestoreOp {
        type Output = u64;

        fn preflight_restore(
            &mut self,
            _storage: &mut dyn StorageFs,
        ) -> Result<RestorePreflightReport, OperationsAutomationError> {
            self.stages.push("preflight");
            Ok(self.report.clone())
        }

        fn dry_run_restore(
            &mut self,
            _scratch: &mut dyn StorageFs,
            _preflight: &RestorePreflightReport,
        ) -> Result<RestoreDryRunReport, OperationsAutomationError> {
            self.stages.push("dry-run");
            Ok(self.dry_run.clone())
        }

        fn execute_restore(
            &mut self,
            _live: &mut dyn StorageFs,
            _preflight: &RestorePreflightReport,
            _floor: &CertainFloor,
        ) -> Result<Self::Output, OperationsAutomationError> {
            self.stages.push("execute");
            Ok(42)
        }
    }

    #[test]
    fn backoff_is_bounded_exponential_and_capped() {
        let retry = policy(5);
        retry.validate().expect("valid retry");
        assert_eq!(retry.delay_before_retry(0), 100);
        assert_eq!(retry.delay_before_retry(1), 200);
        assert_eq!(retry.delay_before_retry(2), 250);
        assert_eq!(retry.delay_before_retry(40), 250);
        for bad in [0, MAX_OPERATIONS_PROBE_ATTEMPTS.saturating_add(1)] {
            assert!(OperationsAutomation::new(
                OperationsBackoffPolicy {
                    max_attempts: bad,
                    ..policy(1)
                },
                controller(1).limits(),
            )
            .is_err());
        }
    }

    #[test]
    fn restore_runs_in_order_after_finite_unreachable_retries() {
        let automation = controller(4);
        let mut probe = Probe {
            answers: vec![
                Err(OperationsProbeError::Unreachable),
                Err(OperationsProbeError::Unreachable),
                Ok(FloorEvidence::Certain(floor(3))),
            ],
            attempts: Vec::new(),
        };
        let mut op = RestoreOp::new(3);
        let mut live = MemoryFs;
        let mut scratch = MemoryFs;
        let mut sleeps = Sleeps::default();

        let outcome = automation
            .run_restore(&mut probe, &mut op, &mut live, &mut scratch, &mut sleeps)
            .expect("restore succeeds");
        assert_eq!(outcome.output, 42);
        assert_eq!(outcome.backoff.attempts, 3);
        assert_eq!(outcome.backoff.delays_ms, vec![100, 200]);
        assert_eq!(sleeps.0, vec![100, 200]);
        assert_eq!(
            probe.attempts,
            vec![
                (OperationKind::Restore, 1),
                (OperationKind::Restore, 2),
                (OperationKind::Restore, 3)
            ]
        );
        assert_eq!(op.stages, vec!["preflight", "dry-run", "execute"]);
    }

    #[test]
    fn unreachable_retry_budget_is_finite_and_never_invokes_writes() {
        let automation = controller(3);
        let mut probe = Probe {
            answers: vec![
                Err(OperationsProbeError::Unreachable),
                Err(OperationsProbeError::Unreachable),
                Err(OperationsProbeError::Unreachable),
                Ok(FloorEvidence::Certain(floor(3))),
            ],
            attempts: Vec::new(),
        };
        let mut op = RestoreOp::new(3);
        let mut live = MemoryFs;
        let mut scratch = MemoryFs;
        let mut sleeps = Sleeps::default();
        let error = automation
            .run_restore(&mut probe, &mut op, &mut live, &mut scratch, &mut sleeps)
            .unwrap_err();
        assert_eq!(
            error,
            OperationsAutomationError::QuorumUnreachable {
                attempts: 3,
                delays_ms: vec![100, 200]
            }
        );
        assert_eq!(error.code(), "ERR_OPERATIONS_QUORUM_UNREACHABLE");
        assert_eq!(op.stages, vec!["preflight"]);
        assert_eq!(sleeps.0, vec![100, 200]);
    }

    #[test]
    fn uncertain_floor_is_terminal_and_zero_mutation_side_effects_run() {
        let automation = controller(4);
        let mut probe = Probe {
            answers: vec![Ok(FloorEvidence::Uncertain(
                UncertainFloor::RollbackSuspected,
            ))],
            attempts: Vec::new(),
        };
        let mut op = RestoreOp::new(3);
        let mut live = MemoryFs;
        let mut scratch = MemoryFs;
        let mut sleeps = Sleeps::default();
        let error = automation
            .run_restore(&mut probe, &mut op, &mut live, &mut scratch, &mut sleeps)
            .unwrap_err();
        assert_eq!(
            error,
            OperationsAutomationError::UncertainFloor {
                reason: UncertainFloor::RollbackSuspected,
                attempts: 1,
                delays_ms: Vec::new()
            }
        );
        assert_eq!(error.code(), "ERR_FLOOR_ROLLBACK_UNCERTAIN");
        assert_eq!(op.stages, vec!["preflight"]);
        assert!(sleeps.0.is_empty());
    }

    #[test]
    fn floor_pin_mismatch_and_dry_run_mismatch_block_live_execute() {
        let automation = controller(1);
        let mut wrong_floor_op = RestoreOp::new(3);
        let mut probe = Probe {
            answers: vec![Ok(FloorEvidence::Certain(floor(4)))],
            attempts: Vec::new(),
        };
        let mut live = MemoryFs;
        let mut scratch = MemoryFs;
        let mut sleeps = Sleeps::default();
        let error = automation
            .run_restore(
                &mut probe,
                &mut wrong_floor_op,
                &mut live,
                &mut scratch,
                &mut sleeps,
            )
            .unwrap_err();
        assert_eq!(
            error,
            OperationsAutomationError::FloorPinMismatch("pinnedHwm")
        );
        assert_eq!(wrong_floor_op.stages, vec!["preflight"]);

        let mut mismatched = RestoreOp::new(3);
        mismatched.dry_run.receipt_count = 2;
        let mut probe = Probe {
            answers: vec![Ok(FloorEvidence::Certain(floor(3)))],
            attempts: Vec::new(),
        };
        let mut live = MemoryFs;
        let mut scratch = MemoryFs;
        let mut sleeps = Sleeps::default();
        let error = automation
            .run_restore(
                &mut probe,
                &mut mismatched,
                &mut live,
                &mut scratch,
                &mut sleeps,
            )
            .unwrap_err();
        assert_eq!(
            error,
            OperationsAutomationError::DryRunMismatch("receiptCount")
        );
        assert_eq!(mismatched.stages, vec!["preflight", "dry-run"]);
    }

    #[test]
    fn read_only_facade_delegates_reads_but_never_delegates_writes() {
        let mut inner = MemoryFs;
        let path = StoragePath::parse(b"x.bin").expect("path");
        let mut facade = ReadOnlyStorage::new(&mut inner);
        assert_eq!(
            facade.create_exclusive(&path, b"x"),
            Err(StorageFailure::PermissionDenied)
        );
        assert_eq!(
            facade.publish(&path, b"x", PublishMode::NoReplace),
            Err(StorageFailure::PermissionDenied)
        );
        assert_eq!(
            facade.sync_dir(&StoragePath::root()),
            Err(StorageFailure::PermissionDenied)
        );
        assert_eq!(facade.stat(&path), Err(StorageFailure::NotFound));
    }
}
