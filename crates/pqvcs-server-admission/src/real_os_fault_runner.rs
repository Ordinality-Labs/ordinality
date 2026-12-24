//! Sans-I/O crash oracle and evidence comparator for the real-OS fault runner (task 6.3).
//!
//! The runner executes the task-6.1 recorder through an actual filesystem adapter in a
//! separate operating-system process. This module owns the portable part of the verdict:
//! atomic publication may expose only the prior or candidate canonical version selected by
//! the §5.1 write boundary, the recovered object must be one exact canonical version with
//! its exact generation/fence metadata, read-only recovery must not mutate artifacts, and a
//! complete recovered record is checked by the task-6.2 history checker. It performs no
//! filesystem, process, clock or network I/O.

use std::error::Error;
use std::fmt;

use crate::history_checker::{check_real_process_record, HistoryCheckOutcome};
use crate::real_process_recorder::{decode_real_process_history, RealProcessCompletion};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::StorageObjectMetadata;

/// Maximum canonical object versions accepted in one runner comparison.
pub const MAX_REAL_OS_CANONICAL_VERSIONS: usize = 64;
/// Machine-readable schema label for real-OS fault-runner evidence.
pub const REAL_OS_FAULT_RUNNER_SCHEMA: &str = "pqvcs/real-os-fault-runner/v1";

/// Instrumented write boundary used by the real filesystem runner.
///
/// The first four stages are before the atomic rename. `Renamed` and
/// `OperationReturned` are after atomic publication but before the parent
/// directory synchronization that makes the new directory entry durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RealOsWriteStage {
    /// The write operation has not acquired its mutation serialization point.
    BeforeLock,
    /// The mutation lock exists but neither temp bytes nor the target changed.
    LockAcquired,
    /// Temporary bytes were written but not yet synchronized.
    TempWritten,
    /// Temporary bytes were synchronized but not yet renamed.
    TempSynced,
    /// The temporary file was atomically renamed over the target.
    Renamed,
    /// The write operation returned; its parent directory has not yet been synchronized.
    OperationReturned,
    /// The parent directory synchronization returned.
    DirectorySynced,
}

impl RealOsWriteStage {
    /// Stable machine-readable stage label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforeLock => "before-lock",
            Self::LockAcquired => "lock-acquired",
            Self::TempWritten => "temp-written",
            Self::TempSynced => "temp-synced",
            Self::Renamed => "renamed",
            Self::OperationReturned => "operation-returned",
            Self::DirectorySynced => "directory-synced",
        }
    }

    /// Parses a stable machine-readable stage label.
    pub fn parse(label: &str) -> Option<Self> {
        match label {
            "before-lock" => Some(Self::BeforeLock),
            "lock-acquired" => Some(Self::LockAcquired),
            "temp-written" => Some(Self::TempWritten),
            "temp-synced" => Some(Self::TempSynced),
            "renamed" => Some(Self::Renamed),
            "operation-returned" => Some(Self::OperationReturned),
            "directory-synced" => Some(Self::DirectorySynced),
            _ => None,
        }
    }

    const fn before_rename(self) -> bool {
        matches!(
            self,
            Self::BeforeLock | Self::LockAcquired | Self::TempWritten | Self::TempSynced
        )
    }
}

/// Observation view being qualified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RealOsRecoveryView {
    /// A process was killed and the same kernel continues to serve its volatile view.
    ProcessVolatile,
    /// A machine/storage crash is being evaluated against the §5.1 durability oracle.
    DurableCrash,
}

/// One canonical object version in write order.
///
/// Version zero is the initially created empty history. Each later version is
/// one successful compare-and-publish replacement. The metadata is the exact
/// compare-and-publish metadata a correct adapter exposes for that version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealOsCanonicalVersion {
    /// Exact object payload bytes visible through `StorageFs::read_at`.
    pub bytes: Vec<u8>,
    /// Exact generation/fence metadata for this version.
    pub metadata: StorageObjectMetadata,
}

/// Recovered logical object bytes and metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealOsRecoveredObject {
    /// Exact object payload bytes visible through read-only recovery.
    pub bytes: Vec<u8>,
    /// Recovered compare-and-publish metadata.
    pub metadata: StorageObjectMetadata,
}

/// Artifact counts observed by a read-only recursive scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RealOsArtifactObservation {
    /// Temporary files left by interrupted writes.
    pub temporary_files: u64,
    /// Mutation lock directories left by interrupted writes.
    pub lock_directories: u64,
    /// Logical objects in the storage namespace.
    pub logical_objects: u64,
    /// Logical-looking objects whose runner framing is corrupt.
    pub corrupt_objects: u64,
    /// Entries outside every runner-owned class.
    pub unexpected_entries: u64,
}

/// Read-only recovery evidence. `before` and `after` are whole-tree artifact
/// observations surrounding the recovery pass, not claims by the adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealOsReadOnlyEvidence {
    /// Artifact scan before recovery.
    pub before: RealOsArtifactObservation,
    /// Artifact scan after recovery.
    pub after: RealOsArtifactObservation,
    /// Mutation probe through the read-only facade.
    pub mutation_probe_failure: Option<StorageFailure>,
}

/// Direct fence/comparison evidence exercised on the real filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealOsFenceEvidence {
    /// Failure returned by a writer holding pre-write metadata.
    pub stale_writer_failure: Option<StorageFailure>,
    /// Whether the object bytes after the stale-writer refusal equal the winning bytes.
    pub stale_writer_state_unchanged: bool,
    /// Failure returned by a write with the right generation and wrong fence.
    pub wrong_fence_failure: Option<StorageFailure>,
    /// Whether the object bytes after the wrong-fence refusal were unchanged.
    pub wrong_fence_state_unchanged: bool,
}

/// Comparator input for one recovered process/filesystem run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealOsFaultRunInput {
    /// Canonical versions in exact write order. Version zero is the initial object.
    pub versions: Vec<RealOsCanonicalVersion>,
    /// Version targeted by the write containing the selected crash boundary.
    pub target_version: usize,
    /// Selected write boundary.
    pub stage: RealOsWriteStage,
    /// Volatile-process or durable-crash oracle view.
    pub view: RealOsRecoveryView,
    /// Logical object recovered after the process exit, if any.
    pub recovered: Option<RealOsRecoveredObject>,
    /// Read-only recovery evidence. This is mandatory: a runner that cannot
    /// demonstrate mutation-free recovery does not qualify.
    pub read_only: RealOsReadOnlyEvidence,
    /// Direct fence evidence when this run exercises the fence lane.
    pub fence: Option<RealOsFenceEvidence>,
}

/// Borrowed per-row observation evaluated against a validated canonical sequence.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RealOsFaultObservation<'a> {
    pub target_version: usize,
    pub stage: RealOsWriteStage,
    pub view: RealOsRecoveryView,
    pub recovered: Option<&'a RealOsRecoveredObject>,
    pub read_only: RealOsReadOnlyEvidence,
    pub fence: Option<RealOsFenceEvidence>,
}

/// Accepted real-OS crash-oracle comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealOsCrashOracleReport {
    /// Stable schema label.
    pub schema: &'static str,
    /// Canonical version index matched by the recovered object.
    pub recovered_version: usize,
    /// Number of recorder events in the recovered canonical record.
    pub recovered_events: usize,
    /// Completion statement in the recovered record, if it was sealed.
    pub completion: Option<RealProcessCompletion>,
    /// Task-6.2 checker outcome for the exact recovered canonical record.
    pub history_outcome: HistoryCheckOutcome,
}

/// Exact failure family for real-OS fault-runner evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RealOsFaultErrorKind {
    /// Canonical runner evidence is malformed or exceeds a closed bound.
    MalformedInput,
    /// A canonical sequence is not an exact recorder prefix sequence.
    NonCanonicalSequence,
    /// The recovered object is absent even though every allowed version exists.
    MissingObject,
    /// The recovered object exists even though the only allowed state is absence.
    UnexpectedObject,
    /// Recovered bytes are not one of the exact versions allowed by the oracle.
    OracleVersionMismatch,
    /// Recovered generation/fence metadata differs from the matched canonical version.
    MetadataMismatch,
    /// The read-only recovery pass mutated artifacts or failed its mutation probe.
    ReadOnlyViolation,
    /// Corrupt or unexpected entries escaped the runner-owned artifact classes.
    ArtifactViolation,
    /// Required generation/fence refusal evidence is absent, wrong, or mutating.
    FenceViolation,
    /// The exact recovered record is contradictory under the task-6.2 checker.
    HistoryContradiction,
}

/// Exact real-OS fault-runner refusal with stable field and position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealOsFaultError {
    /// Failure family.
    pub kind: RealOsFaultErrorKind,
    /// Responsible evidence field.
    pub field: &'static str,
    /// Version index, event position, or zero for run-level evidence.
    pub position: usize,
}

impl RealOsFaultError {
    const fn new(kind: RealOsFaultErrorKind, field: &'static str, position: usize) -> Self {
        Self {
            kind,
            field,
            position,
        }
    }

    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        match self.kind {
            RealOsFaultErrorKind::MalformedInput => "real-os-fault/malformed-input",
            RealOsFaultErrorKind::NonCanonicalSequence => "real-os-fault/non-canonical-sequence",
            RealOsFaultErrorKind::MissingObject => "real-os-fault/missing-object",
            RealOsFaultErrorKind::UnexpectedObject => "real-os-fault/unexpected-object",
            RealOsFaultErrorKind::OracleVersionMismatch => "real-os-fault/oracle-version-mismatch",
            RealOsFaultErrorKind::MetadataMismatch => "real-os-fault/metadata-mismatch",
            RealOsFaultErrorKind::ReadOnlyViolation => "real-os-fault/read-only-violation",
            RealOsFaultErrorKind::ArtifactViolation => "real-os-fault/artifact-violation",
            RealOsFaultErrorKind::FenceViolation => "real-os-fault/fence-violation",
            RealOsFaultErrorKind::HistoryContradiction => "real-os-fault/history-contradiction",
        }
    }
}

impl fmt::Display for RealOsFaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at {} position {}",
            self.code(),
            self.field,
            self.position
        )
    }
}

impl Error for RealOsFaultError {}

fn malformed(field: &'static str, position: usize) -> RealOsFaultError {
    RealOsFaultError::new(RealOsFaultErrorKind::MalformedInput, field, position)
}

fn validate_canonical_sequence(
    versions: &[RealOsCanonicalVersion],
) -> Result<Vec<crate::real_process_recorder::RealProcessHistory>, RealOsFaultError> {
    if versions.is_empty() || versions.len() > MAX_REAL_OS_CANONICAL_VERSIONS {
        return Err(malformed("versions", versions.len()));
    }
    let mut records = Vec::with_capacity(versions.len());
    for (index, version) in versions.iter().enumerate() {
        if version.bytes.is_empty() {
            return Err(malformed("versions.bytes", index));
        }
        let record = decode_real_process_history(&version.bytes)
            .map_err(|_| malformed("versions.record", index))?;
        if index == 0 && (record.completion.is_some() || !record.events.is_empty()) {
            return Err(RealOsFaultError::new(
                RealOsFaultErrorKind::NonCanonicalSequence,
                "versions[0]",
                0,
            ));
        }
        records.push(record);
    }
    for index in 1..records.len() {
        let previous = records
            .get(index.wrapping_sub(1))
            .ok_or_else(|| malformed("versions", index))?;
        let current = records
            .get(index)
            .ok_or_else(|| malformed("versions", index))?;
        if current.metadata != previous.metadata || current.limits != previous.limits {
            return Err(RealOsFaultError::new(
                RealOsFaultErrorKind::NonCanonicalSequence,
                "versions.metadata",
                index,
            ));
        }
        if current.events.len() < previous.events.len()
            || current.events.len().saturating_sub(previous.events.len()) > 1
            || !current.events.starts_with(previous.events.as_slice())
            || (previous.completion.is_some() && current.events.len() != previous.events.len())
        {
            return Err(RealOsFaultError::new(
                RealOsFaultErrorKind::NonCanonicalSequence,
                "versions.events",
                index,
            ));
        }
        match (previous.completion, current.completion) {
            (None, None) | (None, Some(_)) | (Some(_), Some(_)) => {}
            (Some(_), None) => {
                return Err(RealOsFaultError::new(
                    RealOsFaultErrorKind::NonCanonicalSequence,
                    "versions.completion",
                    index,
                ))
            }
        }
        if let (Some(left), Some(right)) = (previous.completion, current.completion) {
            if left != right {
                return Err(RealOsFaultError::new(
                    RealOsFaultErrorKind::NonCanonicalSequence,
                    "versions.completion",
                    index,
                ));
            }
        }
        let previous_metadata = versions
            .get(index.wrapping_sub(1))
            .map(|version| version.metadata)
            .ok_or_else(|| malformed("versions", index))?;
        let current_metadata = versions
            .get(index)
            .map(|version| version.metadata)
            .ok_or_else(|| malformed("versions", index))?;
        if current_metadata.generation != previous_metadata.generation.saturating_add(1)
            || current_metadata.fence <= previous_metadata.fence
        {
            return Err(RealOsFaultError::new(
                RealOsFaultErrorKind::NonCanonicalSequence,
                "versions.storage-metadata",
                index,
            ));
        }
    }
    Ok(records)
}

fn validate_read_only(evidence: RealOsReadOnlyEvidence) -> Result<(), RealOsFaultError> {
    if evidence.before != evidence.after {
        return Err(RealOsFaultError::new(
            RealOsFaultErrorKind::ReadOnlyViolation,
            "read_only.scan",
            0,
        ));
    }
    if evidence.mutation_probe_failure != Some(StorageFailure::PermissionDenied) {
        return Err(RealOsFaultError::new(
            RealOsFaultErrorKind::ReadOnlyViolation,
            "read_only.mutation_probe",
            0,
        ));
    }
    if evidence.after.corrupt_objects != 0 || evidence.after.unexpected_entries != 0 {
        return Err(RealOsFaultError::new(
            RealOsFaultErrorKind::ArtifactViolation,
            "read_only.artifacts",
            0,
        ));
    }
    Ok(())
}

fn validate_fence(evidence: RealOsFenceEvidence) -> Result<(), RealOsFaultError> {
    let stale_matches = matches!(
        evidence.stale_writer_failure,
        Some(StorageFailure::GenerationMismatch { .. } | StorageFailure::FenceMismatch { .. })
    );
    if !stale_matches || !evidence.stale_writer_state_unchanged {
        return Err(RealOsFaultError::new(
            RealOsFaultErrorKind::FenceViolation,
            "fence.stale_writer",
            0,
        ));
    }
    if !matches!(
        evidence.wrong_fence_failure,
        Some(StorageFailure::FenceMismatch { .. })
    ) || !evidence.wrong_fence_state_unchanged
    {
        return Err(RealOsFaultError::new(
            RealOsFaultErrorKind::FenceViolation,
            "fence.wrong_fence",
            0,
        ));
    }
    Ok(())
}

fn target_visibility(stage: RealOsWriteStage, view: RealOsRecoveryView) -> (bool, bool) {
    if stage.before_rename() {
        return (false, false);
    }
    match view {
        RealOsRecoveryView::ProcessVolatile => (true, true),
        RealOsRecoveryView::DurableCrash => {
            if stage == RealOsWriteStage::DirectorySynced {
                (true, true)
            } else {
                (false, true)
            }
        }
    }
}

impl<'a> RealOsFaultObservation<'a> {
    fn from_input(input: &'a RealOsFaultRunInput) -> Self {
        Self {
            target_version: input.target_version,
            stage: input.stage,
            view: input.view,
            recovered: input.recovered.as_ref(),
            read_only: input.read_only,
            fence: input.fence,
        }
    }
}

/// Compares one real-OS recovery observation with the §5.1 atomic-publication oracle.
///
/// In process-volatile view the atomic rename is deterministic: before it only the prior
/// version can be visible, and after it only the candidate can be visible. In durable-crash
/// view the window between rename and parent-directory synchronization may expose either
/// complete version, never a mixture or torn object. `INCONCLUSIVE` checker outcomes for
/// strict prefixes are valid crash evidence; a checker contradiction is not.
pub fn evaluate_real_os_fault_run(
    input: &RealOsFaultRunInput,
) -> Result<RealOsCrashOracleReport, RealOsFaultError> {
    evaluate_real_os_fault_run_parts(
        input.versions.as_slice(),
        &RealOsFaultObservation::from_input(input),
    )
}

/// Validated canonical sequence with per-version cached history checker outcomes.
#[derive(Debug)]
pub(crate) struct RealOsCanonicalOracle<'a> {
    versions: &'a [RealOsCanonicalVersion],
    records: Vec<crate::real_process_recorder::RealProcessHistory>,
    history_outcomes: Vec<Option<Result<HistoryCheckOutcome, RealOsFaultError>>>,
}

impl<'a> RealOsCanonicalOracle<'a> {
    /// Validates and decodes the canonical sequence once for repeated row checks.
    pub(crate) fn new(versions: &'a [RealOsCanonicalVersion]) -> Result<Self, RealOsFaultError> {
        let records = validate_canonical_sequence(versions)?;
        let history_outcomes = vec![None; records.len()];
        Ok(Self {
            versions,
            records,
            history_outcomes,
        })
    }

    /// Evaluates one recovery observation reusing decoded records and cached history checks.
    pub(crate) fn evaluate(
        &mut self,
        input: &RealOsFaultObservation<'_>,
    ) -> Result<RealOsCrashOracleReport, RealOsFaultError> {
        if input.target_version >= self.versions.len() {
            return Err(malformed("target_version", input.target_version));
        }
        validate_read_only(input.read_only)?;
        if let Some(fence) = input.fence {
            validate_fence(fence)?;
        }

        let (minimum_target_visible, maximum_target_visible) =
            target_visibility(input.stage, input.view);
        let mut allowed = Vec::new();
        if minimum_target_visible {
            allowed.push(input.target_version);
        } else if input.target_version == 0 {
            allowed.push(usize::MAX);
        } else {
            allowed.push(input.target_version.wrapping_sub(1));
        }
        if maximum_target_visible && !allowed.contains(&input.target_version) {
            allowed.push(input.target_version);
        }

        let absence_allowed = allowed.contains(&usize::MAX);
        let object_version_allowed = allowed.iter().any(|index| *index != usize::MAX);
        let recovered_version = match input.recovered {
            None if absence_allowed => usize::MAX,
            None => {
                return Err(RealOsFaultError::new(
                    RealOsFaultErrorKind::MissingObject,
                    "recovered",
                    input.target_version,
                ))
            }
            Some(_) if !object_version_allowed => {
                return Err(RealOsFaultError::new(
                    RealOsFaultErrorKind::UnexpectedObject,
                    "recovered",
                    input.target_version,
                ))
            }
            Some(recovered) => {
                let mut matched = None;
                for version_index in allowed.iter().copied().filter(|index| *index != usize::MAX) {
                    let Some(version) = self.versions.get(version_index) else {
                        return Err(malformed("versions", version_index));
                    };
                    if recovered.bytes == version.bytes {
                        matched = Some(version_index);
                        if recovered.metadata != version.metadata {
                            return Err(RealOsFaultError::new(
                                RealOsFaultErrorKind::MetadataMismatch,
                                "recovered.metadata",
                                version_index,
                            ));
                        }
                        break;
                    }
                }
                matched.ok_or_else(|| {
                    RealOsFaultError::new(
                        RealOsFaultErrorKind::OracleVersionMismatch,
                        "recovered.bytes",
                        input.target_version,
                    )
                })?
            }
        };

        if recovered_version == usize::MAX {
            return Ok(RealOsCrashOracleReport {
                schema: REAL_OS_FAULT_RUNNER_SCHEMA,
                recovered_version,
                recovered_events: 0,
                completion: None,
                history_outcome: HistoryCheckOutcome::Inconclusive(
                    crate::history_checker::HistoryInconclusive {
                        dimension:
                            crate::history_checker::HistoryInconclusiveDimension::CaptureIncomplete,
                        domain: None,
                        detail: "history object absent at crash boundary",
                        events_checked: 0,
                        operations_checked: 0,
                        pending_unknowns: Vec::new(),
                    },
                ),
            });
        }

        let record = self
            .records
            .get(recovered_version)
            .ok_or_else(|| malformed("versions", recovered_version))?;
        let slot = self
            .history_outcomes
            .get_mut(recovered_version)
            .ok_or_else(|| malformed("versions", recovered_version))?;
        let history_outcome = match slot {
            Some(cached) => cached.clone()?,
            None => {
                let computed = match check_real_process_record(
                    record,
                    crate::history_checker::HistoryCheckerLimits::interface_default(),
                ) {
                    Ok(HistoryCheckOutcome::Contradiction(_)) => Err(RealOsFaultError::new(
                        RealOsFaultErrorKind::HistoryContradiction,
                        "recovered.record",
                        recovered_version,
                    )),
                    Ok(outcome) => Ok(outcome),
                    Err(_) => Err(malformed("recovered.record", recovered_version)),
                };
                *slot = Some(computed.clone());
                computed?
            }
        };
        Ok(RealOsCrashOracleReport {
            schema: REAL_OS_FAULT_RUNNER_SCHEMA,
            recovered_version,
            recovered_events: record.events.len(),
            completion: record.completion,
            history_outcome,
        })
    }
}

/// Compares borrowed real-OS recovery evidence with the atomic-publication oracle.
pub(crate) fn evaluate_real_os_fault_run_parts(
    versions: &[RealOsCanonicalVersion],
    observation: &RealOsFaultObservation<'_>,
) -> Result<RealOsCrashOracleReport, RealOsFaultError> {
    RealOsCanonicalOracle::new(versions)?.evaluate(observation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::real_process_recorder::{
        InvocationCapture, InvocationOperation, PostRecoveryReadCapture, PostRecoveryReadKind,
        RealProcessCompletion, RealProcessIdentity, RealProcessRecorder, RealProcessRecorderLimits,
        RealProcessRecorderPaths, RealProcessRequestId, RealProcessRole, ResponseCapture,
        ResponseObservation, RestartCapture, RestartCause,
    };
    use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
    use pqvcs_server_foundation::storage::{
        FenceToken, PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
    };
    use pqvcs_server_governance::request_index::RequestToken;
    use pqvcs_server_hosted::prepare::{HeadPosition, IfMatch};
    use pqvcs_server_ops::envelope_v2::NativeHash;
    use std::collections::BTreeMap;

    #[derive(Debug, Default)]
    struct MemoryFs {
        files: BTreeMap<StoragePath, (Vec<u8>, u64, u64)>,
    }

    impl MemoryFs {
        fn bytes(&self, path: &StoragePath) -> Vec<u8> {
            self.files
                .get(path)
                .map(|(bytes, _, _)| bytes.clone())
                .expect("object exists")
        }
    }

    impl StorageFs for MemoryFs {
        fn read_at(
            &mut self,
            path: &StoragePath,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            let Some((bytes, _, _)) = self.files.get(path) else {
                return Err(StorageFailure::NotFound);
            };
            let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
            if start > bytes.len() {
                return Err(StorageFailure::OutOfRange);
            }
            let count = (bytes.len() - start).min(buf.len());
            buf[..count].copy_from_slice(&bytes[start..start + count]);
            Ok(count)
        }

        fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
            let Some((_, generation, fence)) = self.files.get(path) else {
                return Err(StorageFailure::NotFound);
            };
            Ok(StorageObjectMetadata {
                generation: *generation,
                fence: FenceToken::new(*fence),
            })
        }

        fn create_exclusive(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            if self.files.contains_key(path) {
                return Err(StorageFailure::AlreadyExists);
            }
            self.files.insert(path.clone(), (bytes.to_vec(), 0, 0));
            Ok(())
        }

        fn publish(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
            mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            match mode {
                PublishMode::NoReplace => {
                    if self.files.contains_key(path) {
                        return Err(StorageFailure::AlreadyExists);
                    }
                    self.files.insert(path.clone(), (bytes.to_vec(), 0, 0));
                    Ok(PublishReceipt {
                        generation: 0,
                        fence: FenceToken::new(0),
                    })
                }
                PublishMode::ReplaceExpected { generation, fence } => {
                    let Some((current, current_generation, current_fence)) =
                        self.files.get_mut(path)
                    else {
                        return Err(StorageFailure::NotFound);
                    };
                    if *current_generation != generation {
                        return Err(StorageFailure::GenerationMismatch {
                            expected: generation,
                            actual: *current_generation,
                        });
                    }
                    if *current_fence != fence.get() {
                        return Err(StorageFailure::FenceMismatch {
                            expected: fence.get(),
                            actual: *current_fence,
                        });
                    }
                    *current_generation = current_generation.saturating_add(1);
                    *current_fence = current_fence.saturating_add(1);
                    *current = bytes.to_vec();
                    Ok(PublishReceipt {
                        generation: *current_generation,
                        fence: FenceToken::new(*current_fence),
                    })
                }
            }
        }

        fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }
    }

    fn typed_id(fill: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; HashAlg::Sha384.width()],
        }
    }

    fn head(index: u64, fill: u8) -> HeadPosition {
        HeadPosition {
            index,
            entry_id: vec![fill; HashAlg::Sha384.width()],
        }
    }

    fn conditional(expected_head: HeadPosition) -> IfMatch {
        IfMatch {
            expected_head,
            deny_generation: 0,
            policy_generation: 0,
        }
    }

    fn paths() -> RealProcessRecorderPaths {
        RealProcessRecorderPaths::new(StoragePath::parse(b"real-os/history").expect("valid path"))
    }

    fn metadata() -> crate::real_process_recorder::RealProcessRunMetadata {
        crate::real_process_recorder::RealProcessRunMetadata {
            run_id: [0x63; 16],
            profile: b"real-os-fault-runner-test".to_vec(),
            run_seed: b"real-os-fault-seed".to_vec(),
            server_version: b"server-test".to_vec(),
            client_version: b"client-test".to_vec(),
            recorder_version: b"recorder-test".to_vec(),
            platform: b"test-platform".to_vec(),
            fixture_digest: typed_id(0x64),
            native_hash: NativeHash::Sha384,
        }
    }

    fn actor(instance: u8) -> RealProcessIdentity {
        RealProcessIdentity::new(RealProcessRole::Client, [instance; 16])
    }

    fn domain() -> [u8; 16] {
        [0x63; 16]
    }

    fn success(head_position: HeadPosition) -> ResponseObservation {
        let mut outcome = ResponseObservation::accepted(200);
        outcome.head = Some(head_position);
        outcome.receipt = Some(typed_id(0x75));
        outcome
    }

    fn invocation(id: u64, monotonic: u64, expected: Option<HeadPosition>) -> InvocationCapture {
        InvocationCapture {
            request_id: RealProcessRequestId::from_u64(id),
            actor: actor(0xc1),
            domain: domain(),
            monotonic_ns: monotonic,
            operation: InvocationOperation::land_submit(
                RequestToken::from_u64(9_000 + id),
                expected.map(conditional),
            ),
            request_bytes: [b"real-os-request/".as_slice(), &[id as u8]].concat(),
            client_pin: None,
        }
    }

    fn response(id: u64, monotonic: u64, head_position: HeadPosition) -> ResponseCapture {
        ResponseCapture {
            request_id: RealProcessRequestId::from_u64(id),
            actor: actor(0xc1),
            domain: domain(),
            monotonic_ns: monotonic,
            outcome: success(head_position),
            response_bytes: [b"real-os-response/".as_slice(), &[id as u8]].concat(),
            client_pin: None,
        }
    }

    fn capture_six(recorder: &mut RealProcessRecorder, fs: &mut MemoryFs, step: usize) {
        let first = head(1, 0x31);
        let second = head(2, 0x32);
        match step {
            1 => recorder
                .capture_invocation(fs, invocation(1, 10, Some(HeadPosition::genesis())))
                .expect("invocation 1"),
            2 => recorder
                .capture_response(fs, response(1, 20, first))
                .expect("response 1"),
            3 => recorder
                .capture_invocation(fs, invocation(2, 30, Some(first)))
                .expect("invocation 2"),
            4 => recorder
                .capture_response(fs, response(2, 40, second))
                .expect("response 2"),
            5 => recorder
                .capture_restart(
                    fs,
                    RestartCapture {
                        actor: RealProcessIdentity::new(RealProcessRole::Authority, [0xa3; 16]),
                        domain: domain(),
                        monotonic_ns: 50,
                        cause: RestartCause::ProcessKill,
                        boundary_label: b"real-os-test".to_vec(),
                    },
                )
                .expect("restart"),
            6 => recorder
                .capture_post_recovery_read(
                    fs,
                    PostRecoveryReadCapture {
                        request_id: RealProcessRequestId::from_u64(3),
                        actor: actor(0xc2),
                        domain: domain(),
                        monotonic_ns: 60,
                        after_restart: 1,
                        kind: PostRecoveryReadKind::FinalState,
                        outcome: success(second),
                        read_bytes: b"real-os-final".to_vec(),
                        client_pin: None,
                    },
                )
                .expect("final read"),
            _ => panic!("invalid step"),
        };
    }

    fn canonical_versions() -> Vec<RealOsCanonicalVersion> {
        let mut fs = MemoryFs::default();
        let mut recorder = RealProcessRecorder::create(
            &mut fs,
            paths(),
            metadata(),
            RealProcessRecorderLimits::interface_default(),
        )
        .expect("create recorder");
        let mut versions = Vec::new();
        let mut push = |fs: &MemoryFs| {
            let metadata = StorageObjectMetadata {
                generation: versions.len() as u64,
                fence: FenceToken::new(versions.len() as u64),
            };
            versions.push(RealOsCanonicalVersion {
                bytes: fs.bytes(&paths().history),
                metadata,
            });
        };
        push(&fs);
        for step in 1..=6 {
            capture_six(&mut recorder, &mut fs, step);
            push(&fs);
        }
        recorder
            .seal(&mut fs, RealProcessCompletion::Complete)
            .expect("seal");
        push(&fs);
        versions
    }

    fn read_only() -> RealOsReadOnlyEvidence {
        let scan = RealOsArtifactObservation {
            temporary_files: 0,
            lock_directories: 0,
            logical_objects: 1,
            corrupt_objects: 0,
            unexpected_entries: 0,
        };
        RealOsReadOnlyEvidence {
            before: scan,
            after: scan,
            mutation_probe_failure: Some(StorageFailure::PermissionDenied),
        }
    }

    fn input_at(
        versions: &[RealOsCanonicalVersion],
        target_version: usize,
        stage: RealOsWriteStage,
        view: RealOsRecoveryView,
        recovered_version: Option<usize>,
    ) -> RealOsFaultRunInput {
        RealOsFaultRunInput {
            versions: versions.to_vec(),
            target_version,
            stage,
            view,
            recovered: recovered_version.map(|index| RealOsRecoveredObject {
                bytes: versions[index].bytes.clone(),
                metadata: versions[index].metadata,
            }),
            read_only: read_only(),
            fence: None,
        }
    }

    #[test]
    fn positive_process_volatile_boundaries_select_exact_prior_or_candidate() {
        let versions = canonical_versions();
        let before = evaluate_real_os_fault_run(&input_at(
            &versions,
            3,
            RealOsWriteStage::TempSynced,
            RealOsRecoveryView::ProcessVolatile,
            Some(2),
        ))
        .expect("pre-rename prior version");
        assert_eq!(before.recovered_version, 2);
        assert_eq!(before.recovered_events, 2);
        assert_eq!(before.completion, None);

        let after = evaluate_real_os_fault_run(&input_at(
            &versions,
            3,
            RealOsWriteStage::Renamed,
            RealOsRecoveryView::ProcessVolatile,
            Some(3),
        ))
        .expect("post-rename candidate");
        assert_eq!(after.recovered_version, 3);
        assert_eq!(after.recovered_events, 3);

        let complete = evaluate_real_os_fault_run(&input_at(
            &versions,
            7,
            RealOsWriteStage::DirectorySynced,
            RealOsRecoveryView::ProcessVolatile,
            Some(7),
        ))
        .expect("complete sealed history");
        assert_eq!(complete.completion, Some(RealProcessCompletion::Complete));
        assert!(matches!(
            complete.history_outcome,
            HistoryCheckOutcome::Legal(_)
        ));
    }

    #[test]
    fn positive_durable_rename_window_accepts_either_complete_version() {
        let versions = canonical_versions();
        for version in [1, 2] {
            let report = evaluate_real_os_fault_run(&input_at(
                &versions,
                2,
                RealOsWriteStage::Renamed,
                RealOsRecoveryView::DurableCrash,
                Some(version),
            ))
            .expect("either side of uncertain durable rename");
            assert_eq!(report.recovered_version, version);
        }
    }

    #[test]
    fn positive_durable_initial_create_rename_window_accepts_absent_or_candidate() {
        let versions = canonical_versions();
        let absent = evaluate_real_os_fault_run(&input_at(
            &versions,
            0,
            RealOsWriteStage::Renamed,
            RealOsRecoveryView::DurableCrash,
            None,
        ))
        .expect("initial object may be absent before its durable publication");
        assert_eq!(absent.recovered_version, usize::MAX);

        let candidate = evaluate_real_os_fault_run(&input_at(
            &versions,
            0,
            RealOsWriteStage::Renamed,
            RealOsRecoveryView::DurableCrash,
            Some(0),
        ))
        .expect("initial object may be visible after its rename");
        assert_eq!(candidate.recovered_version, 0);
    }

    #[test]
    fn mutant_mixed_or_foreign_bytes_are_not_crash_oracle_states() {
        let versions = canonical_versions();
        let mut mixed = versions[2].bytes.clone();
        let foreign = versions[3].bytes[0];
        let len = mixed.len();
        mixed[len - 1] = foreign;
        let mut input = input_at(
            &versions,
            3,
            RealOsWriteStage::Renamed,
            RealOsRecoveryView::ProcessVolatile,
            None,
        );
        input.recovered = Some(RealOsRecoveredObject {
            bytes: mixed,
            metadata: versions[3].metadata,
        });
        let error = evaluate_real_os_fault_run(&input).expect_err("mixed bytes refused");
        assert_eq!(error.kind, RealOsFaultErrorKind::OracleVersionMismatch);
        assert_eq!(error.field, "recovered.bytes");
    }

    #[test]
    fn mutant_metadata_mismatch_read_only_mutation_and_fence_bypass_fail_closed() {
        let versions = canonical_versions();
        let mut input = input_at(
            &versions,
            1,
            RealOsWriteStage::OperationReturned,
            RealOsRecoveryView::ProcessVolatile,
            Some(1),
        );
        input.recovered.as_mut().expect("recovered").metadata.fence = FenceToken::new(99);
        assert_eq!(
            evaluate_real_os_fault_run(&input)
                .expect_err("fence mismatch")
                .kind,
            RealOsFaultErrorKind::MetadataMismatch
        );

        let mut input = input_at(
            &versions,
            1,
            RealOsWriteStage::OperationReturned,
            RealOsRecoveryView::ProcessVolatile,
            Some(1),
        );
        input.read_only.after.temporary_files = input.read_only.before.temporary_files + 1;
        assert_eq!(
            evaluate_real_os_fault_run(&input)
                .expect_err("read-only mutation")
                .kind,
            RealOsFaultErrorKind::ReadOnlyViolation
        );

        input = input_at(
            &versions,
            1,
            RealOsWriteStage::OperationReturned,
            RealOsRecoveryView::ProcessVolatile,
            Some(1),
        );
        input.fence = Some(RealOsFenceEvidence {
            stale_writer_failure: Some(StorageFailure::GenerationMismatch {
                expected: 0,
                actual: 1,
            }),
            stale_writer_state_unchanged: true,
            wrong_fence_failure: Some(StorageFailure::GenerationMismatch {
                expected: 0,
                actual: 1,
            }),
            wrong_fence_state_unchanged: true,
        });
        assert_eq!(
            evaluate_real_os_fault_run(&input)
                .expect_err("wrong fence classification")
                .kind,
            RealOsFaultErrorKind::FenceViolation
        );
    }

    #[test]
    fn positive_fence_evidence_is_accepted() {
        let versions = canonical_versions();
        let mut input = input_at(
            &versions,
            1,
            RealOsWriteStage::OperationReturned,
            RealOsRecoveryView::ProcessVolatile,
            Some(1),
        );
        input.fence = Some(RealOsFenceEvidence {
            stale_writer_failure: Some(StorageFailure::GenerationMismatch {
                expected: 0,
                actual: 1,
            }),
            stale_writer_state_unchanged: true,
            wrong_fence_failure: Some(StorageFailure::FenceMismatch {
                expected: 1,
                actual: 2,
            }),
            wrong_fence_state_unchanged: true,
        });
        evaluate_real_os_fault_run(&input).expect("valid fence evidence");
    }

    #[test]
    fn cached_oracle_matches_uncached_evaluation_and_caches_contradictions() {
        let versions = canonical_versions();
        let mut oracle = RealOsCanonicalOracle::new(&versions).expect("valid canonical versions");
        let view = RealOsRecoveryView::DurableCrash;
        for (target, stage, recovered) in [
            (0, RealOsWriteStage::BeforeLock, None),
            (0, RealOsWriteStage::DirectorySynced, Some(0)),
            (1, RealOsWriteStage::Renamed, Some(0)),
            (7, RealOsWriteStage::DirectorySynced, Some(7)),
            (7, RealOsWriteStage::OperationReturned, Some(7)),
        ] {
            let input = input_at(&versions, target, stage, view, recovered);
            let obs = RealOsFaultObservation::from_input(&input);
            assert_eq!(
                oracle.evaluate(&obs).expect("cached"),
                evaluate_real_os_fault_run(&input).expect("uncached")
            );
        }

        let mut fs = MemoryFs::default();
        let limits = RealProcessRecorderLimits::interface_default();
        let mut rec = RealProcessRecorder::create(&mut fs, paths(), metadata(), limits).expect("c");
        let mut bad = Vec::new();
        let snap = |bad: &mut Vec<RealOsCanonicalVersion>, fs: &MemoryFs| {
            let i = bad.len() as u64;
            let metadata = StorageObjectMetadata {
                generation: i,
                fence: FenceToken::new(i),
            };
            bad.push(RealOsCanonicalVersion {
                bytes: fs.bytes(&paths().history),
                metadata,
            });
        };
        snap(&mut bad, &fs);
        for (id, fill) in [(1, 0x31), (2, 0x32)] {
            let inv = invocation(id, id * 10, Some(HeadPosition::genesis()));
            rec.capture_invocation(&mut fs, inv).expect("inv");
            snap(&mut bad, &fs);
            rec.capture_response(&mut fs, response(id, id * 20, head(1, fill)))
                .expect("resp");
            snap(&mut bad, &fs);
        }
        rec.seal(&mut fs, RealProcessCompletion::Complete)
            .expect("seal");
        snap(&mut bad, &fs);
        let mut bad_oracle = RealOsCanonicalOracle::new(&bad).expect("valid sequence");
        let input = input_at(&bad, 5, RealOsWriteStage::DirectorySynced, view, Some(5));
        let obs = RealOsFaultObservation::from_input(&input);
        for _ in 0..2 {
            let err = bad_oracle
                .evaluate(&obs)
                .expect_err("contradiction refuses");
            assert_eq!(err.kind, RealOsFaultErrorKind::HistoryContradiction);
            assert_eq!(err.position, 5);
        }
    }
}
