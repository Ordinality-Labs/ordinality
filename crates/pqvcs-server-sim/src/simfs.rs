//! Crash-aware deterministic filesystem simulation.
//!
//! [`SimFs`] keeps two explicit views of storage:
//!
//! - the volatile view, which is what [`StorageFs`] readers observe now; and
//! - the durable view, which is what the injected [`CrashMode`] would preserve
//!   across [`SimFs::crash`].
//!
//! Successful `create_exclusive` and `publish` calls model the required write
//! plus file-data flush as one storage operation: their bytes are marked
//! `data_durable` in the volatile file state. That is the minimal file-sync
//! model because the `StorageFs` boundary has no separate file-sync operation.
//! Directory entries are different: a newly created or replacement name becomes
//! durable only when `sync_dir` names its direct parent directory. A read never
//! flushes data or a directory entry and never changes either durability view.
//!
//! The file-data flag is independent of the directory-entry state so tests can
//! also model a violation or partial write with [`SimFs::override_data_durable`].
//! When a crash resolves a durable entry whose data flag is false,
//! [`CrashMode::DropUnsynced`] leaves the entry with zero bytes and
//! [`CrashMode::KeepTornPrefix`] keeps only that deterministic prefix. Entries
//! whose parent directory was not synchronized vanish before data tearing is
//! considered. Generation and fence compare-and-publish rules are identical to
//! [`crate::storage::SimStorageFs`].

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::sync::Arc;

use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::seams::{AdapterKind, SeamAdapter};
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_hosted::physical_disposal::PhysicalDisposalFs;
use pqvcs_server_proofs::floor_custody::FloorStorageFs;

use crate::storage::{SimStorageCounts, SimStorageOperation};

/// Deterministic resolution for file bytes whose data flush did not complete.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum CrashMode {
    /// Unsynced data is lost, leaving a zero-length file when its directory
    /// entry itself survived.
    #[default]
    DropUnsynced,
    /// Unsynced data survives only as the prefix of this many bytes. A lenient
    /// prefix longer than the file is truncated to the file length by `Vec`.
    KeepTornPrefix(usize),
}

/// Whether a crash happens before or after a counted storage operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CrashPosition {
    /// Crash before dispatching the selected operation.
    Before,
    /// Crash after the selected operation returns, even when it returns an
    /// error. Errors leave both views unchanged, so this is distinct from
    /// `Before` chiefly through the operation count and result position.
    After,
}

/// A one-based storage-operation crash position.
///
/// Every call to `read_at`, `stat`, `create_exclusive`, `publish`, `sync_dir`, `list_prefix` and `unlink_expected` after
/// the plan is installed is counted, including refused and fault-injected
/// calls. Operation zero is invalid because there is no zeroth operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CrashPlan {
    operation: u64,
    position: CrashPosition,
}

impl CrashPlan {
    /// Crashes before the one-based `operation`th storage call.
    pub const fn before(operation: u64) -> Self {
        Self {
            operation,
            position: CrashPosition::Before,
        }
    }

    /// Crashes after the one-based `operation`th storage call.
    pub const fn after(operation: u64) -> Self {
        Self {
            operation,
            position: CrashPosition::After,
        }
    }

    /// The one-based operation ordinal selected by this plan.
    pub const fn operation(self) -> u64 {
        self.operation
    }

    /// Whether the crash is before or after that operation.
    pub const fn position(self) -> CrashPosition {
        self.position
    }
}

/// Why a crash-plan run did not produce a post-crash simulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CrashPlanError {
    /// Operation zero was selected, but operation ordinals are one-based.
    ZeroOperation,
    /// The deterministic operation closure finished before the selected
    /// operation ordinal was reached.
    OperationNotReached {
        /// The selected one-based operation.
        operation: u64,
        /// The number of storage calls actually made by the closure.
        operations_run: u64,
    },
    /// The operation count was reached but no capture existed. This indicates
    /// a malformed simulator state rather than a storage failure.
    CaptureMissing {
        /// The selected one-based operation.
        operation: u64,
    },
}

impl fmt::Display for CrashPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroOperation => f.write_str("crash plan operation zero is invalid"),
            Self::OperationNotReached {
                operation,
                operations_run,
            } => write!(
                f,
                "crash plan operation {operation} was not reached in {operations_run} operations"
            ),
            Self::CaptureMissing { operation } => {
                write!(f, "crash capture for operation {operation} is missing")
            }
        }
    }
}

impl Error for CrashPlanError {}

/// An owned, comparable view of one simulated file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimFsFileState {
    /// File bytes visible in the sampled view. For a durable file whose data
    /// flush is incomplete, accessors project these bytes through the current
    /// [`CrashMode`].
    pub bytes: Vec<u8>,
    /// Compare-and-publish generation using the same rules as `SimStorageFs`.
    pub generation: u64,
    /// Fence token associated with the generation.
    pub fence: FenceToken,
    /// Whether the file-data flush completed for this version of the bytes.
    pub data_durable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SimFsFileEntry {
    bytes: Arc<[u8]>,
    generation: u64,
    fence: FenceToken,
    data_durable: bool,
}

impl SimFsFileEntry {
    fn new(bytes: &[u8], generation: u64, fence: FenceToken, data_durable: bool) -> Self {
        Self {
            bytes: Arc::from(bytes),
            generation,
            fence,
            data_durable,
        }
    }

    fn to_public(&self) -> SimFsFileState {
        SimFsFileState {
            bytes: self.bytes.to_vec(),
            generation: self.generation,
            fence: self.fence,
            data_durable: self.data_durable,
        }
    }
}

#[derive(Debug, Clone)]
struct CrashEnumerationCapture {
    base_operation: u64,
    runs: Vec<CrashRun>,
}

/// One enumerated crash execution and its post-crash filesystem.
#[derive(Debug, Clone)]
pub struct CrashRun {
    plan: CrashPlan,
    fs: SimFs,
}

impl CrashRun {
    fn new(plan: CrashPlan, fs: SimFs) -> Self {
        Self { plan, fs }
    }

    /// The crash position used for this run.
    pub const fn plan(&self) -> CrashPlan {
        self.plan
    }

    /// The post-crash simulator.
    pub const fn fs(&self) -> &SimFs {
        &self.fs
    }

    /// Consumes the run and returns its post-crash simulator.
    pub fn into_fs(self) -> SimFs {
        self.fs
    }
}

/// A deterministic filesystem simulation with explicit volatile and durable
/// views. It uses only ordered maps and sets, so iteration and crash-point
/// enumeration are stable across platforms.
#[derive(Debug, Clone, Default)]
pub struct SimFs {
    volatile: BTreeMap<StoragePath, SimFsFileEntry>,
    durable: BTreeMap<StoragePath, SimFsFileEntry>,
    synced_dirs: BTreeSet<StoragePath>,
    faults: BTreeMap<SimStorageOperation, StorageFailure>,
    faults_after: BTreeMap<SimStorageOperation, (u64, StorageFailure)>,
    counts: SimStorageCounts,
    bytes_read: u64,
    bytes_written: u64,
    metadata_reads: Cell<u64>,
    operation_ordinal: u64,
    crash_mode: CrashMode,
    crash_plan: Option<CrashPlan>,
    crash_plan_base: u64,
    crash_capture: Option<Box<SimFs>>,
    crash_enumeration: Option<CrashEnumerationCapture>,
    next_create_fences: BTreeMap<StoragePath, u64>,
}

impl SimFs {
    /// Creates an empty simulator using [`CrashMode::DropUnsynced`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty simulator using `crash_mode` for unsynced data.
    pub fn with_crash_mode(crash_mode: CrashMode) -> Self {
        Self {
            crash_mode,
            ..Self::default()
        }
    }

    /// The active unsynced-data crash mode.
    pub const fn crash_mode(&self) -> CrashMode {
        self.crash_mode
    }

    /// Selects a crash plan for subsequent storage operations.
    ///
    /// The plan does not mutate this simulator when the point is reached.
    /// Instead it captures an independent post-crash clone, while the closure
    /// continues with normal results. This avoids using panics or partial
    /// operation replay as control flow. Retrieve the capture with
    /// [`Self::take_crash_capture`], or use [`Self::run_crash_plan`].
    pub fn set_crash_plan(&mut self, plan: CrashPlan) {
        self.crash_plan_base = self.operation_ordinal;
        self.crash_plan = Some(plan);
    }

    /// Clears any active crash plan without clearing an already-made capture.
    pub fn clear_crash_plan(&mut self) {
        self.crash_plan = None;
        self.crash_plan_base = 0;
    }

    /// The active crash plan, when one is installed.
    pub const fn crash_plan(&self) -> Option<CrashPlan> {
        self.crash_plan
    }

    /// Takes the independent post-crash simulator captured at the installed
    /// crash point, when that point has already been reached.
    pub fn take_crash_capture(&mut self) -> Option<SimFs> {
        self.crash_capture.take().map(|capture| *capture)
    }

    /// Installs a deterministic failure returned before one operation type is
    /// performed, matching `SimStorageFs` fault ordering.
    pub fn inject_failure(&mut self, operation: SimStorageOperation, failure: StorageFailure) {
        self.faults.insert(operation, failure);
    }

    /// Fails the selected operation once after `successful_calls` matching calls.
    pub fn inject_failure_after(
        &mut self,
        operation: SimStorageOperation,
        successful_calls: u64,
        failure: StorageFailure,
    ) {
        self.faults_after
            .insert(operation, (successful_calls, failure));
    }

    /// Clears one injected failure.
    pub fn clear_failure(&mut self, operation: SimStorageOperation) {
        self.faults.remove(&operation);
        self.faults_after.remove(&operation);
    }

    /// Counts calls that crossed the simulator boundary after injected pre-faults.
    pub fn counts(&self) -> SimStorageCounts {
        self.counts
    }

    /// Number of floor metadata reads, including reads that return `NotFound`.
    pub fn metadata_reads(&self) -> u64 {
        self.metadata_reads.get()
    }

    /// Total calls to the four `StorageFs` operations, including calls that
    /// were refused or stopped by an injected fault. Crash plans use this
    /// one-based ordinal.
    pub const fn operation_count(&self) -> u64 {
        self.operation_ordinal
    }

    /// Overrides the data-durable flag in the volatile view.
    ///
    /// This is explicit simulation control, not a storage operation and not a
    /// hidden flush. It returns false when the path is absent. Durability that
    /// has already been copied into the durable view by `sync_dir` is not
    /// revoked; to model a synced name with unsynced bytes, clear the flag
    /// before calling `sync_dir` for the parent.
    pub fn override_data_durable(&mut self, path: &StoragePath, data_durable: bool) -> bool {
        if let Some(file) = self.volatile.get_mut(path) {
            file.data_durable = data_durable;
            true
        } else {
            false
        }
    }

    /// The volatile file state, or absent when readers cannot see the path.
    pub fn volatile_file(&self, path: &StoragePath) -> Option<SimFsFileState> {
        self.volatile.get(path).map(SimFsFileEntry::to_public)
    }

    /// The durable file state projected through the active crash mode.
    ///
    /// For unsynced data this reports the bytes that would survive a crash:
    /// empty for [`CrashMode::DropUnsynced`] or the configured torn prefix.
    pub fn durable_file(&self, path: &StoragePath) -> Option<SimFsFileState> {
        self.durable
            .get(path)
            .map(|file| self.project_durable_file(file))
    }

    /// Bytes visible to readers now.
    pub fn volatile_bytes(&self, path: &StoragePath) -> Option<&[u8]> {
        self.volatile.get(path).map(|file| file.bytes.as_ref())
    }

    /// Bytes that would survive a crash under the active crash mode.
    pub fn durable_bytes(&self, path: &StoragePath) -> Option<Vec<u8>> {
        self.durable_file(path).map(|file| file.bytes)
    }

    /// Volatile generation and fence metadata.
    pub fn volatile_metadata(&self, path: &StoragePath) -> Option<(u64, FenceToken)> {
        self.volatile
            .get(path)
            .map(|file| (file.generation, file.fence))
    }

    /// Durable generation and fence metadata.
    pub fn durable_metadata(&self, path: &StoragePath) -> Option<(u64, FenceToken)> {
        self.durable
            .get(path)
            .map(|file| (file.generation, file.fence))
    }

    /// An owned snapshot of every file readers can see now.
    pub fn volatile_snapshot(&self) -> BTreeMap<StoragePath, SimFsFileState> {
        self.volatile
            .iter()
            .map(|(path, file)| (path.clone(), file.to_public()))
            .collect()
    }

    /// An owned snapshot of every directory entry and data version that would
    /// survive a crash under the active crash mode.
    pub fn durable_snapshot(&self) -> BTreeMap<StoragePath, SimFsFileState> {
        self.durable
            .iter()
            .map(|(path, file)| (path.clone(), self.project_durable_file(file)))
            .collect()
    }

    /// Whether `sync_dir` succeeded for this directory at least once.
    pub fn dir_was_synced(&self, path: &StoragePath) -> bool {
        self.synced_dirs.contains(path)
    }

    /// Crashes the simulator.
    ///
    /// The volatile view is replaced by the durable directory-entry view.
    /// Unsynced entries vanish because they are absent from the durable map.
    /// A durable entry with incomplete data is normalized to the bytes selected
    /// by the active [`CrashMode`], after which those surviving bytes are by
    /// definition durable in both views.
    pub fn crash(&mut self) {
        let crash_mode = self.crash_mode;
        for file in self.durable.values_mut() {
            if !file.data_durable {
                file.bytes = match crash_mode {
                    CrashMode::DropUnsynced => Arc::from(b"".as_slice()),
                    CrashMode::KeepTornPrefix(len) => {
                        if len < file.bytes.len() {
                            let prefix = file.bytes.get(..len).unwrap_or_default();
                            Arc::from(prefix)
                        } else {
                            Arc::clone(&file.bytes)
                        }
                    }
                };
                file.data_durable = true;
            }
        }
        self.volatile = self.durable.clone();
    }

    /// Runs `operations` against a clone of `seed` and returns the independent
    /// post-crash simulator captured at `plan`.
    ///
    /// The closure must be deterministic. It is allowed to use normal
    /// `expect`/`unwrap` assertions because the runner itself is not mutated by
    /// the crash capture; only the captured clone is crashed.
    pub fn run_crash_plan<F>(
        seed: &SimFs,
        plan: CrashPlan,
        mut operations: F,
    ) -> Result<SimFs, CrashPlanError>
    where
        F: FnMut(&mut SimFs),
    {
        if plan.operation() == 0 {
            return Err(CrashPlanError::ZeroOperation);
        }
        let mut runner = seed.clone_without_crash_recording();
        runner.set_crash_plan(plan);
        operations(&mut runner);
        let operations_run = runner
            .operation_count()
            .saturating_sub(runner.crash_plan_base);
        if operations_run < plan.operation() {
            return Err(CrashPlanError::OperationNotReached {
                operation: plan.operation(),
                operations_run,
            });
        }
        if let Some(captured) = runner.take_crash_capture() {
            Ok(captured)
        } else {
            Err(CrashPlanError::CaptureMissing {
                operation: plan.operation(),
            })
        }
    }

    /// Enumerates crashes before and after every storage operation performed
    /// by the deterministic `operations` closure.
    ///
    /// The result order is `before 1`, `after 1`, `before 2`, `after 2`, and so
    /// on. The closure is run once on a clean clone of `seed`, capturing an
    /// independent post-crash simulator before and after each storage operation.
    pub fn enumerate_crash_plans<F>(
        seed: &SimFs,
        mut operations: F,
    ) -> Result<Vec<CrashRun>, CrashPlanError>
    where
        F: FnMut(&mut SimFs),
    {
        let mut runner = seed.clone_without_crash_recording();
        runner.crash_enumeration = Some(CrashEnumerationCapture {
            base_operation: runner.operation_ordinal,
            runs: Vec::new(),
        });
        operations(&mut runner);
        let runs = runner
            .crash_enumeration
            .take()
            .map(|capture| capture.runs)
            .unwrap_or_default();
        Ok(runs)
    }

    /// Enumerates every crash point for `operations` using this simulator as
    /// the initial seed.
    pub fn enumerate_crashes<F>(&self, operations: F) -> Result<Vec<CrashRun>, CrashPlanError>
    where
        F: FnMut(&mut SimFs),
    {
        Self::enumerate_crash_plans(self, operations)
    }

    fn project_durable_file(&self, file: &SimFsFileEntry) -> SimFsFileState {
        let bytes = if file.data_durable {
            file.bytes.to_vec()
        } else {
            match self.crash_mode {
                CrashMode::DropUnsynced => Vec::new(),
                CrashMode::KeepTornPrefix(len) => {
                    let keep = file.bytes.len().min(len);
                    file.bytes.get(..keep).unwrap_or_default().to_vec()
                }
            }
        };
        SimFsFileState {
            bytes,
            generation: file.generation,
            fence: file.fence,
            data_durable: file.data_durable,
        }
    }

    fn clone_without_crash_recording(&self) -> Self {
        Self {
            volatile: self.volatile.clone(),
            durable: self.durable.clone(),
            synced_dirs: self.synced_dirs.clone(),
            faults: self.faults.clone(),
            faults_after: self.faults_after.clone(),
            counts: self.counts,
            bytes_read: self.bytes_read,
            bytes_written: self.bytes_written,
            metadata_reads: Cell::new(self.metadata_reads.get()),
            operation_ordinal: self.operation_ordinal,
            crash_mode: self.crash_mode,
            crash_plan: None,
            crash_plan_base: 0,
            crash_capture: None,
            crash_enumeration: None,
            next_create_fences: self.next_create_fences.clone(),
        }
    }

    fn capture_crash_if_planned(&mut self, operation: u64, position: CrashPosition) {
        if self.crash_capture.is_none() {
            if let Some(plan) = self.crash_plan {
                let relative_operation = operation.saturating_sub(self.crash_plan_base);
                if plan.operation() == relative_operation && plan.position() == position {
                    let mut captured = self.clone_without_crash_recording();
                    captured.crash();
                    self.crash_capture = Some(Box::new(captured));
                }
            }
        }
        if let Some(base_operation) = self
            .crash_enumeration
            .as_ref()
            .map(|capture| capture.base_operation)
        {
            let relative_operation = operation.saturating_sub(base_operation);
            let mut captured = self.clone_without_crash_recording();
            captured.crash();
            if let Some(capture) = self.crash_enumeration.as_mut() {
                capture.runs.push(CrashRun::new(
                    CrashPlan {
                        operation: relative_operation,
                        position,
                    },
                    captured,
                ));
            }
        }
    }

    fn begin_operation(&mut self) {
        let operation = self.operation_ordinal.saturating_add(1);
        self.capture_crash_if_planned(operation, CrashPosition::Before);
        self.operation_ordinal = operation;
    }

    fn end_operation(&mut self) {
        self.capture_crash_if_planned(self.operation_ordinal, CrashPosition::After);
    }

    fn fault(&mut self, operation: SimStorageOperation) -> Result<(), StorageFailure> {
        if let Some(failure) = self.faults.get(&operation) {
            return Err(*failure);
        }
        if let Some((remaining, failure)) = self.faults_after.get_mut(&operation) {
            if *remaining == 0 {
                let failure = *failure;
                self.faults_after.remove(&operation);
                return Err(failure);
            }
            *remaining = remaining.saturating_sub(1);
        }
        Ok(())
    }

    fn check_file_path(path: &StoragePath) -> Result<(), StorageFailure> {
        if path.is_root() {
            Err(StorageFailure::InvalidPath)
        } else {
            Ok(())
        }
    }

    fn increment(count: &mut u64) {
        *count = count.saturating_add(1);
    }

    fn fresh_create_fence(&mut self, path: &StoragePath) -> Result<FenceToken, StorageFailure> {
        let next = self.next_create_fences.get(path).copied().unwrap_or(0);
        let fence = FenceToken::new(next);
        let incremented = next
            .checked_add(1)
            .ok_or(StorageFailure::Backend(BackendError::new(
                BackendErrorKind::CapacityExceeded,
            )))?;
        self.next_create_fences.insert(path.clone(), incremented);
        Ok(fence)
    }

    fn read_at_impl(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.fault(SimStorageOperation::ReadAt)?;
        Self::increment(&mut self.counts.read_at);
        Self::check_file_path(path)?;
        let Some(file) = self.volatile.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if start > file.bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let available = file.bytes.len().saturating_sub(start);
        let count = available.min(buf.len());
        let end = start.checked_add(count).ok_or(StorageFailure::OutOfRange)?;
        let Some(source) = file.bytes.get(start..end) else {
            return Err(StorageFailure::OutOfRange);
        };
        let Some(destination) = buf.get_mut(..count) else {
            return Err(StorageFailure::Backend(BackendError::new(
                BackendErrorKind::ProtocolViolation,
            )));
        };
        destination.copy_from_slice(source);
        self.bytes_read = self
            .bytes_read
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        Ok(count)
    }

    fn stat_impl(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.fault(SimStorageOperation::Stat)?;
        Self::increment(&mut self.counts.stat);
        Self::check_file_path(path)?;
        let Some(file) = self.volatile.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        Ok(StorageObjectMetadata {
            generation: file.generation,
            fence: file.fence,
        })
    }

    fn create_exclusive_impl(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        self.fault(SimStorageOperation::CreateExclusive)?;
        Self::increment(&mut self.counts.create_exclusive);
        Self::check_file_path(path)?;
        if self.volatile.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        let fence = self.fresh_create_fence(path)?;
        self.volatile
            .insert(path.clone(), SimFsFileEntry::new(bytes, 0, fence, true));
        self.bytes_written = self
            .bytes_written
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    fn publish_impl(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.fault(SimStorageOperation::Publish)?;
        Self::increment(&mut self.counts.publish);
        Self::check_file_path(path)?;
        match mode {
            PublishMode::NoReplace => {
                if self.volatile.contains_key(path) {
                    return Err(StorageFailure::AlreadyExists);
                }
                let receipt = PublishReceipt {
                    generation: 0,
                    fence: self.fresh_create_fence(path)?,
                };
                self.volatile.insert(
                    path.clone(),
                    SimFsFileEntry::new(bytes, receipt.generation, receipt.fence, true),
                );
                self.bytes_written = self
                    .bytes_written
                    .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
                Ok(receipt)
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let Some(current) = self.volatile.get(path) else {
                    return Err(StorageFailure::NotFound);
                };
                if current.generation != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: current.generation,
                    });
                }
                if current.fence != fence {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: current.fence.get(),
                    });
                }
                let next_generation =
                    current
                        .generation
                        .checked_add(1)
                        .ok_or(StorageFailure::Backend(BackendError::new(
                            BackendErrorKind::CapacityExceeded,
                        )))?;
                let receipt = PublishReceipt {
                    generation: next_generation,
                    fence: self.fresh_create_fence(path)?,
                };
                self.volatile.insert(
                    path.clone(),
                    SimFsFileEntry::new(bytes, receipt.generation, receipt.fence, true),
                );
                self.bytes_written = self
                    .bytes_written
                    .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
                Ok(receipt)
            }
        }
    }

    fn sync_dir_impl(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.fault(SimStorageOperation::SyncDir)?;
        Self::increment(&mut self.counts.sync_dir);
        for (file_path, file) in &self.volatile {
            if file_path.parent() != *path {
                continue;
            }
            if let Some(existing) = self.durable.get_mut(file_path) {
                let same_version = existing.generation == file.generation
                    && existing.fence == file.fence
                    && (Arc::ptr_eq(&existing.bytes, &file.bytes)
                        || existing.bytes.as_ref() == file.bytes.as_ref());
                if same_version {
                    if !existing.data_durable && file.data_durable {
                        existing.data_durable = true;
                    }
                    continue;
                }
                *existing = file.clone();
            } else {
                self.durable.insert(file_path.clone(), file.clone());
            }
        }
        self.durable.retain(|file_path, _| {
            file_path.parent() != *path || self.volatile.contains_key(file_path)
        });
        self.synced_dirs.insert(path.clone());
        Ok(())
    }

    /// Total payload bytes returned by `read_at`.
    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Total payload bytes written by `create_exclusive` and `publish`.
    pub const fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn list_prefix_impl(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        self.fault(SimStorageOperation::ListPrefix)?;
        Self::increment(&mut self.counts.list_prefix);
        let mut out = Vec::new();
        for path in self.volatile.range(prefix..).map(|(path, _)| path) {
            if !path.starts_with(prefix) {
                break;
            }
            if out.len() >= max_entries {
                return Err(StorageFailure::BoundsExceeded);
            }
            out.push(path.clone());
        }
        Ok(Some(out))
    }

    fn unlink_expected_impl(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        self.fault(SimStorageOperation::Unlink)?;
        Self::increment(&mut self.counts.unlink);
        Self::check_file_path(path)?;
        let Some(current) = self.volatile.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        if current.generation != generation {
            return Err(StorageFailure::GenerationMismatch {
                expected: generation,
                actual: current.generation,
            });
        }
        if current.fence != fence {
            return Err(StorageFailure::FenceMismatch {
                expected: fence.get(),
                actual: current.fence.get(),
            });
        }
        self.volatile.remove(path);
        Ok(())
    }
}

impl SeamAdapter for SimFs {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl StorageFs for SimFs {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.begin_operation();
        let result = self.read_at_impl(path, offset, buf);
        self.end_operation();
        result
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.begin_operation();
        let result = self.stat_impl(path);
        self.end_operation();
        result
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.begin_operation();
        let result = self.create_exclusive_impl(path, bytes);
        self.end_operation();
        result
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.begin_operation();
        let result = self.publish_impl(path, bytes, mode);
        self.end_operation();
        result
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.begin_operation();
        let result = self.sync_dir_impl(path);
        self.end_operation();
        result
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        self.begin_operation();
        let result = self.list_prefix_impl(prefix, max_entries);
        self.end_operation();
        result
    }
}

impl PhysicalDisposalFs for SimFs {
    fn unlink_expected(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        self.begin_operation();
        let result = self.unlink_expected_impl(path, generation, fence);
        self.end_operation();
        result
    }
}

impl FloorStorageFs for SimFs {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.metadata_reads
            .set(self.metadata_reads.get().saturating_add(1));
        self.volatile_metadata(path).ok_or(StorageFailure::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_path(text: &str) -> StoragePath {
        StoragePath::parse(text.as_bytes()).expect("valid test path")
    }

    #[test]
    fn captured_enumeration_clones_clear_recording_buffers_and_share_bytes() {
        let dir = test_path("objects");
        let file = test_path("objects/shared");
        let mut seed = SimFs::new();
        seed.create_exclusive(&file, b"shared-payload")
            .expect("create");
        seed.sync_dir(&dir).expect("sync");

        let seed_ptr = Arc::as_ptr(&seed.durable.get(&file).expect("durable").bytes);

        let runs = SimFs::enumerate_crash_plans(&seed, |fs| {
            let mut buf = [0u8; 6];
            let _ = fs.read_at(&file, 0, &mut buf).expect("read");
            fs.sync_dir(&dir).expect("resync unchanged");
        })
        .expect("enumerate");

        assert_eq!(runs.len(), 4);
        for run in &runs {
            assert!(run.fs().crash_enumeration.is_none());
            assert!(run.fs().crash_plan.is_none());
            assert!(run.fs().crash_capture.is_none());
            let run_durable = run.fs().durable.get(&file).expect("durable in run");
            let run_volatile = run.fs().volatile.get(&file).expect("volatile in run");
            assert_eq!(Arc::as_ptr(&run_durable.bytes), seed_ptr);
            assert!(Arc::ptr_eq(&run_durable.bytes, &run_volatile.bytes));
        }
    }
}
