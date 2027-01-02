//! Public crash-plan and snapshot types for [`super::SimFs`].

use std::error::Error;
use std::fmt;

use pqvcs_server_foundation::storage::FenceToken;

use super::SimFs;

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
    /// Constructs a crash plan for an internal operation ordinal and position.
    pub(super) const fn new(operation: u64, position: CrashPosition) -> Self {
        Self {
            operation,
            position,
        }
    }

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

/// One enumerated crash execution and its post-crash filesystem.
#[derive(Debug, Clone)]
pub struct CrashRun {
    plan: CrashPlan,
    fs: SimFs,
    before_positions: u64,
    after_positions: u64,
}

impl CrashRun {
    pub(super) fn new(plan: CrashPlan, fs: SimFs) -> Self {
        let (before_positions, after_positions) = match plan.position() {
            CrashPosition::Before => (1, 0),
            CrashPosition::After => (0, 1),
        };
        Self {
            plan,
            fs,
            before_positions,
            after_positions,
        }
    }

    pub(super) fn record_duplicate_position(&mut self, position: CrashPosition) {
        match position {
            CrashPosition::Before => {
                self.before_positions = self.before_positions.saturating_add(1);
            }
            CrashPosition::After => {
                self.after_positions = self.after_positions.saturating_add(1);
            }
        }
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

    /// Number of raw `Before` crash positions represented by this run.
    pub const fn before_positions(&self) -> u64 {
        self.before_positions
    }

    /// Number of raw `After` crash positions represented by this run.
    pub const fn after_positions(&self) -> u64 {
        self.after_positions
    }

    /// Total raw crash positions represented by this run.
    pub const fn represented_positions(&self) -> u64 {
        self.before_positions.saturating_add(self.after_positions)
    }
}
