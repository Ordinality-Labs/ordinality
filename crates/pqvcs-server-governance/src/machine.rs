//! The sans-I/O core reducer.
//!
//! `Core` does not perform storage, signing or scheduling itself. It consumes
//! typed events, validates them against configured log bindings, and emits at
//! most a bounded batch of typed effects for an adapter to execute. Completion
//! events drive the state machine. This keeps every effect ordering decision
//! deterministic and replayable.

use std::collections::BTreeMap;

use pqvcs_server_error::error::{DomainError, RefusalReason, SignFailure, StorageFailure};
use pqvcs_server_foundation::config::{AuthorityEra, LogConfigBook, LogKind, ValidatedLogConfig};
use pqvcs_server_foundation::id::{hex_lower, Digest48, OperationId, RepoLogId, SignRequestId};
use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StoragePath};
use pqvcs_server_identity::encoding::canonical_bytes;
use pqvcs_server_identity::sign::{CheckpointStatement, LandReceipt, SignPurpose, VerifiedPackage};
use pqvcs_server_ops::scheduler::ScheduledTaskKind;
use pqvcs_server_ops::unpublished_work::{
    ObligationId, ObligationInput, ObligationKind, UnpublishedWorkError, WorkReservation,
};

/// A typed effect the adapter is asked to perform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Reserve the complete land budget durably before staging or scheduling.
    ReserveUnpublishedWork {
        /// Operation bound to the reservation.
        operation: OperationId,
        /// Exact admission charges, including all required headroom.
        input: ObligationInput,
    },
    /// Check that the operation's durable reservation is still active before signing.
    CheckUnpublishedWork {
        /// Operation bound to the reservation.
        operation: OperationId,
        /// Reservation to check with the ledger signing gate.
        id: ObligationId,
    },
    /// Random-access storage read.
    StorageRead {
        /// Operation that owns the effect.
        operation: OperationId,
        /// Bounded storage path.
        path: StoragePath,
        /// Byte offset.
        offset: u64,
        /// Maximum byte count.
        len: usize,
    },
    /// Create a new object without replacement.
    StorageCreate {
        /// Operation that owns the effect.
        operation: OperationId,
        /// Bounded storage path.
        path: StoragePath,
        /// Exact bytes to create.
        bytes: Vec<u8>,
    },
    /// Atomically publish an object under a precondition.
    StoragePublish {
        /// Operation that owns the effect.
        operation: OperationId,
        /// Bounded storage path.
        path: StoragePath,
        /// Exact bytes to publish.
        bytes: Vec<u8>,
        /// Publication precondition.
        mode: PublishMode,
    },
    /// Synchronize a storage directory.
    StorageSyncDir {
        /// Operation that owns the effect.
        operation: OperationId,
        /// Directory path, or root.
        path: StoragePath,
    },
    /// Schedule logical work.
    Schedule {
        /// Operation that owns the effect.
        operation: OperationId,
        /// Logical delay in milliseconds.
        delay_ms: u64,
        /// Scheduled task kind.
        kind: ScheduledTaskKind,
    },
    /// Sign one typed checkpoint.
    SignCheckpoint {
        /// Operation that owns the effect.
        operation: OperationId,
        /// Idempotency request ID.
        request_id: SignRequestId,
        /// Typed checkpoint statement.
        checkpoint: CheckpointStatement,
    },
    /// Sign one typed land receipt.
    SignLandReceipt {
        /// Operation that owns the effect.
        operation: OperationId,
        /// Idempotency request ID.
        request_id: SignRequestId,
        /// Typed land receipt.
        receipt: LandReceipt,
    },
}

/// A bounded batch of effects emitted by [`Core::step`].
///
/// Effects are append-only inside one reducer step and are added atomically:
/// if a batch would exceed capacity, none of that batch is added.
#[derive(Debug, Clone)]
pub struct BoundedEffects {
    capacity: usize,
    effects: Vec<Effect>,
}

impl BoundedEffects {
    /// Creates an empty batch with nonzero capacity.
    pub fn new(capacity: usize) -> Result<Self, DomainError> {
        if capacity == 0 {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(Self {
                capacity,
                effects: Vec::new(),
            })
        }
    }

    /// Capacity in effects.
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number currently queued.
    pub fn len(&self) -> usize {
        self.effects.len()
    }

    /// Whether no effects are queued.
    pub fn is_empty(&self) -> bool {
        self.effects.is_empty()
    }

    /// Borrow queued effects in emission order.
    pub fn as_slice(&self) -> &[Effect] {
        &self.effects
    }

    /// Takes all queued effects, leaving the batch empty with unchanged capacity.
    pub fn take(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.effects)
    }

    /// Appends one effect when capacity permits.
    pub fn push(&mut self, effect: Effect) -> Result<(), DomainError> {
        if self.effects.len() >= self.capacity {
            return Err(DomainError::refused(RefusalReason::BoundExceeded));
        }
        self.effects.push(effect);
        Ok(())
    }

    /// Appends a batch atomically. If it cannot fit, nothing is appended.
    pub fn push_all(&mut self, effects: Vec<Effect>) -> Result<(), DomainError> {
        let Some(total) = self.effects.len().checked_add(effects.len()) else {
            return Err(DomainError::refused(RefusalReason::BoundExceeded));
        };
        if total > self.capacity {
            return Err(DomainError::refused(RefusalReason::BoundExceeded));
        }
        self.effects.extend(effects);
        Ok(())
    }
}

/// Bounds for the core reducer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreLimits {
    max_entry_bytes: usize,
    max_terminal_operations: usize,
    operation_timeout_ms: u64,
}

impl CoreLimits {
    /// Constructs nonzero limits.
    pub fn new(
        max_entry_bytes: usize,
        max_terminal_operations: usize,
        operation_timeout_ms: u64,
    ) -> Result<Self, DomainError> {
        if max_entry_bytes == 0 || max_terminal_operations == 0 || operation_timeout_ms == 0 {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(Self {
                max_entry_bytes,
                max_terminal_operations,
                operation_timeout_ms,
            })
        }
    }

    /// Maximum stored entry bytes.
    pub const fn max_entry_bytes(self) -> usize {
        self.max_entry_bytes
    }

    /// Maximum remembered terminal operations.
    pub const fn max_terminal_operations(self) -> usize {
        self.max_terminal_operations
    }

    /// Logical timeout for one landing operation.
    pub const fn operation_timeout_ms(self) -> u64 {
        self.operation_timeout_ms
    }
}

/// Input that starts a land-entry workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandBegin {
    /// Caller-selected operation ID.
    pub operation: OperationId,
    /// Signing idempotency request ID.
    pub request_id: SignRequestId,
    /// Repository log to land into.
    pub repo_log_id: RepoLogId,
    /// Authority era, required so era selection cannot be ambiguous.
    pub authority_era: AuthorityEra,
    /// Entry index.
    pub entry_index: u64,
    /// Entry identifier.
    pub entry_id: Digest48,
    /// Hash of the envelope being landed.
    pub envelope_hash: Digest48,
    /// Entry bytes to store before signing and publication.
    pub entry_bytes: Vec<u8>,
    /// Complete worst-case land charges. The ID must equal request_id, generation
    /// must equal the operation number, and domain must match the configured log.
    pub unpublished_work: Box<ObligationInput>,
}

/// Adapter completion for the active effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectOutcome {
    /// The ledger completed its durable reserve before any land effects.
    UnpublishedWorkReserved(WorkReservation),
    /// The ledger signing gate confirmed this reservation is still active.
    UnpublishedWorkChecked(ObligationId),
    /// Reservation admission, durability or signing-gate validation failed.
    UnpublishedWorkFailed(UnpublishedWorkError),
    /// Exclusive create completed.
    StorageCreated,
    /// Land-receipt signing completed with a verified package.
    LandReceiptSigned(VerifiedPackage),
    /// Atomic publication completed.
    Published(PublishReceipt),
    /// Directory synchronization completed.
    DirSynced,
    /// The adapter found the required resource busy.
    Busy,
    /// The effect was cancelled.
    Cancelled,
    /// The effect timed out.
    Timeout,
    /// Storage failed.
    StorageFailed(StorageFailure),
    /// Signing failed.
    SignFailed(SignFailure),
}

/// Events accepted by the core reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreEvent {
    /// Add or exactly de-duplicate a pin-validated log configuration.
    ConfigureLog(ValidatedLogConfig),
    /// Begin the bounded store → sign → publish → sync land workflow.
    BeginLand(LandBegin),
    /// Report completion of the currently active effect.
    EffectCompleted {
        /// Operation the completion belongs to.
        operation: OperationId,
        /// Completion value.
        outcome: EffectOutcome,
    },
    /// Cancel an operation.
    Cancel {
        /// Operation to cancel.
        operation: OperationId,
    },
    /// Advance logical time to an explicit input timestamp.
    Tick {
        /// New logical time in milliseconds.
        now_ms: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalOutcome {
    Succeeded,
    Cancelled,
    TimedOut,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LandStage {
    Reserving,
    Storing,
    CheckingReservation,
    Signing,
    Publishing,
    Syncing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveOperation {
    id: OperationId,
    request_id: SignRequestId,
    receipt: LandReceipt,
    deadline_ms: u64,
    stage: LandStage,
    unpublished_work: ObligationInput,
    entry_bytes: Option<Vec<u8>>,
}

/// The sans-I/O core reducer.
///
/// The reducer deliberately admits one land operation at a time. That is a
/// conservative core invariant matching the one-in-flight root-signer rule;
/// parallelism belongs outside this interface milestone and must preserve the
/// same typed serialization at shared resources.
#[derive(Debug, Clone)]
pub struct Core {
    limits: CoreLimits,
    logs: LogConfigBook,
    logical_now_ms: u64,
    active: Option<ActiveOperation>,
    terminal: BTreeMap<OperationId, TerminalOutcome>,
}

impl Core {
    /// Creates an empty reducer.
    pub fn new(limits: CoreLimits) -> Self {
        Self {
            limits,
            logs: LogConfigBook::new(),
            logical_now_ms: 0,
            active: None,
            terminal: BTreeMap::new(),
        }
    }

    /// Configured log book.
    pub const fn logs(&self) -> &LogConfigBook {
        &self.logs
    }

    /// Current logical time. This is input state, never a wall-clock read.
    pub const fn logical_now_ms(&self) -> u64 {
        self.logical_now_ms
    }

    /// Currently active operation ID.
    pub fn active_operation(&self) -> Option<OperationId> {
        self.active.as_ref().map(|active| active.id)
    }

    /// Terminal outcome for an operation, when remembered.
    pub fn terminal_outcome(&self, operation: OperationId) -> Option<&'static str> {
        self.terminal.get(&operation).map(|outcome| match outcome {
            TerminalOutcome::Succeeded => "succeeded",
            TerminalOutcome::Cancelled => "cancelled",
            TerminalOutcome::TimedOut => "timed-out",
        })
    }

    /// Consumes one event and appends typed effects to `effects`.
    pub fn step(
        &mut self,
        event: CoreEvent,
        effects: &mut BoundedEffects,
    ) -> Result<(), DomainError> {
        match event {
            CoreEvent::ConfigureLog(config) => {
                self.logs.insert(config)?;
                Ok(())
            }
            CoreEvent::BeginLand(begin) => self.begin_land(begin, effects),
            CoreEvent::EffectCompleted { operation, outcome } => {
                self.effect_completed(operation, outcome, effects)
            }
            CoreEvent::Cancel { operation } => self.cancel(operation),
            CoreEvent::Tick { now_ms } => self.tick(now_ms),
        }
    }

    fn begin_land(
        &mut self,
        begin: LandBegin,
        effects: &mut BoundedEffects,
    ) -> Result<(), DomainError> {
        // The post-reservation staging batch must fit before durable work is accepted.
        if effects.capacity() < 2 {
            return Err(DomainError::refused(RefusalReason::BoundExceeded));
        }
        if self.active.is_some() {
            return Err(DomainError::Busy);
        }
        if self.terminal.contains_key(&begin.operation) {
            return Err(DomainError::refused(RefusalReason::DuplicateCompletion));
        }
        if self.terminal.len() >= self.limits.max_terminal_operations() {
            return Err(DomainError::refused(RefusalReason::BoundExceeded));
        }
        if begin.entry_bytes.len() > self.limits.max_entry_bytes() {
            return Err(DomainError::refused(RefusalReason::BoundExceeded));
        }
        let config = self
            .logs
            .get_by_repo_kind_era(begin.repo_log_id, LogKind::Repo, begin.authority_era)
            .ok_or(DomainError::refused(RefusalReason::UnknownLog))?;
        let entry_len = u64::try_from(begin.entry_bytes.len())
            .map_err(|_| DomainError::refused(RefusalReason::BoundExceeded))?;
        if begin.unpublished_work.id.as_bytes() != begin.request_id.as_bytes()
            || begin.unpublished_work.generation != begin.operation.get()
            || begin.unpublished_work.domain != config.authority_domain().to_array()
            || begin.unpublished_work.kind != ObligationKind::OrdinaryGroup
            || begin.unpublished_work.direct.journal_frames == 0
            || begin.unpublished_work.direct.event_bytes < entry_len
            || begin.unpublished_work.direct.history_bytes < entry_len
        {
            return Err(DomainError::refused(RefusalReason::MalformedInput));
        }
        let receipt = LandReceipt::new(
            begin.repo_log_id,
            config.log_id(),
            begin.entry_index,
            begin.entry_id,
            begin.envelope_hash,
            begin.authority_era,
        );
        let deadline_ms = self
            .logical_now_ms
            .checked_add(self.limits.operation_timeout_ms())
            .ok_or(DomainError::refused(RefusalReason::BoundExceeded))?;
        effects.push(Effect::ReserveUnpublishedWork {
            operation: begin.operation,
            input: *begin.unpublished_work.clone(),
        })?;
        self.active = Some(ActiveOperation {
            id: begin.operation,
            request_id: begin.request_id,
            receipt,
            deadline_ms,
            stage: LandStage::Reserving,
            unpublished_work: *begin.unpublished_work,
            entry_bytes: Some(begin.entry_bytes),
        });
        Ok(())
    }

    fn cancel(&mut self, operation: OperationId) -> Result<(), DomainError> {
        let matches_active = self
            .active
            .as_ref()
            .is_some_and(|active| active.id == operation);
        if matches_active {
            self.active = None;
            self.insert_terminal(operation, TerminalOutcome::Cancelled)?;
            return Ok(());
        }
        if self.terminal.contains_key(&operation) {
            return Ok(());
        }
        Err(DomainError::refused(RefusalReason::UnknownOperation))
    }

    fn tick(&mut self, now_ms: u64) -> Result<(), DomainError> {
        if now_ms < self.logical_now_ms {
            return Err(DomainError::refused(RefusalReason::SchedulerTimeRegression));
        }
        self.logical_now_ms = now_ms;
        let timed_out = self
            .active
            .as_ref()
            .is_some_and(|active| active.deadline_ms <= now_ms);
        if timed_out {
            if let Some(active) = self.active.take() {
                self.insert_terminal(active.id, TerminalOutcome::TimedOut)?;
            }
            return Err(DomainError::Timeout);
        }
        Ok(())
    }

    fn effect_completed(
        &mut self,
        operation: OperationId,
        outcome: EffectOutcome,
        effects: &mut BoundedEffects,
    ) -> Result<(), DomainError> {
        if let Some(terminal) = self.terminal.get(&operation) {
            return Err(match terminal {
                TerminalOutcome::Succeeded => {
                    DomainError::refused(RefusalReason::DuplicateCompletion)
                }
                TerminalOutcome::Cancelled => DomainError::Cancelled,
                TerminalOutcome::TimedOut => DomainError::Timeout,
            });
        }
        let Some(active) = self.active.as_ref() else {
            return Err(DomainError::refused(RefusalReason::UnknownOperation));
        };
        if active.id != operation {
            return Err(DomainError::Busy);
        }

        match outcome {
            EffectOutcome::UnpublishedWorkReserved(reservation) => {
                self.work_reserved(operation, reservation, effects)
            }
            EffectOutcome::UnpublishedWorkChecked(id) => self.work_checked(operation, id, effects),
            EffectOutcome::UnpublishedWorkFailed(error) => {
                self.active = None;
                Err(match error {
                    UnpublishedWorkError::Storage(failure) => DomainError::Storage(failure),
                    _ => DomainError::refused(RefusalReason::BoundExceeded),
                })
            }
            EffectOutcome::Busy => {
                self.active = None;
                Err(DomainError::Busy)
            }
            EffectOutcome::Cancelled => {
                self.active = None;
                self.insert_terminal(operation, TerminalOutcome::Cancelled)?;
                Err(DomainError::Cancelled)
            }
            EffectOutcome::Timeout => {
                self.active = None;
                self.insert_terminal(operation, TerminalOutcome::TimedOut)?;
                Err(DomainError::Timeout)
            }
            EffectOutcome::StorageFailed(failure) => {
                self.active = None;
                Err(DomainError::Storage(failure))
            }
            EffectOutcome::SignFailed(failure) => {
                self.active = None;
                Err(DomainError::Sign(failure))
            }
            EffectOutcome::StorageCreated => self.storage_created(operation, effects),
            EffectOutcome::LandReceiptSigned(package) => {
                self.land_receipt_signed(operation, package, effects)
            }
            EffectOutcome::Published(receipt) => self.published(operation, receipt, effects),
            EffectOutcome::DirSynced => self.dir_synced(operation),
        }
    }

    fn storage_created(
        &mut self,
        operation: OperationId,
        effects: &mut BoundedEffects,
    ) -> Result<(), DomainError> {
        let Some(active) = self.active.as_ref() else {
            return Err(DomainError::refused(RefusalReason::UnknownOperation));
        };
        if active.id != operation || active.stage != LandStage::Storing {
            return Err(DomainError::refused(RefusalReason::EffectOutcomeMismatch));
        }
        effects.push(Effect::CheckUnpublishedWork {
            operation,
            id: active.unpublished_work.id,
        })?;
        if let Some(active) = self.active.as_mut() {
            active.stage = LandStage::CheckingReservation;
        }
        Ok(())
    }

    fn work_reserved(
        &mut self,
        operation: OperationId,
        reservation: WorkReservation,
        effects: &mut BoundedEffects,
    ) -> Result<(), DomainError> {
        let active = self
            .active
            .as_ref()
            .ok_or(DomainError::refused(RefusalReason::UnknownOperation))?;
        let input = &active.unpublished_work;
        if active.id != operation
            || active.stage != LandStage::Reserving
            || reservation.id != input.id
            || reservation.kind != input.kind
            || reservation.lane != input.kind.lane()
            || reservation.direct != input.direct
            || reservation.headroom != input.headroom
        {
            return Err(DomainError::refused(RefusalReason::EffectOutcomeMismatch));
        }
        let bytes = active
            .entry_bytes
            .as_ref()
            .ok_or(DomainError::refused(RefusalReason::EffectOutcomeMismatch))?
            .clone();
        effects.push_all(vec![
            Effect::Schedule {
                operation,
                delay_ms: self.limits.operation_timeout_ms(),
                kind: ScheduledTaskKind::OperationTimeout,
            },
            Effect::StorageCreate {
                operation,
                path: entry_path(&active.receipt)?,
                bytes,
            },
        ])?;
        if let Some(active) = self.active.as_mut() {
            active.entry_bytes = None;
            active.stage = LandStage::Storing;
        }
        Ok(())
    }

    fn work_checked(
        &mut self,
        operation: OperationId,
        id: ObligationId,
        effects: &mut BoundedEffects,
    ) -> Result<(), DomainError> {
        let active = self
            .active
            .as_ref()
            .ok_or(DomainError::refused(RefusalReason::UnknownOperation))?;
        if active.id != operation
            || active.stage != LandStage::CheckingReservation
            || active.unpublished_work.id != id
        {
            return Err(DomainError::refused(RefusalReason::EffectOutcomeMismatch));
        }
        effects.push(Effect::SignLandReceipt {
            operation,
            request_id: active.request_id,
            receipt: active.receipt,
        })?;
        if let Some(active) = self.active.as_mut() {
            active.stage = LandStage::Signing;
        }
        Ok(())
    }

    fn land_receipt_signed(
        &mut self,
        operation: OperationId,
        package: VerifiedPackage,
        effects: &mut BoundedEffects,
    ) -> Result<(), DomainError> {
        let Some(active) = self.active.as_ref() else {
            return Err(DomainError::refused(RefusalReason::UnknownOperation));
        };
        if active.id != operation || active.stage != LandStage::Signing {
            return Err(DomainError::refused(RefusalReason::EffectOutcomeMismatch));
        }
        if package.request_id() != active.request_id
            || package.purpose() != SignPurpose::LandReceipt
            || package.digest48() != active.receipt.envelope_hash()
        {
            return Err(DomainError::refused(RefusalReason::InvalidSignaturePackage));
        }
        let package_bytes = land_package_bytes(&active.receipt, &package)?;
        effects.push(Effect::StoragePublish {
            operation,
            path: receipt_path(&active.receipt)?,
            bytes: package_bytes,
            mode: PublishMode::NoReplace,
        })?;
        if let Some(active) = self.active.as_mut() {
            active.stage = LandStage::Publishing;
        }
        Ok(())
    }

    fn published(
        &mut self,
        operation: OperationId,
        _receipt: PublishReceipt,
        effects: &mut BoundedEffects,
    ) -> Result<(), DomainError> {
        let Some(active) = self.active.as_ref() else {
            return Err(DomainError::refused(RefusalReason::UnknownOperation));
        };
        if active.id != operation || active.stage != LandStage::Publishing {
            return Err(DomainError::refused(RefusalReason::EffectOutcomeMismatch));
        }
        effects.push(Effect::StorageSyncDir {
            operation,
            path: receipt_dir(&active.receipt)?,
        })?;
        if let Some(active) = self.active.as_mut() {
            active.stage = LandStage::Syncing;
        }
        Ok(())
    }

    fn dir_synced(&mut self, operation: OperationId) -> Result<(), DomainError> {
        let Some(active) = self.active.as_ref() else {
            return Err(DomainError::refused(RefusalReason::UnknownOperation));
        };
        if active.id != operation || active.stage != LandStage::Syncing {
            return Err(DomainError::refused(RefusalReason::EffectOutcomeMismatch));
        }
        self.active = None;
        self.insert_terminal(operation, TerminalOutcome::Succeeded)?;
        Ok(())
    }

    fn insert_terminal(
        &mut self,
        operation: OperationId,
        outcome: TerminalOutcome,
    ) -> Result<(), DomainError> {
        if self.terminal.len() >= self.limits.max_terminal_operations()
            && !self.terminal.contains_key(&operation)
        {
            return Err(DomainError::refused(RefusalReason::BoundExceeded));
        }
        self.terminal.insert(operation, outcome);
        Ok(())
    }
}

fn entry_path(receipt: &LandReceipt) -> Result<StoragePath, DomainError> {
    let mut text = String::from("repo-logs/");
    text.push_str(&hex_lower(receipt.repo_log_id().as_bytes()));
    text.push_str("/entries/");
    text.push_str(&hex_lower(receipt.entry_id().as_bytes()));
    StoragePath::parse(text.as_bytes())
}

fn receipt_path(receipt: &LandReceipt) -> Result<StoragePath, DomainError> {
    let mut text = String::from("repo-logs/");
    text.push_str(&hex_lower(receipt.repo_log_id().as_bytes()));
    text.push_str("/receipts/");
    text.push_str(&hex_lower(receipt.entry_id().as_bytes()));
    StoragePath::parse(text.as_bytes())
}

fn receipt_dir(receipt: &LandReceipt) -> Result<StoragePath, DomainError> {
    let mut text = String::from("repo-logs/");
    text.push_str(&hex_lower(receipt.repo_log_id().as_bytes()));
    text.push_str("/receipts");
    StoragePath::parse(text.as_bytes())
}

fn land_package_bytes(
    receipt: &LandReceipt,
    package: &VerifiedPackage,
) -> Result<Vec<u8>, DomainError> {
    let receipt_bytes = receipt.canonical_bytes()?;
    let package_bytes = package.canonical_bytes()?;
    canonical_bytes(
        b"pqvcs-server-core/signed-land-receipt/v1",
        &[receipt_bytes.as_slice(), package_bytes.as_slice()],
    )
}
