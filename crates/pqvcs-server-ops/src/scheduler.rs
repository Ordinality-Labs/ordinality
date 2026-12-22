//! Seeded logical scheduler.
//!
//! The scheduler is deterministic and explicitly logical: time advances only
//! when the caller advances it. Its seed controls tie ordering for tasks due
//! at the same millisecond, so equal seeds and equal event streams produce
//! equal schedules without reading a wall clock or using a hash map.

use std::collections::BTreeMap;

use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::seams::{AdapterKind, SeamAdapter};

/// Seed controlling deterministic tie ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SchedulerSeed(u64);

impl SchedulerSeed {
    /// Wraps a seed.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The seed value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Stable identifier assigned to one scheduled task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScheduledTaskId(u64);

impl ScheduledTaskId {
    /// The raw identifier.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Kinds of work the core can schedule. Payloads remain in the core operation
/// state, so the queue itself carries no closures or host resources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScheduledTaskKind {
    /// Deadline for the currently in-flight core operation.
    OperationTimeout,
    /// Deterministically delayed retry decided by policy, never a blind signer retry.
    Retry,
    /// Waiting for witness evidence.
    WitnessWait,
    /// Deferred housekeeping.
    Housekeeping,
}

/// A scheduled logical task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScheduledTask {
    id: ScheduledTaskId,
    kind: ScheduledTaskKind,
    due_ms: u64,
    sequence: u64,
}

impl ScheduledTask {
    /// Task identifier.
    pub const fn id(self) -> ScheduledTaskId {
        self.id
    }

    /// Task kind.
    pub const fn kind(self) -> ScheduledTaskKind {
        self.kind
    }

    /// Logical due time in milliseconds.
    pub const fn due_ms(self) -> u64 {
        self.due_ms
    }

    /// Deterministic insertion sequence.
    pub const fn sequence(self) -> u64 {
        self.sequence
    }
}

/// Default maximum number of pending logical tasks.
pub const DEFAULT_MAX_PENDING_TASKS: usize = 1024;

/// Bounded capacity of a logical scheduler.
///
/// Pending tasks are memory owned by the adapter, so an unbounded queue is not
/// an acceptable core interface. `advance_to` is correspondingly bounded: it
/// can return no more tasks than this capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SchedulerLimits {
    max_pending_tasks: usize,
}

impl SchedulerLimits {
    /// Constructs nonzero scheduler limits.
    pub fn new(max_pending_tasks: usize) -> Result<Self, DomainError> {
        if max_pending_tasks == 0 {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(Self { max_pending_tasks })
        }
    }

    /// Maximum pending tasks.
    pub const fn max_pending_tasks(self) -> usize {
        self.max_pending_tasks
    }
}

impl Default for SchedulerLimits {
    fn default() -> Self {
        Self {
            max_pending_tasks: DEFAULT_MAX_PENDING_TASKS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ScheduleKey {
    due_ms: u64,
    tie: u64,
    sequence: u64,
}

/// The scheduler interface used by core and adapters.
pub trait Scheduler {
    /// The deterministic seed.
    fn seed(&self) -> SchedulerSeed;

    /// Current logical time. This is never a wall-clock read.
    fn logical_now_ms(&self) -> u64;

    /// Schedules `kind` after `delay_ms`, returning its typed task.
    fn schedule_after(
        &mut self,
        delay_ms: u64,
        kind: ScheduledTaskKind,
    ) -> Result<ScheduledTask, DomainError>;

    /// Cancels a scheduled task. Unknown IDs are malformed input.
    fn cancel(&mut self, id: ScheduledTaskId) -> Result<(), DomainError>;

    /// Advances logical time to `now_ms` and returns every newly due task in
    /// deterministic seeded order.
    fn advance_to(&mut self, now_ms: u64) -> Result<Vec<ScheduledTask>, DomainError>;

    /// Maximum number of pending tasks admitted by this scheduler.
    fn max_pending_tasks(&self) -> usize;

    /// Number of pending tasks.
    fn len(&self) -> usize;

    /// Whether no tasks are pending.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Deterministic in-memory implementation of [`Scheduler`].
///
/// This is not an I/O adapter. It is pure core logic usable by tests, replay
/// and the dev-only simulation crate.
#[derive(Debug, Clone)]
pub struct SeededScheduler {
    seed: SchedulerSeed,
    limits: SchedulerLimits,
    now_ms: u64,
    next_sequence: u64,
    pending: BTreeMap<ScheduleKey, ScheduledTask>,
    by_id: BTreeMap<ScheduledTaskId, ScheduleKey>,
}

impl SeededScheduler {
    /// Creates a scheduler at logical time zero.
    pub fn new(seed: SchedulerSeed) -> Self {
        Self::with_limits(seed, SchedulerLimits::default())
    }

    /// Creates a scheduler at logical time zero with explicit bounded capacity.
    pub fn with_limits(seed: SchedulerSeed, limits: SchedulerLimits) -> Self {
        Self {
            seed,
            limits,
            now_ms: 0,
            next_sequence: 0,
            pending: BTreeMap::new(),
            by_id: BTreeMap::new(),
        }
    }

    /// Advances time by a delta rather than to an absolute logical instant.
    pub fn advance_by(&mut self, delta_ms: u64) -> Result<Vec<ScheduledTask>, DomainError> {
        let now = self
            .now_ms
            .checked_add(delta_ms)
            .ok_or(DomainError::refused(RefusalReason::BoundExceeded))?;
        self.advance_to(now)
    }

    /// The earliest pending task in due-time/seed order.
    pub fn next_due(&self) -> Option<ScheduledTask> {
        self.pending.values().next().copied()
    }

    fn tie_break(&self, sequence: u64) -> u64 {
        splitmix64(self.seed.get() ^ sequence)
    }
}

impl SeamAdapter for SeededScheduler {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Production;
}

impl Scheduler for SeededScheduler {
    fn seed(&self) -> SchedulerSeed {
        self.seed
    }

    fn logical_now_ms(&self) -> u64 {
        self.now_ms
    }

    fn schedule_after(
        &mut self,
        delay_ms: u64,
        kind: ScheduledTaskKind,
    ) -> Result<ScheduledTask, DomainError> {
        if self.pending.len() >= self.limits.max_pending_tasks() {
            return Err(DomainError::refused(RefusalReason::BoundExceeded));
        }
        let due_ms = self
            .now_ms
            .checked_add(delay_ms)
            .ok_or(DomainError::refused(RefusalReason::BoundExceeded))?;
        let sequence = self.next_sequence;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(DomainError::refused(RefusalReason::BoundExceeded))?;
        let id = ScheduledTaskId(sequence);
        let task = ScheduledTask {
            id,
            kind,
            due_ms,
            sequence,
        };
        let key = ScheduleKey {
            due_ms,
            tie: self.tie_break(sequence),
            sequence,
        };
        self.pending.insert(key, task);
        self.by_id.insert(id, key);
        Ok(task)
    }

    fn cancel(&mut self, id: ScheduledTaskId) -> Result<(), DomainError> {
        let Some(key) = self.by_id.remove(&id) else {
            return Err(DomainError::refused(RefusalReason::MalformedInput));
        };
        self.pending.remove(&key);
        Ok(())
    }

    fn advance_to(&mut self, now_ms: u64) -> Result<Vec<ScheduledTask>, DomainError> {
        if now_ms < self.now_ms {
            return Err(DomainError::refused(RefusalReason::SchedulerTimeRegression));
        }
        self.now_ms = now_ms;
        let cutoff = self.pending.keys().find(|key| key.due_ms > now_ms).copied();
        let due_entries = if let Some(cutoff) = cutoff {
            let future = self.pending.split_off(&cutoff);
            std::mem::replace(&mut self.pending, future)
        } else {
            std::mem::take(&mut self.pending)
        };
        let mut due = Vec::new();
        for (_key, task) in due_entries {
            self.by_id.remove(&task.id());
            due.push(task);
        }
        Ok(due)
    }

    fn max_pending_tasks(&self) -> usize {
        self.limits.max_pending_tasks()
    }

    fn len(&self) -> usize {
        self.pending.len()
    }
}

/// Deterministic SplitMix64 mixing function used for seeded tie-breaking and simulation helpers.
pub const fn splitmix64(input: u64) -> u64 {
    let mut z = input.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_seeds_reproduce_tie_order() {
        let mut a = SeededScheduler::new(SchedulerSeed::new(7));
        let mut b = SeededScheduler::new(SchedulerSeed::new(7));
        for _ in 0..8 {
            a.schedule_after(5, ScheduledTaskKind::Housekeeping)
                .unwrap();
            b.schedule_after(5, ScheduledTaskKind::Housekeeping)
                .unwrap();
        }
        assert_eq!(a.advance_to(5).unwrap(), b.advance_to(5).unwrap());
    }

    #[test]
    fn regression_is_refused() {
        let mut scheduler = SeededScheduler::new(SchedulerSeed::new(1));
        scheduler.advance_to(10).unwrap();
        assert_eq!(
            scheduler.advance_to(9).unwrap_err(),
            DomainError::refused(RefusalReason::SchedulerTimeRegression)
        );
    }

    #[test]
    fn capacity_refusal_is_before_mutation() {
        assert!(SchedulerLimits::new(0).is_err());
        let mut scheduler =
            SeededScheduler::with_limits(SchedulerSeed::new(3), SchedulerLimits::new(1).unwrap());
        assert_eq!(scheduler.max_pending_tasks(), 1);
        scheduler
            .schedule_after(1, ScheduledTaskKind::Retry)
            .unwrap();
        assert_eq!(
            scheduler
                .schedule_after(1, ScheduledTaskKind::Housekeeping)
                .unwrap_err(),
            DomainError::refused(RefusalReason::BoundExceeded)
        );
        assert_eq!(scheduler.len(), 1);
    }
}
