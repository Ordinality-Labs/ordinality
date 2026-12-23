//! Deterministic simulator scheduler.

use pqvcs_server_error::error::DomainError;
use pqvcs_server_foundation::seams::{AdapterKind, SeamAdapter};
use pqvcs_server_ops::scheduler::{
    ScheduledTask, ScheduledTaskId, ScheduledTaskKind, Scheduler, SchedulerLimits, SchedulerSeed,
    SeededScheduler,
};

/// A named deterministic scheduler adapter. Behavior is exactly the pure
/// [`SeededScheduler`] state machine, wrapped so tests prove they are using a
/// simulator rather than a host timer.
#[derive(Debug, Clone)]
pub struct SimScheduler {
    inner: SeededScheduler,
}

impl SimScheduler {
    /// Creates a scheduler at logical time zero.
    pub fn new(seed: SchedulerSeed) -> Self {
        Self {
            inner: SeededScheduler::new(seed),
        }
    }

    /// Creates a scheduler with explicit bounded capacity.
    pub fn with_limits(seed: SchedulerSeed, limits: SchedulerLimits) -> Self {
        Self {
            inner: SeededScheduler::with_limits(seed, limits),
        }
    }

    /// Advances logical time by a delta.
    pub fn advance_by(&mut self, delta_ms: u64) -> Result<Vec<ScheduledTask>, DomainError> {
        self.inner.advance_by(delta_ms)
    }

    /// The earliest pending task.
    pub fn next_due(&self) -> Option<ScheduledTask> {
        self.inner.next_due()
    }
}

impl SeamAdapter for SimScheduler {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl Scheduler for SimScheduler {
    fn seed(&self) -> SchedulerSeed {
        self.inner.seed()
    }

    fn logical_now_ms(&self) -> u64 {
        self.inner.logical_now_ms()
    }

    fn schedule_after(
        &mut self,
        delay_ms: u64,
        kind: ScheduledTaskKind,
    ) -> Result<ScheduledTask, DomainError> {
        self.inner.schedule_after(delay_ms, kind)
    }

    fn cancel(&mut self, id: ScheduledTaskId) -> Result<(), DomainError> {
        self.inner.cancel(id)
    }

    fn advance_to(&mut self, now_ms: u64) -> Result<Vec<ScheduledTask>, DomainError> {
        self.inner.advance_to(now_ms)
    }

    fn max_pending_tasks(&self) -> usize {
        self.inner.max_pending_tasks()
    }

    fn len(&self) -> usize {
        self.inner.len()
    }

    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}
