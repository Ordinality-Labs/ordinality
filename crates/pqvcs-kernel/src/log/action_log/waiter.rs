#![allow(missing_debug_implementations)]
//! Per-waiter completion channels and single-leader handoff state for
//! [`super::ConcurrentActionLog`].

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};

use super::super::authorize::{PreverifiedIdentityEntry, VerifiedDelegation};
use super::super::ServerEnvelope;
use crate::crypto::Signature;
use crate::error::KernelError;
use crate::record::ActionRecord;

#[doc(hidden)]
pub(crate) struct VerifiedAppend {
    pub(super) payload: Vec<u8>,
    pub(super) signature: Signature,
    pub(super) entry_id: Vec<u8>,
    pub(super) sig_hash: Vec<u8>,
    pub(super) identity_position: u64,
    pub(super) delegated_action: Option<(ActionRecord, Arc<VerifiedDelegation>)>,
    pub(super) verified_delegation: Option<Arc<VerifiedDelegation>>,
    pub(super) identity_entry: Option<PreverifiedIdentityEntry>,
}

#[doc(hidden)]
pub(crate) type CompletedAppend = (Option<FollowerHandle>, Result<ServerEnvelope, KernelError>);

enum WaiterState {
    Waiting,
    PromoteToLeader,
    Completed(Result<ServerEnvelope, KernelError>),
    Poisoned,
}

#[doc(hidden)]
pub(crate) enum WaiterOutcome {
    PromoteToLeader,
    Completed(Result<ServerEnvelope, KernelError>),
    Poisoned,
}

#[doc(hidden)]
pub(crate) struct Waiter {
    state: Mutex<WaiterState>,
    cv: Condvar,
}

impl Waiter {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(WaiterState::Waiting),
            cv: Condvar::new(),
        }
    }

    pub(super) fn wait(&self) -> WaiterOutcome {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            match std::mem::replace(&mut *state, WaiterState::Waiting) {
                WaiterState::Waiting => {
                    state = match self.cv.wait(state) {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                }
                WaiterState::PromoteToLeader => return WaiterOutcome::PromoteToLeader,
                WaiterState::Completed(res) => return WaiterOutcome::Completed(res),
                WaiterState::Poisoned => return WaiterOutcome::Poisoned,
            }
        }
    }

    pub(super) fn promote(&self) {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if matches!(*state, WaiterState::Waiting) {
            *state = WaiterState::PromoteToLeader;
            self.cv.notify_one();
        }
    }

    pub(super) fn complete(&self, res: Result<ServerEnvelope, KernelError>) {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *state = WaiterState::Completed(res);
        self.cv.notify_one();
    }

    pub(super) fn poison(&self) {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if matches!(*state, WaiterState::Waiting | WaiterState::PromoteToLeader) {
            *state = WaiterState::Poisoned;
            self.cv.notify_one();
        }
    }
}

/// Owns a follower's completion handle while its entry is in-flight in a
/// leader's batch. If dropped without [`complete`](Self::complete) (for
/// example due to a panic or poisoned log lock), it poisons the follower's
/// waiter so the follower never hangs.
#[doc(hidden)]
pub(crate) struct FollowerHandle(Option<Arc<Waiter>>);

impl FollowerHandle {
    pub(super) fn new(waiter: Arc<Waiter>) -> Self {
        Self(Some(waiter))
    }

    pub(super) fn complete(mut self, res: Result<ServerEnvelope, KernelError>) {
        if let Some(waiter) = self.0.take() {
            waiter.complete(res);
        }
    }
}

impl Drop for FollowerHandle {
    fn drop(&mut self) {
        if let Some(waiter) = self.0.take() {
            waiter.poison();
        }
    }
}

enum ExclusiveState {
    Waiting,
    Granted,
    Poisoned,
}

#[doc(hidden)]
pub(crate) enum ExclusiveOutcome {
    Granted,
    Poisoned,
}

#[doc(hidden)]
pub struct ExclusiveWaiter {
    state: Mutex<ExclusiveState>,
    cv: Condvar,
}

impl ExclusiveWaiter {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(ExclusiveState::Waiting),
            cv: Condvar::new(),
        }
    }

    pub(super) fn wait(&self) -> ExclusiveOutcome {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            match std::mem::replace(&mut *state, ExclusiveState::Waiting) {
                ExclusiveState::Waiting => {
                    state = match self.cv.wait(state) {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                }
                ExclusiveState::Granted => return ExclusiveOutcome::Granted,
                ExclusiveState::Poisoned => return ExclusiveOutcome::Poisoned,
            }
        }
    }

    pub(super) fn grant(&self) {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if matches!(*state, ExclusiveState::Waiting) {
            *state = ExclusiveState::Granted;
            self.cv.notify_one();
        }
    }

    pub(super) fn poison(&self) {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if matches!(*state, ExclusiveState::Waiting | ExclusiveState::Granted) {
            *state = ExclusiveState::Poisoned;
            self.cv.notify_one();
        }
    }
}

#[doc(hidden)]
pub(crate) enum NextLeader {
    None,
    Batch(Arc<Waiter>),
    Exclusive(Arc<ExclusiveWaiter>),
}

#[doc(hidden)]
pub(crate) fn notify_next_leader(next: NextLeader) {
    match next {
        NextLeader::None => {}
        NextLeader::Batch(waiter) => waiter.promote(),
        NextLeader::Exclusive(waiter) => waiter.grant(),
    }
}

#[doc(hidden)]
pub struct PendingAppend {
    pub(super) waiter: Arc<Waiter>,
    pub(super) item: VerifiedAppend,
}

#[derive(Default)]
#[doc(hidden)]
pub struct QueueState {
    pub(super) leader_active: bool,
    pub(super) poisoned: bool,
    #[doc(hidden)]
    pub pending: VecDeque<PendingAppend>,
    #[doc(hidden)]
    pub exclusive_waiters: VecDeque<Arc<ExclusiveWaiter>>,
}

impl QueueState {
    pub(super) fn select_next_leader(&mut self, prefer_exclusive: bool) -> NextLeader {
        if prefer_exclusive {
            if let Some(ex) = self.exclusive_waiters.pop_front() {
                NextLeader::Exclusive(ex)
            } else if let Some(front) = self.pending.front() {
                NextLeader::Batch(Arc::clone(&front.waiter))
            } else {
                self.leader_active = false;
                NextLeader::None
            }
        } else if let Some(front) = self.pending.front() {
            NextLeader::Batch(Arc::clone(&front.waiter))
        } else if let Some(ex) = self.exclusive_waiters.pop_front() {
            NextLeader::Exclusive(ex)
        } else {
            self.leader_active = false;
            NextLeader::None
        }
    }
}

#[doc(hidden)]
pub(crate) struct LeaderGuard<'a> {
    queue: &'a Mutex<QueueState>,
    active: bool,
}

impl<'a> LeaderGuard<'a> {
    pub(super) fn new(queue: &'a Mutex<QueueState>) -> Self {
        Self {
            queue,
            active: true,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut q = match self.queue.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            q.leader_active = false;
            q.poisoned = true;
            let pending: Vec<_> = q.pending.drain(..).collect();
            let exclusive: Vec<_> = q.exclusive_waiters.drain(..).collect();
            drop(q);
            for entry in pending {
                entry.waiter.poison();
            }
            for ex in exclusive {
                ex.poison();
            }
        }
    }
}

enum DelegationFlightState {
    InFlight,
    Ready(Arc<VerifiedDelegation>),
    Failed,
}

/// Single-flight coordination handle for loading and verifying one stored
/// delegation off-lock.
pub(super) struct DelegationLoadFlight {
    state: Mutex<DelegationFlightState>,
    cv: Condvar,
}

impl DelegationLoadFlight {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(DelegationFlightState::InFlight),
            cv: Condvar::new(),
        }
    }

    /// Waits for the active loader to finish. Returns `Some(del)` on success
    /// or `None` if the loader failed or fell back so the waiter can retry
    /// with its own `KeyResolver` and `identity_position`.
    pub(super) fn wait(&self) -> Option<Arc<VerifiedDelegation>> {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            match &*state {
                DelegationFlightState::InFlight => {
                    state = match self.cv.wait(state) {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                }
                DelegationFlightState::Ready(del) => return Some(Arc::clone(del)),
                DelegationFlightState::Failed => return None,
            }
        }
    }

    pub(super) fn complete_ready(&self, del: Arc<VerifiedDelegation>) {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *state = DelegationFlightState::Ready(del);
        self.cv.notify_all();
    }

    pub(super) fn complete_failed(&self) {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if matches!(*state, DelegationFlightState::InFlight) {
            *state = DelegationFlightState::Failed;
            self.cv.notify_all();
        }
    }
}
