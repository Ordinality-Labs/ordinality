//! Seeded, cooperative simulation helpers for store tests.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::sync::Mutex;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;

/// SplitMix64 with rejection sampling for bounded draws.
#[derive(Debug)]
pub struct SimRng {
    seed: u64,
    state: u64,
}

impl SimRng {
    pub const fn new(seed: u64) -> Self {
        Self { seed, state: seed }
    }

    pub const fn seed(&self) -> u64 {
        self.seed
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    fn below(&mut self, upper: u64) -> u64 {
        assert!(upper > 0, "empty random range");
        let threshold = upper.wrapping_neg() % upper;
        loop {
            let value = self.next_u64();
            if value >= threshold {
                return value % upper;
            }
        }
    }

    pub fn gen_range(&mut self, upper: usize) -> usize {
        usize::try_from(self.below(u64::try_from(upper).unwrap())).unwrap()
    }

    pub fn gen_bool_ratio(&mut self, num: u32, den: u32) -> bool {
        assert!(num <= den, "invalid probability");
        self.below(u64::from(den)) < u64::from(num)
    }

    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            slice.swap(i, self.gen_range(i + 1));
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SimConfig {
    pub seed: u64,
    pub max_steps: usize,
}

impl SimConfig {
    pub const fn new(seed: u64, max_steps: usize) -> Self {
        Self { seed, max_steps }
    }

    /// A decimal `ORD_SIM_SEED` overrides the default; invalid values fail loudly.
    pub fn from_env_or(default_seed: u64, max_steps: usize) -> Self {
        let seed = std::env::var_os("ORD_SIM_SEED").map_or(default_seed, |value| {
            value
                .to_str()
                .and_then(|value| value.parse().ok())
                .expect("ORD_SIM_SEED must be a decimal u64")
        });
        Self::new(seed, max_steps)
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct TraceEvent {
    pub step: usize,
    pub actor: usize,
    pub op: String,
    pub outcome: String,
}

/// Retains the first `limit` events and counts any omitted suffix.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct SimTrace {
    limit: usize,
    events: Vec<TraceEvent>,
    omitted: usize,
}

impl SimTrace {
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            events: Vec::new(),
            omitted: 0,
        }
    }

    pub fn record(&mut self, event: TraceEvent) {
        if self.events.len() < self.limit {
            self.events.push(event);
        } else {
            self.omitted += 1;
        }
    }

    pub fn events(&self) -> &[TraceEvent] {
        &self.events
    }

    pub fn format_for_failure(&self, seed: u64) -> String {
        let mut output = format!("Replay with ORD_SIM_SEED={seed}");
        for event in &self.events {
            write!(
                output,
                "\nstep {} actor {} {}: {}",
                event.step, event.actor, event.op, event.outcome
            )
            .unwrap();
        }
        if self.omitted != 0 {
            write!(output, "\n{} further events omitted", self.omitted).unwrap();
        }
        output
    }
}

/// Drives one logical actor at a time. Callers provide ready actors in a stable
/// order (with no duplicates) and make each operation a bounded step.
pub struct SimScheduler {
    rng: SimRng,
    trace: SimTrace,
}

impl SimScheduler {
    pub const fn new(config: SimConfig) -> Self {
        Self {
            rng: SimRng::new(config.seed),
            trace: SimTrace::new(config.max_steps),
        }
    }

    /// Selects and executes one step, or returns `Ok(None)` when none are ready.
    /// Exceeding the budget with work still ready is an error, not completion.
    pub fn step(
        &mut self,
        ready: &[usize],
        run: impl FnOnce(usize) -> (&'static str, String),
    ) -> Result<Option<usize>, String> {
        if ready.is_empty() {
            return Ok(None);
        }
        let step = self.trace.events.len();
        if step == self.trace.limit {
            return Err(format!(
                "simulation exceeded {} steps\n{}",
                self.trace.limit,
                self.trace.format_for_failure(self.rng.seed())
            ));
        }
        let actor = ready[self.rng.gen_range(ready.len())];
        let (op, outcome) = run(actor);
        self.trace.record(TraceEvent {
            step,
            actor,
            op: op.into(),
            outcome,
        });
        Ok(Some(actor))
    }

    pub const fn trace(&self) -> &SimTrace {
        &self.trace
    }
}

/// Store dispatch points and explicit staging/sync boundaries for test drivers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FaultPoint {
    Put,
    PutBatch,
    Get,
    Contains,
    StageWrite,
    Sync,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    IoError(io::ErrorKind),
    /// A modeled abort. Drivers may abandon staged work; no process is killed.
    CrashAbort,
}

/// Scripted faults take precedence over probabilistic faults on the same call.
#[derive(Default, Debug)]
pub struct FaultPlan {
    calls: BTreeMap<FaultPoint, usize>,
    scripted: BTreeMap<(FaultPoint, usize), FaultKind>,
    seeded: Option<(SimRng, u32, u32)>,
    injected: usize,
}

impl FaultPlan {
    pub fn seeded(seed: u64, rate_num: u32, rate_den: u32) -> Self {
        assert!(rate_den > 0 && rate_num <= rate_den, "invalid fault rate");
        Self {
            seeded: Some((SimRng::new(seed), rate_num, rate_den)),
            ..Self::default()
        }
    }

    /// Call indices start at one and are counted independently for each point.
    pub fn fail_on_call(&mut self, point: FaultPoint, call_index: usize, kind: FaultKind) {
        assert!(call_index > 0, "fault call indices start at one");
        self.scripted.insert((point, call_index), kind);
    }

    pub fn next_fault(&mut self, point: FaultPoint) -> Option<FaultKind> {
        let call = self.calls.entry(point).or_default();
        *call += 1;
        let fault = self.scripted.remove(&(point, *call)).or_else(|| {
            let (rng, num, den) = self.seeded.as_mut()?;
            rng.gen_bool_ratio(*num, *den)
                .then_some(FaultKind::IoError(io::ErrorKind::PermissionDenied))
        });
        self.injected += usize::from(fault.is_some());
        fault
    }

    pub const fn injected_count(&self) -> usize {
        self.injected
    }
}

/// Injects faults before forwarding operations. Faults are selected in call
/// order; schedule calls cooperatively for reproducibility. Store traces record
/// dispatch (actor 0), not inner completion; use the scheduler for actor results.
/// Write scopes are not exposed so a batch cannot bypass the wrapper.
pub struct FaultInjectingStore<S> {
    inner: S,
    state: Mutex<(FaultPlan, SimTrace)>,
}

impl<S> FaultInjectingStore<S> {
    pub const fn new(inner: S, plan: FaultPlan, trace_limit: usize) -> Self {
        Self {
            inner,
            state: Mutex::new((plan, SimTrace::new(trace_limit))),
        }
    }

    pub const fn inner(&self) -> &S {
        &self.inner
    }

    pub fn trace(&self) -> SimTrace {
        self.state.lock().unwrap().1.clone()
    }

    pub fn injected_count(&self) -> usize {
        self.state.lock().unwrap().0.injected_count()
    }

    fn dispatch(&self, point: FaultPoint, op: &str) -> Result<(), KernelError> {
        let (plan, trace) = &mut *self.state.lock().unwrap();
        let fault = plan.next_fault(point);
        trace.record(TraceEvent {
            step: trace.events.len() + trace.omitted,
            actor: 0,
            op: op.into(),
            outcome: fault.map_or_else(|| "forwarded".into(), |kind| format!("{kind:?}")),
        });
        match fault {
            None => Ok(()),
            Some(FaultKind::IoError(kind)) => {
                Err(io::Error::new(kind, "simulated I/O fault").into())
            }
            Some(FaultKind::CrashAbort) => {
                Err(io::Error::new(io::ErrorKind::Interrupted, "simulated crash abort").into())
            }
        }
    }
}

impl<S: ObjectStore> ObjectStore for FaultInjectingStore<S> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.dispatch(FaultPoint::Put, "put")?;
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.dispatch(FaultPoint::Get, "get")?;
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.dispatch(FaultPoint::Contains, "contains")?;
        self.inner.contains(id)
    }

    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        self.dispatch(FaultPoint::PutBatch, "put_batch")?;
        self.inner.put_batch(encoded)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        self.dispatch(FaultPoint::PutBatch, "put_prepared_batch")?;
        self.inner.put_prepared_batch(objects)
    }

    fn put_prepared_batch_reclaim(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<(Vec<ObjectId>, Vec<Vec<u8>>), KernelError> {
        self.dispatch(FaultPoint::PutBatch, "put_prepared_batch_reclaim")?;
        self.inner.put_prepared_batch_reclaim(objects)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.dispatch(FaultPoint::Get, "get_batch")?;
        self.inner.get_batch(ids)
    }
}

#[cfg(test)]
mod tests;
