//! Deterministic clock, entropy, transport and bundled seam adapters.
//!
//! The seeded entropy stream is non-cryptographic and never a production fallback.
//! The transport records accepted messages and exposes explicit delivery inputs.

use std::collections::BTreeMap;

use pqvcs_server_core::{
    AdapterKind, BackendError, BackendErrorKind, Clock, ClockError, CompositeRootSecret,
    DomainError, Entropy, EntropyError, OutboundMessage, Remaining, SchedulerSeed, SeamAdapter,
    Seams, SignerSeams, Ticket, TimeIntervalMs, Transport, TransportCompletion, TransportError,
    TypedRootKey, COMPOSITE_ROOT_SECRET_LEN,
};

use crate::scheduler::SimScheduler;
use crate::signing::{SimLogSigner, SimRootSignerV2};
use crate::simfs::SimFs;

fn splitmix64(input: u64) -> u64 {
    let mut z = input.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn derive_seed(seed: u64, domain: u64) -> u64 {
    splitmix64(seed ^ domain)
}

fn fill_deterministic(seed: u64, dst: &mut [u8]) -> u64 {
    let mut state = seed;
    for chunk in dst.chunks_mut(8) {
        state = splitmix64(state);
        for (source, target) in state.to_be_bytes().iter().zip(chunk.iter_mut()) {
            *target = *source;
        }
    }
    state
}

fn capacity_backend_error() -> BackendError {
    BackendError::new(BackendErrorKind::CapacityExceeded)
}

/// Seeded monotonic logical clock double. It never reads host wall time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimClock {
    seed: u64,
    next_index: u64,
    last_end_ms: Option<u64>,
    fault: Option<ClockError>,
    regression_pending: bool,
}

impl SimClock {
    /// Creates a deterministic clock parameterized by `seed`.
    pub const fn new(seed: u64) -> Self {
        Self {
            seed,
            next_index: 0,
            last_end_ms: None,
            fault: None,
            regression_pending: false,
        }
    }

    /// Installs a persistent clock failure. It is returned before state changes.
    pub fn inject_failure(&mut self, error: ClockError) {
        self.fault = Some(error);
    }

    /// Clears a persistent injected clock failure.
    pub fn clear_failure(&mut self) {
        self.fault = None;
    }

    /// Makes the next observation non-advancing; it is consumed and refused
    /// without changing accepted clock state.
    pub fn inject_regression(&mut self) {
        self.regression_pending = true;
    }

    fn capacity_error() -> ClockError {
        ClockError::Backend(capacity_backend_error())
    }
}

impl SeamAdapter for SimClock {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl Clock for SimClock {
    fn observe(&mut self) -> Result<TimeIntervalMs, ClockError> {
        if let Some(error) = self.fault {
            return Err(error);
        }
        let width = (splitmix64(self.seed ^ self.next_index) & 0x3f).saturating_add(1);
        let mut start = match self.last_end_ms {
            None => splitmix64(self.seed ^ 0x434c_4f43_4b00_0001) & 0xffff,
            Some(end) => end.checked_add(1).ok_or_else(Self::capacity_error)?,
        };
        let mut end = start.checked_add(width).ok_or_else(Self::capacity_error)?;
        if self.regression_pending {
            self.regression_pending = false;
            if let Some(last_end) = self.last_end_ms {
                start = last_end;
                end = last_end;
            }
        }
        if self.last_end_ms.is_some_and(|last_end| start <= last_end) {
            return Err(ClockError::Regression);
        }
        let interval = TimeIntervalMs::new(start, end).map_err(|_| {
            ClockError::Backend(BackendError::new(BackendErrorKind::ProtocolViolation))
        })?;
        self.last_end_ms = Some(end);
        self.next_index = self.next_index.wrapping_add(1);
        Ok(interval)
    }
}

/// Seeded deterministic entropy double. Output is explicitly non-cryptographic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimEntropy {
    state: u64,
    fault: Option<EntropyError>,
}

impl SimEntropy {
    /// Creates a deterministic splitmix64 stream from `seed`.
    pub const fn new(seed: u64) -> Self {
        Self {
            state: seed,
            fault: None,
        }
    }

    /// Installs a persistent entropy failure returned before bytes are changed.
    pub fn inject_failure(&mut self, error: EntropyError) {
        self.fault = Some(error);
    }

    /// Clears a persistent injected entropy failure.
    pub fn clear_failure(&mut self) {
        self.fault = None;
    }
}

impl SeamAdapter for SimEntropy {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl Entropy for SimEntropy {
    fn fill(&mut self, dst: &mut [u8]) -> Result<(), EntropyError> {
        if let Some(error) = self.fault {
            return Err(error);
        }
        self.state = fill_deterministic(self.state, dst);
        Ok(())
    }
}

/// One accepted transport message in dispatch order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SimTransportRecord {
    ticket: Ticket,
    message: OutboundMessage,
}

impl SimTransportRecord {
    /// Correlation ticket returned by dispatch.
    pub const fn ticket(&self) -> Ticket {
        self.ticket
    }

    /// Opaque message accepted by the transport.
    pub const fn message(&self) -> &OutboundMessage {
        &self.message
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct DeliveryKey {
    order: u64,
    sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingDelivery {
    ticket: Ticket,
}

/// Recording transport double with seed-ordered deterministic deliveries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimTransport {
    seed: u64,
    next_sequence: u64,
    dispatch_log: Vec<SimTransportRecord>,
    pending: BTreeMap<DeliveryKey, PendingDelivery>,
    fault: Option<TransportError>,
}

impl SimTransport {
    /// Creates an empty deterministic transport parameterized by `seed`.
    pub const fn new(seed: u64) -> Self {
        Self {
            seed,
            next_sequence: 0,
            dispatch_log: Vec::new(),
            pending: BTreeMap::new(),
            fault: None,
        }
    }

    /// Installs a persistent dispatch failure returned before state changes.
    pub fn inject_failure(&mut self, error: TransportError) {
        self.fault = Some(error);
    }

    /// Clears a persistent injected transport failure.
    pub fn clear_failure(&mut self) {
        self.fault = None;
    }

    /// Accepted messages in exact dispatch order.
    pub fn dispatch_log(&self) -> &[SimTransportRecord] {
        &self.dispatch_log
    }

    /// Number of accepted messages whose deterministic delivery input is pending.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Removes and returns the next deterministic delivery input.
    pub fn next_delivery(&mut self) -> Option<TransportCompletion> {
        self.next_delivery_where(|_| true)
    }

    /// Removes and returns the next deterministic delivery whose ticket `ready` accepts.
    pub fn next_delivery_where(
        &mut self,
        ready: impl Fn(Ticket) -> bool,
    ) -> Option<TransportCompletion> {
        let key = self
            .pending
            .iter()
            .find(|(_, pending)| ready(pending.ticket))
            .map(|(key, _)| *key)?;
        let pending = self.pending.remove(&key)?;
        Some(TransportCompletion::delivered(pending.ticket))
    }
}

impl SeamAdapter for SimTransport {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl Transport for SimTransport {
    fn dispatch(&mut self, message: OutboundMessage) -> Result<Ticket, TransportError> {
        if let Some(error) = self.fault {
            return Err(error);
        }
        let sequence = self.next_sequence;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| TransportError::Backend(capacity_backend_error()))?;
        let ticket = Ticket::new(splitmix64(self.seed ^ sequence));
        let key = DeliveryKey {
            order: splitmix64(self.seed ^ sequence ^ 0x4445_4c49_5645_5200),
            sequence,
        };
        self.dispatch_log
            .push(SimTransportRecord { ticket, message });
        self.pending.insert(key, PendingDelivery { ticket });
        Ok(ticket)
    }
}

/// Signer bundle used by [`SimSeams`].
pub type SimSignerSeams = SignerSeams<SimRootSignerV2, SimLogSigner>;

/// Core seam bundle type used by [`SimSeams`].
pub type SimCoreSeams = Seams<SimClock, SimEntropy, SimTransport, SimScheduler, SimSignerSeams>;

/// Fully wired deterministic simulation seams plus the crash-aware filesystem.
#[derive(Debug)]
pub struct SimSeams {
    seams: SimCoreSeams,
    fs: SimFs,
}

impl SimSeams {
    /// Wires all simulation doubles from independent deterministic derivatives
    /// of `seed`. Signer bytes are test artifacts, not cryptographic key material.
    pub fn from_seed(seed: u64) -> Result<Self, DomainError> {
        let clock = SimClock::new(derive_seed(seed, 0x434c_4f43_4b53_4545));
        let entropy = SimEntropy::new(derive_seed(seed, 0x454e_5452_4f50_5900));
        let transport = SimTransport::new(derive_seed(seed, 0x5452_414e_5350_4f52));
        let scheduler =
            SimScheduler::new(SchedulerSeed::new(derive_seed(seed, 0x5343_4845_4455_4c45)));

        let mut secret_bytes = [0u8; COMPOSITE_ROOT_SECRET_LEN];
        fill_deterministic(derive_seed(seed, 0x524f_4f54_4b45_5900), &mut secret_bytes);
        let secret = CompositeRootSecret::from_slice(&secret_bytes)?;
        let root = SimRootSignerV2::new(
            TypedRootKey::Composite(secret),
            b"sim-seams-root",
            Remaining::Unlimited,
        )?;
        let log = SimLogSigner::new(b"sim-seams-log", Remaining::Unlimited)?;
        let signers = SimSignerSeams::new(root, log);
        Ok(Self {
            seams: SimCoreSeams::new(clock, entropy, transport, scheduler, signers),
            fs: SimFs::new(),
        })
    }

    /// Borrows the core seam bundle.
    pub const fn seams(&self) -> &SimCoreSeams {
        &self.seams
    }

    /// Mutably borrows the core seam bundle.
    pub fn seams_mut(&mut self) -> &mut SimCoreSeams {
        &mut self.seams
    }

    /// Borrows the crash-aware simulated filesystem.
    pub const fn fs(&self) -> &SimFs {
        &self.fs
    }

    /// Mutably borrows the crash-aware simulated filesystem.
    pub fn fs_mut(&mut self) -> &mut SimFs {
        &mut self.fs
    }
}
