//! Public adapter seams for clock, entropy, transport and injection policy.
//!
//! These boundaries perform no wall-clock, network, runtime or operating-system
//! entropy I/O. Transport outcomes are later typed inputs. Entropy either fills
//! the caller-provided buffer or returns a typed error; there is no fallback.
//! [`SeamAdapter`] carries a type-level kind so production policy can refuse
//! simulation doubles before dispatch.

use std::error::Error;
use std::fmt;

use crate::time::TimeIntervalMs;
use pqvcs_server_error::error::{BackendError, DomainError, ErrorClass, RefusalReason};

/// Maximum bytes carried by one opaque outbound transport message.
pub const MAX_OUTBOUND_MESSAGE_BYTES: usize = 65_536;

/// Whether an adapter is intended for production or deterministic simulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdapterKind {
    /// An adapter suitable for a production policy boundary.
    Production,
    /// A deterministic development or test double.
    Simulation,
}

/// Type-level adapter-kind evidence required by every public seam.
///
/// Implementations outside this crate must choose [`AdapterKind::Production`]
/// only for real adapters. Deterministic doubles must use
/// [`AdapterKind::Simulation`] so production policy can reject them before use.
pub trait SeamAdapter {
    /// The adapter kind inherent to the implementation type.
    const ADAPTER_KIND: AdapterKind;

    /// Runtime access to the type-level adapter kind.
    fn adapter_kind(&self) -> AdapterKind {
        Self::ADAPTER_KIND
    }
}

/// Profile requested by the caller when admitting seam adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdapterProfile {
    /// Production adapters only; simulation doubles are refused.
    Production,
    /// Development or simulation use; either adapter kind may be admitted.
    Simulation,
}

/// Typed adapter-profile refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdapterPolicyError {
    /// A simulation adapter was presented when production was required.
    SimulationAdapterInProduction,
}

impl AdapterPolicyError {
    /// Stable machine-readable error code.
    pub fn code(self) -> &'static str {
        match self {
            Self::SimulationAdapterInProduction => "ERR_SIMULATION_ADAPTER_IN_PRODUCTION",
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        ErrorClass::Policy
    }
}

impl fmt::Display for AdapterPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl Error for AdapterPolicyError {}

/// Admits `adapter` under `profile` before any seam dispatch.
///
/// The only refusal is production policy applied to a simulation adapter.
pub fn ensure_adapter_profile<A: SeamAdapter + ?Sized>(
    adapter: &A,
    profile: AdapterProfile,
) -> Result<(), AdapterPolicyError> {
    if profile == AdapterProfile::Production && adapter.adapter_kind() == AdapterKind::Simulation {
        Err(AdapterPolicyError::SimulationAdapterInProduction)
    } else {
        Ok(())
    }
}

/// Typed failure to observe a time interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClockError {
    /// The clock source is unavailable.
    Unavailable,
    /// The clock source moved backwards across observations.
    Regression,
    /// The clock backend failed in a typed backend way.
    Backend(BackendError),
}

impl ClockError {
    /// Stable machine-readable error code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "ERR_CLOCK_UNAVAILABLE",
            Self::Regression => "ERR_CLOCK_REGRESSION",
            Self::Backend(error) => error.kind().code(),
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        ErrorClass::Backend
    }
}

impl fmt::Display for ClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl Error for ClockError {}

/// Clock seam. Implementations return evidence intervals; monotonic scheduler
/// ticks are a separate logical-time mechanism and are not wall time.
pub trait Clock: SeamAdapter {
    /// Observes the current inclusive millisecond interval.
    fn observe(&mut self) -> Result<TimeIntervalMs, ClockError>;
}

/// Typed failure to fill caller-provided entropy bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntropyError {
    /// The entropy source is unavailable.
    Unavailable,
    /// The entropy backend failed in a typed backend way.
    Backend(BackendError),
}

impl EntropyError {
    /// Stable machine-readable error code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "ERR_ENTROPY_UNAVAILABLE",
            Self::Backend(error) => error.kind().code(),
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        ErrorClass::Backend
    }
}

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl Error for EntropyError {}

/// Entropy seam. Implementations must never silently substitute a test PRNG
/// or any other fallback when the requested source fails.
pub trait Entropy: SeamAdapter {
    /// Completely fills `dst` or returns a typed error without a fallback.
    fn fill(&mut self, dst: &mut [u8]) -> Result<(), EntropyError>;
}

/// An opaque bounded outbound message selected by the core or an adapter
/// driver. The transport does not interpret the bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OutboundMessage {
    bytes: Vec<u8>,
}

impl OutboundMessage {
    /// Constructs a bounded message from owned bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, DomainError> {
        if bytes.len() > MAX_OUTBOUND_MESSAGE_BYTES {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(Self { bytes })
        }
    }

    /// Copies bytes into a bounded message.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        Self::new(bytes.to_vec())
    }

    /// Borrows the opaque bytes for adapter serialization or recording.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Opaque synchronous dispatch ticket. Completion evidence arrives later as
/// an independent typed input; the ticket only correlates that later input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ticket(u64);

impl Ticket {
    /// Wraps an adapter-selected ticket value.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The opaque ticket value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Typed transport dispatch failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransportError {
    /// The transport or bounded queue is busy.
    Busy,
    /// Dispatch was cancelled before acceptance.
    Cancelled,
    /// Dispatch reached its explicit logical deadline.
    Timeout,
    /// The transport definitively rejected the message.
    Rejected,
    /// The transport backend failed in a typed backend way.
    Backend(BackendError),
}

impl TransportError {
    /// Stable machine-readable error code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Busy => "ERR_BUSY",
            Self::Cancelled => "ERR_CANCELLED",
            Self::Timeout => "ERR_TIMEOUT",
            Self::Rejected => "ERR_TRANSPORT_REJECTED",
            Self::Backend(error) => error.kind().code(),
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::Busy => ErrorClass::Busy,
            Self::Cancelled => ErrorClass::Cancelled,
            Self::Timeout => ErrorClass::Timeout,
            Self::Rejected | Self::Backend(_) => ErrorClass::Backend,
        }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl Error for TransportError {}

/// Transport seam for one bounded outbound message. A successful return means
/// the transport accepted the message and issued a correlation ticket; it does
/// not mean the remote outcome is already known.
pub trait Transport: SeamAdapter {
    /// Dispatches `message` and returns its correlation ticket.
    fn dispatch(&mut self, message: OutboundMessage) -> Result<Ticket, TransportError>;
}

/// Later typed transport input correlated by ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransportCompletion {
    ticket: Ticket,
    outcome: Result<(), TransportError>,
}

impl TransportCompletion {
    /// Constructs a completion input.
    pub const fn new(ticket: Ticket, outcome: Result<(), TransportError>) -> Self {
        Self { ticket, outcome }
    }

    /// Constructs a successful delivery completion.
    pub const fn delivered(ticket: Ticket) -> Self {
        Self::new(ticket, Ok(()))
    }

    /// Correlation ticket.
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }

    /// Delivery outcome; `Ok(())` is the only success value.
    pub const fn outcome(self) -> Result<(), TransportError> {
        self.outcome
    }
}

/// Root and log signer pair injected as one signer bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerSeams<R, L> {
    /// Root signer implementing `RootSignerV2`.
    pub root: R,
    /// Log signer implementing `LogSigner`.
    pub log: L,
}

impl<R, L> SignerSeams<R, L> {
    /// Bundles root and log signers without wrapping their typed behavior.
    pub const fn new(root: R, log: L) -> Self {
        Self { root, log }
    }
}

/// Bundle of injected public seams. Construction performs no I/O and does not
/// admit any adapter under policy; call [`ensure_adapter_profile`] explicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seams<C, E, T, Sch, Sig> {
    /// Clock seam.
    pub clock: C,
    /// Entropy seam.
    pub entropy: E,
    /// Transport seam.
    pub transport: T,
    /// Logical scheduler seam.
    pub scheduler: Sch,
    /// Signer bundle, normally [`SignerSeams`].
    pub signers: Sig,
}

impl<C, E, T, Sch, Sig> Seams<C, E, T, Sch, Sig> {
    /// Bundles already-constructed adapters without performing I/O.
    pub const fn new(clock: C, entropy: E, transport: T, scheduler: Sch, signers: Sig) -> Self {
        Self {
            clock,
            entropy,
            transport,
            scheduler,
            signers,
        }
    }
}
