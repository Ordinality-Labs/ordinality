//! Redacted TLS endpoint observation records and bounded opt-in ring buffer.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use crate::PeerRole;

/// Default bounded ring-buffer capacity for opt-in endpoint observations.
pub(crate) const DEFAULT_OBSERVATION_CAPACITY: usize = 256;

/// The phase an endpoint reached before failure or completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsPhase {
    /// TCP connect or accept.
    Connect,
    /// The TLS handshake itself.
    Handshake,
    /// Post-handshake pin, identity, revocation and ALPN verification.
    PeerVerification,
    /// The canonical framed exchange, including challenge and nonce checks.
    FrameExchange,
}

/// One redacted endpoint observation. Never carries secrets or payload bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointRecord {
    /// Which end of the connection produced the record.
    pub end: TransportEnd,
    /// Negotiated protocol string, or `none` when negotiation never completed.
    pub protocol: String,
    /// Whether the exact required ALPN token was negotiated.
    pub alpn_match: bool,
    /// Authenticated transport role bound to the peer pin, when established.
    pub role: Option<PeerRole>,
    /// Identity bound to the peer leaf pin, when established.
    pub peer_identity: Option<String>,
    /// Whether the peer leaf digest matched an enrolled pin for that identity.
    pub pin_match: bool,
    /// Furthest phase reached successfully.
    pub reached: TlsPhase,
    /// Phase in which the exchange failed, when it failed.
    pub failure_phase: Option<TlsPhase>,
    /// Stable failure detail class, never a secret or payload fragment.
    pub detail: String,
}

/// One end of a transport session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportEnd {
    /// The connecting side.
    Client,
    /// The listening side.
    Server,
}

impl EndpointRecord {
    pub(super) fn new(end: TransportEnd) -> Self {
        Self {
            end,
            protocol: "none".into(),
            alpn_match: false,
            role: None,
            peer_identity: None,
            pin_match: false,
            reached: TlsPhase::Connect,
            failure_phase: None,
            detail: String::new(),
        }
    }
    pub(super) fn fail(mut self, phase: TlsPhase, detail: &'static str) -> Self {
        self.failure_phase = Some(phase);
        self.detail = detail.into();
        self
    }
}

#[derive(Debug)]
struct EndpointLogInner {
    capacity: usize,
    records: Mutex<VecDeque<EndpointRecord>>,
}

/// A thread-safe observation sink shared between endpoint and verifier.
///
/// Defaults to [`EndpointLog::disabled`], in which [`EndpointLog::push`]
/// performs no locking or heap allocation. Callers that need redacted
/// connection records opt in with [`EndpointLog::with_capacity`].
#[derive(Clone, Default, Debug)]
pub struct EndpointLog(Option<Arc<EndpointLogInner>>);

impl EndpointLog {
    /// Creates a disabled no-op observation sink that drops records without
    /// locking or heap allocation.
    pub fn disabled() -> Self {
        Self(None)
    }
    /// Creates an enabled bounded ring-buffer log using the default capacity
    /// (256 records).
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_OBSERVATION_CAPACITY)
    }
    /// Creates a bounded ring-buffer observation sink retaining at most
    /// `capacity` newest records in FIFO order. A `capacity` of `0` returns
    /// [`EndpointLog::disabled`].
    pub fn with_capacity(capacity: usize) -> Self {
        if capacity == 0 {
            return Self::disabled();
        }
        Self(Some(Arc::new(EndpointLogInner {
            capacity,
            records: Mutex::new(VecDeque::with_capacity(capacity.min(64))),
        })))
    }
    /// Returns `true` when observation capture is enabled.
    pub fn is_enabled(&self) -> bool {
        self.0.is_some()
    }
    /// Returns the configured ring-buffer capacity, or `0` when disabled.
    pub fn capacity(&self) -> usize {
        self.0.as_ref().map_or(0, |inner| inner.capacity)
    }
    /// Appends one record, evicting the oldest retained record when at
    /// capacity. Returns immediately without locking when disabled.
    pub fn push(&self, record: EndpointRecord) {
        let Some(inner) = &self.0 else {
            return;
        };
        if let Ok(mut log) = inner.records.lock() {
            if log.len() >= inner.capacity {
                log.pop_front();
            }
            log.push_back(record);
        }
    }
    /// Copies retained records in connection order (oldest to newest), or
    /// returns an empty vector when disabled.
    pub fn records(&self) -> Vec<EndpointRecord> {
        let Some(inner) = &self.0 else {
            return Vec::new();
        };
        inner
            .records
            .lock()
            .map(|log| log.iter().cloned().collect())
            .unwrap_or_default()
    }
    /// Empties all retained records on demand. No-op when disabled.
    pub fn clear(&self) {
        let Some(inner) = &self.0 else {
            return;
        };
        if let Ok(mut log) = inner.records.lock() {
            log.clear();
        }
    }
}
