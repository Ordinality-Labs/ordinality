//! Deterministic network faults layered over [`SimTransport`] (task 3.11).
//!
//! Faults are explicit inputs, never wall-clock effects: per-message delay in
//! delivery polls, a partition switch, stale (replayed) completions and
//! duplicate responses. The receiving side keeps only bounded history and
//! refuses at its bound instead of evicting, and a monotonic pin store never
//! moves backwards.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_foundation::seams::{
    AdapterKind, OutboundMessage, SeamAdapter, Ticket, Transport, TransportCompletion,
    TransportError,
};

use crate::seams::SimTransport;

/// Default bound on every history kept by the fault layer and its receiver.
pub const DEFAULT_FAULT_HISTORY_BOUND: usize = 64;

/// Transport double that withholds, delays, replays and duplicates deliveries.
#[derive(Debug, Clone)]
pub struct SimNetwork {
    inner: SimTransport,
    partitioned: bool,
    delays: BTreeMap<Ticket, u32>,
    delayed_next: u32,
    replay: Vec<TransportCompletion>,
    delivered: Vec<TransportCompletion>,
    history_bound: usize,
}

impl SimNetwork {
    /// Creates a fault-free network parameterized by `seed`.
    pub const fn new(seed: u64) -> Self {
        Self {
            inner: SimTransport::new(seed),
            partitioned: false,
            delays: BTreeMap::new(),
            delayed_next: 0,
            replay: Vec::new(),
            delivered: Vec::new(),
            history_bound: DEFAULT_FAULT_HISTORY_BOUND,
        }
    }

    /// Borrows the underlying recording transport.
    pub const fn inner(&self) -> &SimTransport {
        &self.inner
    }

    /// Starts or ends a partition. While partitioned nothing is delivered and
    /// no pending delivery is lost.
    pub fn set_partitioned(&mut self, partitioned: bool) {
        self.partitioned = partitioned;
    }

    /// Delays the next dispatched message by `polls` delivery polls.
    pub fn delay_next(&mut self, polls: u32) {
        self.delayed_next = polls;
    }

    /// Queues a stale or duplicate copy of an already delivered completion.
    /// Returns false when `ticket` was never delivered or the replay queue is full.
    pub fn replay_delivered(&mut self, ticket: Ticket) -> bool {
        let Some(found) = self.delivered.iter().find(|c| c.ticket() == ticket) else {
            return false;
        };
        if self.replay.len() >= self.history_bound {
            return false;
        }
        self.replay.push(*found);
        true
    }

    /// Returns the next completion: replays first, then the next undelayed
    /// pending delivery. `None` while partitioned or when nothing is due.
    pub fn poll(&mut self) -> Option<TransportCompletion> {
        if self.partitioned {
            return None;
        }
        if !self.replay.is_empty() {
            return Some(self.replay.remove(0));
        }
        let delays = &self.delays;
        let picked = self
            .inner
            .next_delivery_where(|t| delays.get(&t).is_none_or(|left| *left == 0));
        // Every poll ages all delays by one.
        for left in self.delays.values_mut() {
            *left = left.saturating_sub(1);
        }
        let completion = picked?;
        if self.delivered.len() < self.history_bound {
            self.delivered.push(completion);
        }
        Some(completion)
    }
}

impl SeamAdapter for SimNetwork {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl Transport for SimNetwork {
    fn dispatch(&mut self, message: OutboundMessage) -> Result<Ticket, TransportError> {
        let ticket = self.inner.dispatch(message)?;
        if self.delayed_next > 0 {
            self.delays.insert(ticket, self.delayed_next);
            self.delayed_next = 0;
        }
        Ok(ticket)
    }
}

/// How the receiver classified one incoming completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResponseVerdict {
    /// First response for an outstanding request; state advanced.
    Accepted,
    /// Repeat of an accepted response; state unchanged.
    Duplicate,
    /// Response for a request this receiver never sent or already closed.
    Stale,
}

/// Terminal reason recorded for a request that did not complete normally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CloseReason {
    /// Quota refused the request.
    Quota,
    /// Logical deadline reached.
    Timeout,
    /// Caller cancelled.
    Cancelled,
}

/// Receiver refusal: its bounded history is full. State is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryFull;

/// Client-side response ledger with bounded histories and no-rollback pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseLedger {
    bound: usize,
    outstanding: BTreeSet<Ticket>,
    accepted: BTreeSet<Ticket>,
    closed: BTreeMap<Ticket, CloseReason>,
    pin: u64,
}

impl ResponseLedger {
    /// Creates an empty ledger with `bound` entries per history.
    pub const fn new(bound: usize) -> Self {
        Self {
            bound,
            outstanding: BTreeSet::new(),
            accepted: BTreeSet::new(),
            closed: BTreeMap::new(),
            pin: 0,
        }
    }

    /// Records a sent request. Refuses at the outstanding bound.
    pub fn expect(&mut self, ticket: Ticket) -> Result<(), HistoryFull> {
        if self.outstanding.len() >= self.bound {
            return Err(HistoryFull);
        }
        self.outstanding.insert(ticket);
        Ok(())
    }

    /// Closes an outstanding request with a quota, timeout or cancel reason.
    /// Returns false when the request is not outstanding; refuses at the bound.
    pub fn close(&mut self, ticket: Ticket, reason: CloseReason) -> Result<bool, HistoryFull> {
        if !self.outstanding.contains(&ticket) {
            return Ok(false);
        }
        if self.closed.len() >= self.bound {
            return Err(HistoryFull);
        }
        self.outstanding.remove(&ticket);
        self.closed.insert(ticket, reason);
        Ok(true)
    }

    /// Classifies a completion. Only the first response to an outstanding
    /// request changes state.
    pub fn receive(
        &mut self,
        completion: TransportCompletion,
    ) -> Result<ResponseVerdict, HistoryFull> {
        let ticket = completion.ticket();
        if self.accepted.contains(&ticket) {
            return Ok(ResponseVerdict::Duplicate);
        }
        if !self.outstanding.contains(&ticket) {
            return Ok(ResponseVerdict::Stale);
        }
        if self.accepted.len() >= self.bound {
            return Err(HistoryFull);
        }
        self.outstanding.remove(&ticket);
        self.accepted.insert(ticket);
        Ok(ResponseVerdict::Accepted)
    }

    /// Advances the pin. A value below the current pin is refused and the pin
    /// is unchanged; equal is a no-op. Returns the pin after the call.
    pub fn advance_pin(&mut self, observed: u64) -> Result<u64, u64> {
        if observed < self.pin {
            return Err(self.pin);
        }
        self.pin = observed;
        Ok(self.pin)
    }

    /// Current pin.
    pub const fn pin(&self) -> u64 {
        self.pin
    }

    /// Why `ticket` was closed, if it was.
    pub fn close_reason(&self, ticket: Ticket) -> Option<CloseReason> {
        self.closed.get(&ticket).copied()
    }

    /// Number of requests still awaiting a response.
    pub fn outstanding_len(&self) -> usize {
        self.outstanding.len()
    }
}
