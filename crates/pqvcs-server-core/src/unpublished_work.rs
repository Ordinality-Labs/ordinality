//! Durable unpublished-work reserve accounting (M4 task 3.18).
//!
//! The finite-domain profile has no unlimited audit-history entitlement. This
//! module is the scheduler-side reserve ledger that must be updated before a
//! signer is asked to emit new authority, idle-publication, monitor, recovery,
//! or settlement bytes. It keeps ordinary unpublished work independent from
//! the smaller safety lane and from the preallocated domain-wide closed latch,
//! while charging every lane against the same bounded journal-event and
//! cold-bundle horizon. Idle publication and monitor growth are charged even
//! when no land is occurring.
//!
//! A reserve event is durable before the caller may sign or schedule the
//! represented work. [`UnpublishedWorkLedger::commit`] is used only after the
//! reserved work is verifiably durable; [`UnpublishedWorkLedger::abort`] is
//! used only after the unpublished work is verifiably abandoned. Both consume
//! any actually used settlement/monitor/idle/recovery headroom and release the
//! unused reservation. Restart recovery is append-only and exposes the
//! earliest still-unpaid obligation; the explicit recovery lane must reconcile
//! obligations in that order.
//!
//! This module deliberately does not authenticate a stop, decide admission,
//! install a group, or issue a monitor ticket. Those callers supply exact
//! worst-case charges and their own already-verified authorization facts. The
//! closed type hierarchy is still meaningful: the safety lane has only power
//! reductions and type-12 causal dispositions, so no restore or grant can be
//! allocated from safety capacity by construction.

use std::collections::BTreeMap;
use std::fmt;

use crate::error::{BackendError, BackendErrorKind, StorageFailure};
use crate::rec_codec::{put_b, put_u64, Reader};
use crate::storage::{StorageFs, StoragePath};

/// Hard finite-domain journal-event horizon.
pub const HARD_MAX_JOURNAL_EVENTS: u64 = 65_536;
/// Hard finite-domain complete cold-bundle horizon (256 MiB).
pub const HARD_MAX_COLD_BUNDLE_BYTES: u64 = 268_435_456;
/// Hard ordinary-group frame ceiling in the finite-domain profile.
pub const HARD_MAX_ORDINARY_GROUP_FRAMES: u64 = 64;
/// Hard ordinary-group newly staged plus referenced byte ceiling (8 MiB).
pub const HARD_MAX_ORDINARY_GROUP_BYTES: u64 = 8_388_608;
/// Domain-wide ordinary unpublished frame ceiling.
pub const HARD_MAX_UNPUBLISHED_ORDINARY_FRAMES: u64 = 1_024;
/// Domain-wide ordinary unpublished byte ceiling (64 MiB).
pub const HARD_MAX_UNPUBLISHED_ORDINARY_BYTES: u64 = 67_108_864;
/// Independent safety-reserve frame ceiling.
pub const HARD_MAX_SAFETY_FRAMES: u64 = 64;
/// Independent safety-reserve byte ceiling (4 MiB).
pub const HARD_MAX_SAFETY_BYTES: u64 = 4_194_304;
/// Hard outstanding monitor-ticket count for one account.
pub const HARD_MAX_MONITOR_TICKETS_ACCOUNT: u64 = 64;
/// Hard outstanding monitor-ticket count for one domain.
pub const HARD_MAX_MONITOR_TICKETS_DOMAIN: u64 = 1_024;
/// Hard bytes for one outstanding monitor ticket (1 MiB).
pub const HARD_MAX_MONITOR_TICKET_BYTES: u64 = 1_048_576;
/// Usage percentage at which operators must be warned.
pub const HISTORY_WARNING_PERCENT: u64 = 75;
/// Usage percentage at which ordinary admission is inhibited.
pub const ORDINARY_INHIBIT_PERCENT: u64 = 90;
/// Percentage representing the terminal hard horizon.
pub const HISTORY_HARD_PERCENT: u64 = 100;

/// Maximum events in this immutable reserve ledger.
pub const MAX_LEDGER_EVENTS: u64 = 65_536;
/// Maximum encoded bytes of one reserve-ledger event.
pub const MAX_LEDGER_EVENT_BYTES: usize = 65_536;
/// Read chunk used while replaying reserve-ledger events.
pub const LEDGER_READ_CHUNK_BYTES: usize = 512;

const LEDGER_MAGIC: &[u8] = b"PQVCSUW1";
const EVENT_RESERVE: u64 = 1;
const EVENT_COMMIT: u64 = 2;
const EVENT_ABORT: u64 = 3;

fn internal_backend() -> StorageFailure {
    StorageFailure::Backend(BackendError::new(BackendErrorKind::ProtocolViolation))
}

fn checked_add_u64(left: u64, right: u64) -> Result<u64, UnpublishedWorkError> {
    left.checked_add(right)
        .ok_or(UnpublishedWorkError::AccountingOverflow)
}

fn checked_sub_u64(left: u64, right: u64) -> Result<u64, UnpublishedWorkError> {
    left.checked_sub(right)
        .ok_or(UnpublishedWorkError::AccountingOverflow)
}

fn has_terminal_event_capacity(next_sequence: u64, active_obligations: u64) -> bool {
    next_sequence
        .checked_add(active_obligations)
        .and_then(|occupied| occupied.checked_add(2))
        .is_some_and(|required_end| required_end <= MAX_LEDGER_EVENTS)
}

fn ledger_dir_path() -> Result<StoragePath, UnpublishedWorkError> {
    StoragePath::parse(b"unpublished/ledger").map_err(|_| UnpublishedWorkError::Internal)
}

fn event_path(sequence: u64) -> Result<StoragePath, UnpublishedWorkError> {
    let text = format!("unpublished/ledger/{sequence:016x}");
    StoragePath::parse(text.as_bytes()).map_err(|_| UnpublishedWorkError::Internal)
}

fn parse_event_sequence(path: &StoragePath, max_events: u64) -> Result<u64, UnpublishedWorkError> {
    let mut segments = path.segments();
    let Some(first) = segments.next() else {
        return Err(UnpublishedWorkError::LedgerCorrupted(
            "unexpected ledger path",
        ));
    };
    let Some(second) = segments.next() else {
        return Err(UnpublishedWorkError::LedgerCorrupted(
            "unexpected ledger path",
        ));
    };
    let Some(name) = segments.next() else {
        return Err(UnpublishedWorkError::LedgerCorrupted(
            "unexpected ledger path",
        ));
    };
    if first != b"unpublished" || second != b"ledger" || segments.next().is_some() {
        return Err(UnpublishedWorkError::LedgerCorrupted(
            "unexpected ledger path",
        ));
    }
    if name.len() != 16 {
        return Err(UnpublishedWorkError::LedgerCorrupted(
            "unexpected ledger path",
        ));
    }
    let mut sequence = 0u64;
    for &byte in name {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte.wrapping_sub(b'0')),
            b'a'..=b'f' => u64::from(byte.wrapping_sub(b'a')).saturating_add(10),
            _ => {
                return Err(UnpublishedWorkError::LedgerCorrupted(
                    "unexpected ledger path",
                ));
            }
        };
        sequence = sequence.wrapping_shl(4) | digit;
    }
    if sequence > max_events {
        return Err(UnpublishedWorkError::LedgerCorrupted(
            "sequence out of bounds",
        ));
    }
    Ok(sequence)
}

/// A 16-byte idempotent obligation identifier supplied by admission/scheduler.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObligationId([u8; 16]);

impl ObligationId {
    /// Length in bytes.
    pub const LEN: usize = 16;

    /// Wraps exactly sixteen bytes.
    pub const fn from_array(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Builds a deterministic identifier from `value` for tests and allocators.
    /// Uniqueness remains the caller's responsibility.
    pub const fn from_u64(value: u64) -> Self {
        Self([
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            (value >> 56) as u8,
            (value >> 48) as u8,
            (value >> 40) as u8,
            (value >> 32) as u8,
            (value >> 24) as u8,
            (value >> 16) as u8,
            (value >> 8) as u8,
            value as u8,
        ])
    }

    /// Borrows the identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Lowercase hexadecimal representation.
    pub fn hex(self) -> String {
        crate::id::hex_lower(&self.0)
    }
}

impl fmt::Debug for ObligationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObligationId({})", self.hex())
    }
}

impl fmt::Display for ObligationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

/// Independent unpublished-work lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WorkLane {
    /// Ordinary authority work.
    Ordinary,
    /// Authenticated power reductions and causal dispositions only.
    Safety,
    /// The preallocated durable closed latch.
    Latch,
    /// Idle publication pairs.
    Idle,
    /// Monitor tickets and monitor growth.
    Monitor,
    /// Recovery and settlement work.
    Settlement,
}

impl WorkLane {
    /// Stable machine-readable lane name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Safety => "safety",
            Self::Latch => "latch",
            Self::Idle => "idle",
            Self::Monitor => "monitor",
            Self::Settlement => "settlement",
        }
    }
}

/// The kind of obligation represented by one reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObligationKind {
    /// Ordinary group/authority work.
    OrdinaryGroup,
    /// Authenticated power reduction; never a restore or grant.
    SafetyPowerReduction,
    /// Deterministic type-12 causal stop disposition.
    StopDisposition,
    /// Durable domain-wide closed latch allocation.
    ClosedLatch,
    /// One idle publication pair.
    IdlePublicationPair,
    /// One monitor ticket or explicitly bounded monitor growth obligation.
    MonitorTicket,
    /// Recovery reconciliation work.
    RecoveryReconciliation,
    /// Settlement/finalization work.
    Settlement,
}

impl ObligationKind {
    /// Lane charged by this kind.
    pub const fn lane(self) -> WorkLane {
        match self {
            Self::OrdinaryGroup => WorkLane::Ordinary,
            Self::SafetyPowerReduction | Self::StopDisposition => WorkLane::Safety,
            Self::ClosedLatch => WorkLane::Latch,
            Self::IdlePublicationPair => WorkLane::Idle,
            Self::MonitorTicket => WorkLane::Monitor,
            Self::RecoveryReconciliation | Self::Settlement => WorkLane::Settlement,
        }
    }

    fn wire(self) -> u64 {
        match self {
            Self::OrdinaryGroup => 1,
            Self::SafetyPowerReduction => 2,
            Self::StopDisposition => 3,
            Self::ClosedLatch => 4,
            Self::IdlePublicationPair => 5,
            Self::MonitorTicket => 6,
            Self::RecoveryReconciliation => 7,
            Self::Settlement => 8,
        }
    }

    fn from_wire(value: u64) -> Option<Self> {
        Some(match value {
            1 => Self::OrdinaryGroup,
            2 => Self::SafetyPowerReduction,
            3 => Self::StopDisposition,
            4 => Self::ClosedLatch,
            5 => Self::IdlePublicationPair,
            6 => Self::MonitorTicket,
            7 => Self::RecoveryReconciliation,
            8 => Self::Settlement,
            _ => return None,
        })
    }
}

/// Exact charge for one piece of work.
///
/// `journal_frames` counts J frames/events. `event_bytes`,
/// `referenced_bytes`, and `proof_replay_bytes` form the live unpublished-byte
/// dimension. `history_bytes` is the worst-case cold-bundle contribution when
/// the charge becomes durable. A field is zero only when the kind genuinely
/// has no such component; omitting a known component is an admission defect.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkCharge {
    /// Journal frames/events reserved or consumed.
    pub journal_frames: u64,
    /// Encoded event/frame bytes.
    pub event_bytes: u64,
    /// Referenced retained evidence bytes.
    pub referenced_bytes: u64,
    /// Proof replay work bytes.
    pub proof_replay_bytes: u64,
    /// Worst-case complete cold-bundle bytes.
    pub history_bytes: u64,
}

impl WorkCharge {
    /// An empty charge.
    pub const ZERO: Self = Self {
        journal_frames: 0,
        event_bytes: 0,
        referenced_bytes: 0,
        proof_replay_bytes: 0,
        history_bytes: 0,
    };

    /// Checked live unpublished bytes.
    pub fn unpublished_bytes(&self) -> Result<u64, UnpublishedWorkError> {
        let partial = checked_add_u64(self.event_bytes, self.referenced_bytes)?;
        checked_add_u64(partial, self.proof_replay_bytes)
    }

    /// Whether every component is zero.
    pub const fn is_zero(&self) -> bool {
        self.journal_frames == 0
            && self.event_bytes == 0
            && self.referenced_bytes == 0
            && self.proof_replay_bytes == 0
            && self.history_bytes == 0
    }

    fn finite_usage(&self) -> Result<FiniteHistoryUsage, UnpublishedWorkError> {
        Ok(FiniteHistoryUsage {
            journal_events: self.journal_frames,
            cold_bundle_bytes: self.history_bytes,
        })
    }

    fn add_assign(&mut self, other: &Self) -> Result<(), UnpublishedWorkError> {
        self.journal_frames = checked_add_u64(self.journal_frames, other.journal_frames)?;
        self.event_bytes = checked_add_u64(self.event_bytes, other.event_bytes)?;
        self.referenced_bytes = checked_add_u64(self.referenced_bytes, other.referenced_bytes)?;
        self.proof_replay_bytes =
            checked_add_u64(self.proof_replay_bytes, other.proof_replay_bytes)?;
        self.history_bytes = checked_add_u64(self.history_bytes, other.history_bytes)?;
        Ok(())
    }

    fn excess(&self, limit: &Self) -> Option<&'static str> {
        if self.journal_frames > limit.journal_frames {
            Some("journalFrames")
        } else if self.event_bytes > limit.event_bytes {
            Some("eventBytes")
        } else if self.referenced_bytes > limit.referenced_bytes {
            Some("referencedBytes")
        } else if self.proof_replay_bytes > limit.proof_replay_bytes {
            Some("proofReplayBytes")
        } else if self.history_bytes > limit.history_bytes {
            Some("historyBytes")
        } else {
            None
        }
    }
}

/// Pre-reserved headroom that must exist before new work is acknowledged.
///
/// The safety component covers worst-case signed denial and ordered type-12
/// disposition. Settlement covers recovery, inclusion paths and finalization.
/// Idle and monitor components reserve heartbeat-pair and monitor-log growth
/// even when the triggering work is not itself a land.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HeadroomCharge {
    /// Safety-lane settlement headroom.
    pub safety: WorkCharge,
    /// Recovery/settlement/inclusion headroom.
    pub settlement: WorkCharge,
    /// Idle publication-pair headroom.
    pub idle: WorkCharge,
    /// Monitor-growth headroom.
    pub monitor: WorkCharge,
}

impl HeadroomCharge {
    /// Empty headroom.
    pub const ZERO: Self = Self {
        safety: WorkCharge::ZERO,
        settlement: WorkCharge::ZERO,
        idle: WorkCharge::ZERO,
        monitor: WorkCharge::ZERO,
    };

    /// Checked sum across all headroom components.
    pub fn total(&self) -> Result<WorkCharge, UnpublishedWorkError> {
        let mut total = WorkCharge::ZERO;
        for charge in [&self.safety, &self.settlement, &self.idle, &self.monitor] {
            total.add_assign(charge)?;
        }
        Ok(total)
    }

    /// Whether every component is zero.
    pub const fn is_zero(&self) -> bool {
        self.safety.is_zero()
            && self.settlement.is_zero()
            && self.idle.is_zero()
            && self.monitor.is_zero()
    }

    fn excess(&self, limit: &Self) -> Option<&'static str> {
        if let Some(field) = self.safety.excess(&limit.safety) {
            Some(match field {
                "journalFrames" => "safety.journalFrames",
                "eventBytes" => "safety.eventBytes",
                "referencedBytes" => "safety.referencedBytes",
                "proofReplayBytes" => "safety.proofReplayBytes",
                _ => "safety.historyBytes",
            })
        } else if let Some(field) = self.settlement.excess(&limit.settlement) {
            Some(match field {
                "journalFrames" => "settlement.journalFrames",
                "eventBytes" => "settlement.eventBytes",
                "referencedBytes" => "settlement.referencedBytes",
                "proofReplayBytes" => "settlement.proofReplayBytes",
                _ => "settlement.historyBytes",
            })
        } else if let Some(field) = self.idle.excess(&limit.idle) {
            Some(match field {
                "journalFrames" => "idle.journalFrames",
                "eventBytes" => "idle.eventBytes",
                "referencedBytes" => "idle.referencedBytes",
                "proofReplayBytes" => "idle.proofReplayBytes",
                _ => "idle.historyBytes",
            })
        } else {
            self.monitor
                .excess(&limit.monitor)
                .map(|field| match field {
                    "journalFrames" => "monitor.journalFrames",
                    "eventBytes" => "monitor.eventBytes",
                    "referencedBytes" => "monitor.referencedBytes",
                    "proofReplayBytes" => "monitor.proofReplayBytes",
                    _ => "monitor.historyBytes",
                })
        }
    }

    fn validate(&self) -> Result<(), UnpublishedWorkError> {
        self.total().map(|_| ())
    }
}

/// Bounded history usage in the two finite-domain dimensions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FiniteHistoryUsage {
    /// Committed or reserved journal events.
    pub journal_events: u64,
    /// Committed or reserved cold-bundle bytes.
    pub cold_bundle_bytes: u64,
}

impl FiniteHistoryUsage {
    /// Adds another usage value with overflow checking.
    pub fn add_assign(&mut self, other: &Self) -> Result<(), UnpublishedWorkError> {
        self.journal_events = checked_add_u64(self.journal_events, other.journal_events)?;
        self.cold_bundle_bytes = checked_add_u64(self.cold_bundle_bytes, other.cold_bundle_bytes)?;
        Ok(())
    }

    fn subtract_from(&mut self, other: &Self) -> Result<(), UnpublishedWorkError> {
        self.journal_events = checked_sub_u64(self.journal_events, other.journal_events)?;
        self.cold_bundle_bytes = checked_sub_u64(self.cold_bundle_bytes, other.cold_bundle_bytes)?;
        Ok(())
    }
}

/// Configured finite-domain unpublished-work ceilings.
///
/// The constructor validates that configured values never exceed the hard
/// finite-domain envelope. Smaller configured ceilings win. Lane counters are
/// domain-wide live unpublished values; the group ceilings apply to each
/// ordinary group independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnpublishedWorkLimits {
    /// Domain-wide live ordinary frames.
    pub max_ordinary_frames: u64,
    /// Domain-wide live ordinary unpublished bytes.
    pub max_ordinary_bytes: u64,
    /// Safety-reserve live frames.
    pub max_safety_frames: u64,
    /// Safety-reserve live unpublished bytes.
    pub max_safety_bytes: u64,
    /// Maximum closed-latch unpublished bytes.
    pub max_latch_bytes: u64,
    /// Per-ordinary-group frame ceiling.
    pub max_group_frames: u64,
    /// Per-ordinary-group unpublished byte ceiling.
    pub max_group_bytes: u64,
    /// Finite journal-event horizon.
    pub max_journal_events: u64,
    /// Finite complete cold-bundle horizon.
    pub max_cold_bundle_bytes: u64,
    /// Total bounded active publication slots across domains.
    pub max_publication_slots: u64,
    /// Outstanding monitor tickets per account.
    pub max_monitor_tickets_per_account: u64,
    /// Outstanding monitor tickets per domain.
    pub max_monitor_tickets_per_domain: u64,
    /// Maximum live bytes in one monitor ticket.
    pub max_monitor_ticket_bytes: u64,
}

impl UnpublishedWorkLimits {
    /// Hard finite-domain upper envelope, with conservative local latch and
    /// publication-slot caps. Operators may lower values but may not raise the
    /// hard values.
    pub const fn finite_domain() -> Self {
        Self {
            max_ordinary_frames: HARD_MAX_UNPUBLISHED_ORDINARY_FRAMES,
            max_ordinary_bytes: HARD_MAX_UNPUBLISHED_ORDINARY_BYTES,
            max_safety_frames: HARD_MAX_SAFETY_FRAMES,
            max_safety_bytes: HARD_MAX_SAFETY_BYTES,
            max_latch_bytes: 1_048_576,
            max_group_frames: HARD_MAX_ORDINARY_GROUP_FRAMES,
            max_group_bytes: HARD_MAX_ORDINARY_GROUP_BYTES,
            max_journal_events: HARD_MAX_JOURNAL_EVENTS,
            max_cold_bundle_bytes: HARD_MAX_COLD_BUNDLE_BYTES,
            max_publication_slots: 64,
            max_monitor_tickets_per_account: HARD_MAX_MONITOR_TICKETS_ACCOUNT,
            max_monitor_tickets_per_domain: HARD_MAX_MONITOR_TICKETS_DOMAIN,
            max_monitor_ticket_bytes: HARD_MAX_MONITOR_TICKET_BYTES,
        }
    }

    /// Validates configured ceilings.
    pub fn validate(&self) -> Result<(), UnpublishedWorkError> {
        let hard = Self::finite_domain();
        let checks = [
            (
                self.max_ordinary_frames,
                hard.max_ordinary_frames,
                "ordinaryFrames",
            ),
            (
                self.max_ordinary_bytes,
                hard.max_ordinary_bytes,
                "ordinaryBytes",
            ),
            (
                self.max_safety_frames,
                hard.max_safety_frames,
                "safetyFrames",
            ),
            (self.max_safety_bytes, hard.max_safety_bytes, "safetyBytes"),
            (self.max_group_frames, hard.max_group_frames, "groupFrames"),
            (self.max_group_bytes, hard.max_group_bytes, "groupBytes"),
            (
                self.max_journal_events,
                hard.max_journal_events,
                "journalEvents",
            ),
            (
                self.max_cold_bundle_bytes,
                hard.max_cold_bundle_bytes,
                "coldBundleBytes",
            ),
            (
                self.max_monitor_tickets_per_account,
                hard.max_monitor_tickets_per_account,
                "monitorTicketsAccount",
            ),
            (
                self.max_monitor_tickets_per_domain,
                hard.max_monitor_tickets_per_domain,
                "monitorTicketsDomain",
            ),
            (
                self.max_monitor_ticket_bytes,
                hard.max_monitor_ticket_bytes,
                "monitorTicketBytes",
            ),
        ];
        for (configured, hard_limit, field) in checks {
            if configured == 0 || configured > hard_limit {
                return Err(UnpublishedWorkError::MalformedInput(field));
            }
        }
        if self.max_latch_bytes == 0 || self.max_publication_slots == 0 {
            return Err(UnpublishedWorkError::MalformedInput("localReserveCaps"));
        }
        Ok(())
    }
}

/// Finite resource dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FiniteResource {
    /// Journal-event count.
    JournalEvents,
    /// Cold-bundle bytes.
    ColdBundleBytes,
}

impl FiniteResource {
    /// Stable machine-readable resource name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::JournalEvents => "journalEvents",
            Self::ColdBundleBytes => "coldBundleBytes",
        }
    }
}

/// Lane resource dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LaneResource {
    /// Frame count.
    Frames,
    /// Live unpublished bytes.
    UnpublishedBytes,
    /// Active object count.
    ActiveObjects,
}

impl LaneResource {
    /// Stable machine-readable resource name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Frames => "frames",
            Self::UnpublishedBytes => "unpublishedBytes",
            Self::ActiveObjects => "activeObjects",
        }
    }
}

/// A reserve-ledger failure. Payload bytes are never carried in errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnpublishedWorkError {
    /// Input is malformed or noncanonical; the static field names the invariant.
    MalformedInput(&'static str),
    /// Work other than the latch was offered before the durable latch allocation exists.
    ClosedLatchMissing,
    /// A lane ceiling would be exceeded.
    LaneLimitExceeded {
        /// Lane whose ceiling failed.
        lane: WorkLane,
        /// Resource dimension.
        resource: LaneResource,
        /// Configured limit.
        limit: u64,
        /// Current value.
        current: u64,
        /// Additional value requested.
        additional: u64,
    },
    /// A per-group finite-domain ceiling would be exceeded.
    GroupLimitExceeded {
        /// Resource dimension.
        resource: LaneResource,
        /// Configured limit.
        limit: u64,
        /// Actual requested value.
        actual: u64,
    },
    /// Monitor ticket bounds would be exceeded.
    MonitorLimitExceeded {
        /// Stable resource description.
        resource: &'static str,
        /// Configured limit.
        limit: u64,
        /// Current value.
        current: u64,
        /// Additional value requested.
        additional: u64,
    },
    /// No bounded publication slot is available.
    PublicationSlotsExhausted {
        /// Configured active slot limit.
        limit: u64,
    },
    /// Ordinary admission is inhibited because finite history use is at or above 90%.
    OrdinaryAdmissionInhibited {
        /// Highest finite-history usage percentage after projection.
        usage_percent: u64,
    },
    /// The finite hard horizon would be exceeded before signing.
    HistoryHorizonReached {
        /// First resource that would overflow.
        resource: FiniteResource,
        /// Configured hard horizon.
        limit: u64,
        /// Currently committed/reserved value.
        current: u64,
        /// Additional value requested.
        additional: u64,
    },
    /// Consumed headroom exceeds the pre-reserved headroom.
    HeadroomExceeded {
        /// Obligation being resolved.
        id: ObligationId,
        /// First exceeded component.
        field: &'static str,
    },
    /// The obligation identifier already exists with different content or state.
    ObligationConflict(ObligationId),
    /// No obligation exists for the supplied identifier.
    UnknownObligation(ObligationId),
    /// An exact retry reached an already terminal obligation.
    TerminalObligation(ObligationId),
    /// Recovery skipped the earliest unpaid obligation.
    RecoveryOrderViolation {
        /// Earliest unpaid obligation that must be reconciled first.
        expected: ObligationId,
        /// Obligation the caller attempted to reconcile.
        actual: ObligationId,
    },
    /// Durable ledger bytes are noncanonical, inconsistent or incomplete.
    LedgerCorrupted(&'static str),
    /// The bounded immutable event ledger is full.
    LedgerFull,
    /// Checked accounting arithmetic overflowed.
    AccountingOverflow,
    /// Storage failed or its exact preconditions were not met.
    Storage(StorageFailure),
    /// A core invariant was violated.
    Internal,
}

impl UnpublishedWorkError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_UNPUBLISHED_MALFORMED_INPUT",
            Self::ClosedLatchMissing => "ERR_UNPUBLISHED_CLOSED_LATCH_MISSING",
            Self::LaneLimitExceeded { .. } => "ERR_UNPUBLISHED_LANE_LIMIT",
            Self::GroupLimitExceeded { .. } => "ERR_UNPUBLISHED_GROUP_LIMIT",
            Self::MonitorLimitExceeded { .. } => "ERR_UNPUBLISHED_MONITOR_LIMIT",
            Self::PublicationSlotsExhausted { .. } => "ERR_UNPUBLISHED_PUBLICATION_SLOTS",
            Self::OrdinaryAdmissionInhibited { .. } => "ERR_UNPUBLISHED_ORDINARY_INHIBITED",
            Self::HistoryHorizonReached { .. } => "ERR_HISTORY_HORIZON_REACHED",
            Self::HeadroomExceeded { .. } => "ERR_UNPUBLISHED_HEADROOM_EXCEEDED",
            Self::ObligationConflict(_) => "ERR_UNPUBLISHED_OBLIGATION_CONFLICT",
            Self::UnknownObligation(_) => "ERR_UNPUBLISHED_UNKNOWN_OBLIGATION",
            Self::TerminalObligation(_) => "ERR_UNPUBLISHED_TERMINAL_OBLIGATION",
            Self::RecoveryOrderViolation { .. } => "ERR_UNPUBLISHED_RECOVERY_ORDER",
            Self::LedgerCorrupted(_) => "ERR_UNPUBLISHED_LEDGER_CORRUPTED",
            Self::LedgerFull => "ERR_HISTORY_HORIZON_REACHED",
            Self::AccountingOverflow => "ERR_RESOURCE_LIMIT",
            Self::Storage(_) => "ERR_STORAGE",
            Self::Internal => "ERR_INTERNAL",
        }
    }
}

impl fmt::Display for UnpublishedWorkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(field) => write!(f, "{}:{field}", self.code()),
            Self::ClosedLatchMissing => f.write_str(self.code()),
            Self::LaneLimitExceeded {
                lane,
                resource,
                limit,
                current,
                additional,
            } => write!(
                f,
                "{}:{}:{} current {current} additional {additional} limit {limit}",
                self.code(),
                lane.code(),
                resource.code()
            ),
            Self::GroupLimitExceeded {
                resource,
                limit,
                actual,
            } => write!(
                f,
                "{}:{} actual {actual} limit {limit}",
                self.code(),
                resource.code()
            ),
            Self::MonitorLimitExceeded {
                resource,
                limit,
                current,
                additional,
            } => write!(
                f,
                "{}:{resource} current {current} additional {additional} limit {limit}",
                self.code()
            ),
            Self::PublicationSlotsExhausted { limit } => {
                write!(f, "{}:limit {limit}", self.code())
            }
            Self::OrdinaryAdmissionInhibited { usage_percent } => {
                write!(f, "{}:{usage_percent}%", self.code())
            }
            Self::HistoryHorizonReached {
                resource,
                limit,
                current,
                additional,
            } => write!(
                f,
                "{}:{} current {current} additional {additional} limit {limit}",
                self.code(),
                resource.code()
            ),
            Self::HeadroomExceeded { id, field } => {
                write!(f, "{}:{id}:{field}", self.code())
            }
            Self::ObligationConflict(id)
            | Self::UnknownObligation(id)
            | Self::TerminalObligation(id) => write!(f, "{}:{id}", self.code()),
            Self::RecoveryOrderViolation { expected, actual } => {
                write!(f, "{}:expected {expected} actual {actual}", self.code())
            }
            Self::LedgerCorrupted(field) => write!(f, "{}:{field}", self.code()),
            Self::LedgerFull | Self::AccountingOverflow | Self::Internal => {
                f.write_str(self.code())
            }
            Self::Storage(failure) => write!(f, "{}:{failure}", self.code()),
        }
    }
}

impl std::error::Error for UnpublishedWorkError {}

impl From<StorageFailure> for UnpublishedWorkError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

/// Reservation input stored before signing/scheduling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObligationInput {
    /// Idempotent obligation identifier.
    pub id: ObligationId,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Account primarily responsible for monitor/ticket accounting.
    pub account: [u8; 16],
    /// Caller-controlled monotone generation for conflict detection.
    pub generation: u64,
    /// Kind of work.
    pub kind: ObligationKind,
    /// Direct charge for the work itself.
    pub direct: WorkCharge,
    /// Worst-case headroom pre-reserved before acknowledgement.
    pub headroom: HeadroomCharge,
}

/// A durable active reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkReservation {
    /// Obligation identifier.
    pub id: ObligationId,
    /// Authority domain durably bound to the obligation.
    pub domain: [u8; 16],
    /// Account durably bound to the obligation.
    pub account: [u8; 16],
    /// Obligation kind.
    pub kind: ObligationKind,
    /// Lane charged by the direct work.
    pub lane: WorkLane,
    /// Reserve-ledger sequence.
    pub sequence: u64,
    /// Direct charge.
    pub direct: WorkCharge,
    /// Pre-reserved headroom.
    pub headroom: HeadroomCharge,
}

/// Resolution outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResolutionOutcome {
    /// Reserved work became durable.
    Committed,
    /// Reserved unpublished work was verifiably abandoned.
    Aborted,
}

/// Result of committing or aborting an obligation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkResolution {
    /// Obligation identifier.
    pub id: ObligationId,
    /// Resolution generation.
    pub generation: u64,
    /// Outcome.
    pub outcome: ResolutionOutcome,
    /// Headroom actually consumed.
    pub consumed: HeadroomCharge,
    /// Whether this exact terminal transition had already been persisted.
    pub already_resolved: bool,
}

/// Current finite-horizon status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HorizonStatus {
    /// Already committed usage.
    pub committed: FiniteHistoryUsage,
    /// Committed plus all active direct and headroom reservations.
    pub projected: FiniteHistoryUsage,
    /// Journal-event usage percent against the configured horizon.
    pub journal_percent: u64,
    /// Cold-bundle usage percent against the configured horizon.
    pub bytes_percent: u64,
    /// Whether usage reached the 75% warning threshold.
    pub warning: bool,
    /// Whether ordinary admission is inhibited at 90% or above.
    pub ordinary_inhibited: bool,
    /// Whether the hard horizon is reached.
    pub horizon_reached: bool,
}

/// Recovery evidence reconstructed from the immutable ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnpublishedRecoveryReport {
    /// Number of ledger events replayed.
    pub events_replayed: u64,
    /// Active obligations in reserve order.
    pub active_obligations: Vec<ObligationId>,
    /// Committed obligations in identifier order.
    pub committed_obligations: Vec<ObligationId>,
    /// Aborted obligations in identifier order.
    pub aborted_obligations: Vec<ObligationId>,
    /// Earliest unpaid active obligation.
    pub earliest_unpaid: Option<ObligationId>,
    /// Whether a durable latch allocation exists.
    pub latch_present: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct LaneUsage {
    frames: u64,
    unpublished_bytes: u64,
}

impl LaneUsage {
    fn add(&mut self, frames: u64, bytes: u64) -> Result<(), UnpublishedWorkError> {
        self.frames = checked_add_u64(self.frames, frames)?;
        self.unpublished_bytes = checked_add_u64(self.unpublished_bytes, bytes)?;
        Ok(())
    }

    fn subtract(&mut self, frames: u64, bytes: u64) -> Result<(), UnpublishedWorkError> {
        self.frames = checked_sub_u64(self.frames, frames)?;
        self.unpublished_bytes = checked_sub_u64(self.unpublished_bytes, bytes)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObligationStatus {
    Active,
    Committed,
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObligationRecord {
    stored: StoredObligation,
    reservation: WorkReservation,
    status: ObligationStatus,
    terminal_generation: Option<u64>,
    consumed: Option<HeadroomCharge>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredObligation {
    id: ObligationId,
    domain: [u8; 16],
    account: [u8; 16],
    generation: u64,
    kind: ObligationKind,
    direct: WorkCharge,
    headroom: HeadroomCharge,
}

impl StoredObligation {
    fn from_input(input: &ObligationInput) -> Self {
        Self {
            id: input.id,
            domain: input.domain,
            account: input.account,
            generation: input.generation,
            kind: input.kind,
            direct: input.direct,
            headroom: input.headroom,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LedgerEvent {
    Reserve {
        sequence: u64,
        stored: Box<StoredObligation>,
    },
    Resolve {
        sequence: u64,
        id: ObligationId,
        generation: u64,
        outcome: ResolutionOutcome,
        consumed: HeadroomCharge,
    },
}

impl LedgerEvent {
    const fn sequence(&self) -> u64 {
        match self {
            Self::Reserve { sequence, .. } | Self::Resolve { sequence, .. } => *sequence,
        }
    }
}

fn encode_charge(out: &mut Vec<u8>, charge: &WorkCharge) {
    put_u64(out, charge.journal_frames);
    put_u64(out, charge.event_bytes);
    put_u64(out, charge.referenced_bytes);
    put_u64(out, charge.proof_replay_bytes);
    put_u64(out, charge.history_bytes);
}

fn decode_charge(reader: &mut Reader<'_>) -> Result<WorkCharge, UnpublishedWorkError> {
    let mut u = || {
        reader
            .u64()
            .map_err(|_| UnpublishedWorkError::LedgerCorrupted("truncated charge"))
    };
    Ok(WorkCharge {
        journal_frames: u()?,
        event_bytes: u()?,
        referenced_bytes: u()?,
        proof_replay_bytes: u()?,
        history_bytes: u()?,
    })
}

fn encode_headroom(out: &mut Vec<u8>, headroom: &HeadroomCharge) {
    encode_charge(out, &headroom.safety);
    encode_charge(out, &headroom.settlement);
    encode_charge(out, &headroom.idle);
    encode_charge(out, &headroom.monitor);
}

fn decode_headroom(reader: &mut Reader<'_>) -> Result<HeadroomCharge, UnpublishedWorkError> {
    Ok(HeadroomCharge {
        safety: decode_charge(reader)?,
        settlement: decode_charge(reader)?,
        idle: decode_charge(reader)?,
        monitor: decode_charge(reader)?,
    })
}

fn put_fixed_16(out: &mut Vec<u8>, bytes: &[u8; 16]) -> Result<(), UnpublishedWorkError> {
    put_b(out, bytes).map_err(|_| UnpublishedWorkError::Internal)
}

fn fixed_16(reader: &mut Reader<'_>, what: &'static str) -> Result<[u8; 16], UnpublishedWorkError> {
    let span = reader
        .b_exact(16)
        .map_err(|_| UnpublishedWorkError::LedgerCorrupted(what))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(span.bytes);
    Ok(out)
}

fn encode_stored(out: &mut Vec<u8>, stored: &StoredObligation) -> Result<(), UnpublishedWorkError> {
    put_fixed_16(out, stored.id.as_bytes())?;
    put_fixed_16(out, &stored.domain)?;
    put_fixed_16(out, &stored.account)?;
    put_u64(out, stored.generation);
    put_u64(out, stored.kind.wire());
    encode_charge(out, &stored.direct);
    encode_headroom(out, &stored.headroom);
    Ok(())
}

fn decode_stored(reader: &mut Reader<'_>) -> Result<StoredObligation, UnpublishedWorkError> {
    let id_bytes = fixed_16(reader, "obligation id")?;
    let domain = fixed_16(reader, "domain")?;
    let account = fixed_16(reader, "account")?;
    let generation = reader
        .u64()
        .map_err(|_| UnpublishedWorkError::LedgerCorrupted("generation"))?;
    let kind_wire = reader
        .u64()
        .map_err(|_| UnpublishedWorkError::LedgerCorrupted("kind"))?;
    let kind = ObligationKind::from_wire(kind_wire)
        .ok_or(UnpublishedWorkError::LedgerCorrupted("kind"))?;
    let direct = decode_charge(reader)?;
    let headroom = decode_headroom(reader)?;
    Ok(StoredObligation {
        id: ObligationId::from_array(id_bytes),
        domain,
        account,
        generation,
        kind,
        direct,
        headroom,
    })
}

fn encode_event(event: &LedgerEvent) -> Result<Vec<u8>, UnpublishedWorkError> {
    let mut out = Vec::new();
    out.extend_from_slice(LEDGER_MAGIC);
    put_u64(&mut out, event.sequence());
    match event {
        LedgerEvent::Reserve { stored, .. } => {
            put_u64(&mut out, EVENT_RESERVE);
            encode_stored(&mut out, stored)?;
        }
        LedgerEvent::Resolve {
            id,
            generation,
            outcome,
            consumed,
            ..
        } => {
            put_u64(
                &mut out,
                match outcome {
                    ResolutionOutcome::Committed => EVENT_COMMIT,
                    ResolutionOutcome::Aborted => EVENT_ABORT,
                },
            );
            put_fixed_16(&mut out, id.as_bytes())?;
            put_u64(&mut out, *generation);
            encode_headroom(&mut out, consumed);
        }
    }
    if out.len() > MAX_LEDGER_EVENT_BYTES {
        return Err(UnpublishedWorkError::LedgerFull);
    }
    Ok(out)
}

fn decode_event(bytes: &[u8]) -> Result<LedgerEvent, UnpublishedWorkError> {
    if bytes.len() > MAX_LEDGER_EVENT_BYTES {
        return Err(UnpublishedWorkError::LedgerCorrupted("oversized event"));
    }
    let mut reader = Reader::new(bytes);
    reader
        .tag(LEDGER_MAGIC)
        .map_err(|_| UnpublishedWorkError::LedgerCorrupted("magic"))?;
    let sequence = reader
        .u64()
        .map_err(|_| UnpublishedWorkError::LedgerCorrupted("sequence"))?;
    let kind = reader
        .u64_in(&[EVENT_RESERVE, EVENT_COMMIT, EVENT_ABORT])
        .map_err(|_| UnpublishedWorkError::LedgerCorrupted("event kind"))?;
    let event = if kind == EVENT_RESERVE {
        LedgerEvent::Reserve {
            sequence,
            stored: Box::new(decode_stored(&mut reader)?),
        }
    } else {
        let id_bytes = fixed_16(&mut reader, "terminal obligation id")?;
        let generation = reader
            .u64()
            .map_err(|_| UnpublishedWorkError::LedgerCorrupted("terminal generation"))?;
        let consumed = decode_headroom(&mut reader)?;
        LedgerEvent::Resolve {
            sequence,
            id: ObligationId::from_array(id_bytes),
            generation,
            outcome: if kind == EVENT_COMMIT {
                ResolutionOutcome::Committed
            } else {
                ResolutionOutcome::Aborted
            },
            consumed,
        }
    };
    reader
        .finish()
        .map_err(|_| UnpublishedWorkError::LedgerCorrupted("trailing bytes"))?;
    if encode_event(&event)? != bytes {
        return Err(UnpublishedWorkError::LedgerCorrupted("noncanonical event"));
    }
    Ok(event)
}

#[derive(Debug, Clone, Copy, Default)]
struct AccountingState {
    ordinary: LaneUsage,
    safety: LaneUsage,
    latch_bytes: u64,
    active_finite: FiniteHistoryUsage,
    committed: FiniteHistoryUsage,
}

impl AccountingState {
    fn add_active(
        &mut self,
        kind: ObligationKind,
        direct: &WorkCharge,
        headroom: &HeadroomCharge,
    ) -> Result<(), UnpublishedWorkError> {
        let direct_unpublished = direct.unpublished_bytes()?;
        match kind.lane() {
            WorkLane::Ordinary => self
                .ordinary
                .add(direct.journal_frames, direct_unpublished)?,
            WorkLane::Safety => self.safety.add(direct.journal_frames, direct_unpublished)?,
            WorkLane::Latch => {
                self.latch_bytes = checked_add_u64(self.latch_bytes, direct_unpublished)?;
            }
            WorkLane::Idle | WorkLane::Monitor | WorkLane::Settlement => {}
        }
        let safety_headroom_unpublished = headroom.safety.unpublished_bytes()?;
        self.safety
            .add(headroom.safety.journal_frames, safety_headroom_unpublished)?;
        let direct_finite = direct.finite_usage()?;
        self.active_finite.add_assign(&direct_finite)?;
        let headroom_finite = headroom.total()?.finite_usage()?;
        self.active_finite.add_assign(&headroom_finite)?;
        Ok(())
    }

    fn remove_active(
        &mut self,
        kind: ObligationKind,
        direct: &WorkCharge,
        headroom: &HeadroomCharge,
    ) -> Result<(), UnpublishedWorkError> {
        let direct_unpublished = direct.unpublished_bytes()?;
        match kind.lane() {
            WorkLane::Ordinary => self
                .ordinary
                .subtract(direct.journal_frames, direct_unpublished)?,
            WorkLane::Safety => self
                .safety
                .subtract(direct.journal_frames, direct_unpublished)?,
            WorkLane::Latch => {
                self.latch_bytes = checked_sub_u64(self.latch_bytes, direct_unpublished)?;
            }
            WorkLane::Idle | WorkLane::Monitor | WorkLane::Settlement => {}
        }
        let safety_headroom_unpublished = headroom.safety.unpublished_bytes()?;
        self.safety
            .subtract(headroom.safety.journal_frames, safety_headroom_unpublished)?;
        let direct_finite = direct.finite_usage()?;
        self.active_finite.subtract_from(&direct_finite)?;
        let headroom_finite = headroom.total()?.finite_usage()?;
        self.active_finite.subtract_from(&headroom_finite)?;
        Ok(())
    }

    fn add_committed(
        &mut self,
        direct: &WorkCharge,
        consumed: &HeadroomCharge,
    ) -> Result<(), UnpublishedWorkError> {
        let direct_finite = direct.finite_usage()?;
        self.committed.add_assign(&direct_finite)?;
        let consumed_finite = consumed.total()?.finite_usage()?;
        self.committed.add_assign(&consumed_finite)
    }

    fn add_consumed_only(&mut self, consumed: &HeadroomCharge) -> Result<(), UnpublishedWorkError> {
        let consumed_finite = consumed.total()?.finite_usage()?;
        self.committed.add_assign(&consumed_finite)
    }

    fn projected(&self) -> Result<FiniteHistoryUsage, UnpublishedWorkError> {
        let mut projected = self.committed;
        projected.add_assign(&self.active_finite)?;
        Ok(projected)
    }
}

/// Durable scheduler reserve ledger for unpublished finite-domain work.
#[derive(Debug, Clone)]
pub struct UnpublishedWorkLedger<S> {
    storage: S,
    limits: UnpublishedWorkLimits,
    records: BTreeMap<ObligationId, ObligationRecord>,
    accounting: BTreeMap<[u8; 16], AccountingState>,
    next_sequence: u64,
}

impl<S: StorageFs> UnpublishedWorkLedger<S> {
    /// Recovers the append-only ledger. `baseline` is the independently verified
    /// finite-history usage before this reserve ledger's first event.
    pub fn recover(
        storage: S,
        limits: UnpublishedWorkLimits,
        baselines: BTreeMap<[u8; 16], FiniteHistoryUsage>,
    ) -> Result<(Self, UnpublishedRecoveryReport), UnpublishedWorkError> {
        Self::recover_with_max_events(storage, limits, baselines, MAX_LEDGER_EVENTS)
    }

    fn recover_with_max_events(
        storage: S,
        limits: UnpublishedWorkLimits,
        baselines: BTreeMap<[u8; 16], FiniteHistoryUsage>,
        max_events: u64,
    ) -> Result<(Self, UnpublishedRecoveryReport), UnpublishedWorkError> {
        limits.validate()?;
        let mut ledger = Self {
            storage,
            limits,
            records: BTreeMap::new(),
            accounting: baselines
                .into_iter()
                .map(|(domain, committed)| {
                    (
                        domain,
                        AccountingState {
                            committed,
                            ..AccountingState::default()
                        },
                    )
                })
                .collect(),
            next_sequence: 0,
        };
        let mut report = UnpublishedRecoveryReport::default();
        let ledger_dir = ledger_dir_path()?;
        let max_listed = usize::try_from(max_events)
            .ok()
            .and_then(|limit| limit.checked_add(1))
            .ok_or(UnpublishedWorkError::Internal)?;
        let mut scratch = Vec::new();

        if let Some(paths) = ledger.storage.list_prefix(&ledger_dir, max_listed)? {
            let mut listed = BTreeMap::new();
            for path in paths {
                let sequence = parse_event_sequence(&path, max_events)?;
                if listed.insert(sequence, path).is_some() {
                    return Err(UnpublishedWorkError::LedgerCorrupted(
                        "duplicate event path",
                    ));
                }
            }
            let mut expected_sequence = 0u64;
            for (sequence, path) in listed {
                if sequence != expected_sequence {
                    return Err(UnpublishedWorkError::LedgerCorrupted(
                        "non-prefix event sequence",
                    ));
                }
                if sequence == max_events {
                    return Err(UnpublishedWorkError::LedgerFull);
                }
                let Some(bytes) =
                    read_optional_object_with_scratch(&mut ledger.storage, &path, &mut scratch)?
                else {
                    return Err(UnpublishedWorkError::Storage(StorageFailure::NotFound));
                };
                let event = decode_event(&bytes)?;
                if event.sequence() != sequence {
                    return Err(UnpublishedWorkError::LedgerCorrupted("sequence mismatch"));
                }
                ledger.apply_event(event)?;
                report.events_replayed = checked_add_u64(report.events_replayed, 1)?;
                expected_sequence = checked_add_u64(sequence, 1)?;
                ledger.next_sequence = expected_sequence;
            }
        } else {
            // Adapter does not support bounded prefix listing. Probe the entire finite
            // namespace, including the overflow sentinel, using `stat` before reading
            // so missing paths do not allocate read buffers and any surviving suffix
            // still fails closed.
            let mut gap = false;
            for sequence in 0..=max_events {
                let path = event_path(sequence)?;
                match ledger.storage.stat(&path) {
                    Ok(_) => {}
                    Err(StorageFailure::NotFound) => {
                        gap = true;
                        continue;
                    }
                    Err(failure) => return Err(UnpublishedWorkError::Storage(failure)),
                }
                if gap {
                    return Err(UnpublishedWorkError::LedgerCorrupted(
                        "non-prefix event sequence",
                    ));
                }
                if sequence == max_events {
                    return Err(UnpublishedWorkError::LedgerFull);
                }
                let Some(bytes) =
                    read_optional_object_with_scratch(&mut ledger.storage, &path, &mut scratch)?
                else {
                    return Err(UnpublishedWorkError::Storage(StorageFailure::NotFound));
                };
                let event = decode_event(&bytes)?;
                if event.sequence() != sequence {
                    return Err(UnpublishedWorkError::LedgerCorrupted("sequence mismatch"));
                }
                ledger.apply_event(event)?;
                report.events_replayed = checked_add_u64(report.events_replayed, 1)?;
                ledger.next_sequence = checked_add_u64(sequence, 1)?;
            }
        }
        if report.events_replayed > 0 {
            ledger.storage.sync_dir(&ledger_dir)?;
        }
        report.active_obligations = ledger.active_by_sequence();
        for (id, record) in &ledger.records {
            match record.status {
                ObligationStatus::Committed => report.committed_obligations.push(*id),
                ObligationStatus::Aborted => report.aborted_obligations.push(*id),
                ObligationStatus::Active => {}
            }
        }
        report.earliest_unpaid = ledger.earliest_unpaid();
        report.latch_present = ledger.latch_present();
        Ok((ledger, report))
    }

    /// Borrows the storage adapter.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Consumes the ledger and returns the storage adapter.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Returns a reservation when present.
    pub fn reservation(&self, id: ObligationId) -> Option<&WorkReservation> {
        self.records.get(&id).map(|record| &record.reservation)
    }

    /// Read-only validation of the exact commit the caller intends to persist.
    ///
    /// This performs the reservation, headroom and terminal-idempotence checks
    /// of [`UnpublishedWorkLedger::commit`] without accounting or storage
    /// mutation. Active reservations remain subject to the later durable CAS;
    /// exact terminal retries are accepted before that final idempotent write.
    pub fn check_commit_preflight(
        &self,
        reservation: &WorkReservation,
        generation: u64,
        consumed: HeadroomCharge,
    ) -> Result<(), UnpublishedWorkError> {
        self.check_commit_preflight_inner(reservation, generation, consumed, false)
    }

    /// Read-only validation of a commit whose group has not yet published.
    ///
    /// Unlike an exact retry, first publication may not reuse a terminal
    /// obligation: the terminal record can only belong to a group that already
    /// became durable. The reservation must therefore still be active.
    pub fn check_first_commit_preflight(
        &self,
        reservation: &WorkReservation,
        generation: u64,
        consumed: HeadroomCharge,
    ) -> Result<(), UnpublishedWorkError> {
        self.check_commit_preflight_inner(reservation, generation, consumed, true)
    }

    fn check_commit_preflight_inner(
        &self,
        reservation: &WorkReservation,
        generation: u64,
        consumed: HeadroomCharge,
        require_active: bool,
    ) -> Result<(), UnpublishedWorkError> {
        consumed.validate()?;
        let Some(record) = self.records.get(&reservation.id) else {
            return Err(UnpublishedWorkError::UnknownObligation(reservation.id));
        };
        if record.reservation != *reservation {
            return Err(UnpublishedWorkError::ObligationConflict(reservation.id));
        }
        if let Some(field) = consumed.excess(&record.stored.headroom) {
            return Err(UnpublishedWorkError::HeadroomExceeded {
                id: reservation.id,
                field,
            });
        }
        match record.status {
            ObligationStatus::Active => Ok(()),
            ObligationStatus::Committed | ObligationStatus::Aborted if require_active => {
                Err(UnpublishedWorkError::TerminalObligation(reservation.id))
            }
            ObligationStatus::Committed
                if record.terminal_generation == Some(generation)
                    && record.consumed == Some(consumed) =>
            {
                Ok(())
            }
            ObligationStatus::Committed | ObligationStatus::Aborted => {
                Err(UnpublishedWorkError::ObligationConflict(reservation.id))
            }
        }
    }

    /// Whether any domain has a completed durable latch allocation.
    pub fn latch_present(&self) -> bool {
        self.records.values().any(|record| {
            record.stored.kind == ObligationKind::ClosedLatch
                && record.status != ObligationStatus::Aborted
        })
    }

    /// Whether this domain has a completed durable latch allocation.
    pub fn domain_latch_present(&self, domain: [u8; 16]) -> bool {
        self.records.values().any(|record| {
            record.stored.domain == domain
                && record.stored.kind == ObligationKind::ClosedLatch
                && record.status != ObligationStatus::Aborted
        })
    }

    /// Active obligations in reserve order.
    pub fn active_by_sequence(&self) -> Vec<ObligationId> {
        let mut active = self
            .records
            .values()
            .filter(|record| matches!(record.status, ObligationStatus::Active))
            .collect::<Vec<_>>();
        active.sort_by_key(|record| record.reservation.sequence);
        active.iter().map(|record| record.reservation.id).collect()
    }

    /// Earliest still-unpaid obligation in reserve order.
    pub fn earliest_unpaid(&self) -> Option<ObligationId> {
        self.active_by_sequence().first().copied()
    }

    /// Current finite-horizon status, including all active reservations.
    pub fn horizon_status(&self, domain: [u8; 16]) -> Result<HorizonStatus, UnpublishedWorkError> {
        let accounting = self.accounting.get(&domain).copied().unwrap_or_default();
        let committed = accounting.committed;
        let projected = accounting.projected()?;
        let journal_percent = percent(projected.journal_events, self.limits.max_journal_events);
        let bytes_percent = percent(
            projected.cold_bundle_bytes,
            self.limits.max_cold_bundle_bytes,
        );
        let highest = journal_percent.max(bytes_percent);
        Ok(HorizonStatus {
            committed,
            projected,
            journal_percent,
            bytes_percent,
            warning: highest >= HISTORY_WARNING_PERCENT,
            ordinary_inhibited: highest >= ORDINARY_INHIBIT_PERCENT,
            horizon_reached: highest >= HISTORY_HARD_PERCENT,
        })
    }

    /// Gate that must pass immediately before signing work covered by `id`.
    ///
    /// A successful reserve has already been created and directory-synchronized.
    /// This check is deliberately small and deterministic: unknown or terminal
    /// obligations have no signing authority.
    pub fn check_signing_gate(&self, id: ObligationId) -> Result<(), UnpublishedWorkError> {
        let Some(record) = self.records.get(&id) else {
            return Err(UnpublishedWorkError::UnknownObligation(id));
        };
        if record.stored.kind != ObligationKind::ClosedLatch
            && !self.domain_latch_present(record.stored.domain)
        {
            return Err(UnpublishedWorkError::ClosedLatchMissing);
        }
        if matches!(record.status, ObligationStatus::Active) {
            Ok(())
        } else {
            Err(UnpublishedWorkError::TerminalObligation(id))
        }
    }

    /// Atomically validates, budgets and durably records a reservation before
    /// signing or scheduling the represented work. No storage mutation occurs
    /// when validation fails. Exact active retries converge without appending;
    /// the same ID with different content is a conflict, and terminal IDs are
    /// never recycled inside the bounded domain.
    pub fn reserve(
        &mut self,
        input: ObligationInput,
    ) -> Result<WorkReservation, UnpublishedWorkError> {
        input.direct.validate_nonzero()?;
        input.headroom.validate()?;
        let stored = StoredObligation::from_input(&input);
        if let Some(existing) = self.records.get(&input.id) {
            if existing.stored == stored {
                return match existing.status {
                    ObligationStatus::Active => Ok(existing.reservation.clone()),
                    ObligationStatus::Committed | ObligationStatus::Aborted => {
                        Err(UnpublishedWorkError::TerminalObligation(input.id))
                    }
                };
            }
            return Err(UnpublishedWorkError::ObligationConflict(input.id));
        }
        let active_count = u64::try_from(self.active_by_sequence().len())
            .map_err(|_| UnpublishedWorkError::AccountingOverflow)?;
        if !has_terminal_event_capacity(self.next_sequence, active_count) {
            return Err(UnpublishedWorkError::LedgerFull);
        }
        self.check_prerequisites(&stored)?;
        let projected_accounting = self.check_admission(&stored, self.limits, true)?;
        let event = LedgerEvent::Reserve {
            sequence: self.next_sequence,
            stored: Box::new(stored.clone()),
        };
        let bytes = encode_event(&event)?;
        self.append_encoded_event(&bytes)?;
        self.accounting.insert(stored.domain, projected_accounting);
        let reservation = WorkReservation {
            id: input.id,
            domain: input.domain,
            account: input.account,
            kind: input.kind,
            lane: input.kind.lane(),
            sequence: event.sequence(),
            direct: input.direct,
            headroom: input.headroom,
        };
        self.records.insert(
            input.id,
            ObligationRecord {
                stored,
                reservation: reservation.clone(),
                status: ObligationStatus::Active,
                terminal_generation: None,
                consumed: None,
            },
        );
        Ok(reservation)
    }

    /// Durably records that the complete reserved work became durable.
    /// `consumed` is the actually used headroom; unused pre-reservation is
    /// released. Direct history is charged because the work committed.
    pub fn commit(
        &mut self,
        id: ObligationId,
        generation: u64,
        consumed: HeadroomCharge,
    ) -> Result<WorkResolution, UnpublishedWorkError> {
        self.resolve(id, generation, consumed, ResolutionOutcome::Committed)
    }

    /// Durably records verified abandonment of unpublished work. Direct
    /// unpublished capacity is released and direct history is not charged;
    /// incurred/consumed headroom is never refunded.
    pub fn abort(
        &mut self,
        id: ObligationId,
        generation: u64,
        consumed: HeadroomCharge,
    ) -> Result<WorkResolution, UnpublishedWorkError> {
        self.resolve(id, generation, consumed, ResolutionOutcome::Aborted)
    }

    /// Recovery-lane resolution. The earliest still-unpaid obligation must be
    /// reconciled first; skipping it fails before storage mutation.
    pub fn reconcile_recovery(
        &mut self,
        id: ObligationId,
        generation: u64,
        consumed: HeadroomCharge,
        outcome: ResolutionOutcome,
    ) -> Result<WorkResolution, UnpublishedWorkError> {
        if let Some(expected) = self.earliest_unpaid() {
            if expected != id {
                return Err(UnpublishedWorkError::RecoveryOrderViolation {
                    expected,
                    actual: id,
                });
            }
        }
        self.resolve(id, generation, consumed, outcome)
    }

    fn check_prerequisites(&self, stored: &StoredObligation) -> Result<(), UnpublishedWorkError> {
        stored.direct.validate_nonzero()?;
        stored.headroom.validate()?;
        if stored.kind == ObligationKind::ClosedLatch {
            if self.records.values().any(|record| {
                record.stored.domain == stored.domain
                    && record.stored.kind == ObligationKind::ClosedLatch
                    && record.status != ObligationStatus::Aborted
            }) {
                return Err(UnpublishedWorkError::MalformedInput(
                    "duplicate domain latch",
                ));
            }
        } else if !self.domain_latch_present(stored.domain) {
            return Err(UnpublishedWorkError::ClosedLatchMissing);
        }
        Ok(())
    }

    fn check_admission(
        &self,
        stored: &StoredObligation,
        limits: UnpublishedWorkLimits,
        inhibit_ordinary: bool,
    ) -> Result<AccountingState, UnpublishedWorkError> {
        let accounting = self
            .accounting
            .get(&stored.domain)
            .copied()
            .unwrap_or_default();
        let direct_unpublished = stored.direct.unpublished_bytes()?;
        if stored.kind == ObligationKind::OrdinaryGroup {
            if stored.direct.journal_frames > limits.max_group_frames {
                return Err(UnpublishedWorkError::GroupLimitExceeded {
                    resource: LaneResource::Frames,
                    limit: limits.max_group_frames,
                    actual: stored.direct.journal_frames,
                });
            }
            if direct_unpublished > limits.max_group_bytes {
                return Err(UnpublishedWorkError::GroupLimitExceeded {
                    resource: LaneResource::UnpublishedBytes,
                    limit: limits.max_group_bytes,
                    actual: direct_unpublished,
                });
            }
        }
        if stored.kind == ObligationKind::MonitorTicket {
            self.check_monitor(stored, direct_unpublished, limits)?;
        }
        if stored.kind == ObligationKind::IdlePublicationPair {
            self.check_idle(stored, limits)?;
        }

        let mut projected = accounting;
        projected.add_active(stored.kind, &stored.direct, &stored.headroom)?;
        match stored.kind.lane() {
            WorkLane::Ordinary => check_lane(
                WorkLane::Ordinary,
                accounting.ordinary,
                projected.ordinary,
                limits.max_ordinary_frames,
                limits.max_ordinary_bytes,
            )?,
            WorkLane::Safety => check_lane(
                WorkLane::Safety,
                accounting.safety,
                projected.safety,
                limits.max_safety_frames,
                limits.max_safety_bytes,
            )?,
            WorkLane::Latch => {
                if projected.latch_bytes > limits.max_latch_bytes {
                    return Err(UnpublishedWorkError::LaneLimitExceeded {
                        lane: WorkLane::Latch,
                        resource: LaneResource::UnpublishedBytes,
                        limit: limits.max_latch_bytes,
                        current: accounting.latch_bytes,
                        additional: direct_unpublished,
                    });
                }
            }
            WorkLane::Idle | WorkLane::Monitor | WorkLane::Settlement => {}
        }
        // Safety headroom is lane capacity even when the direct work is ordinary.
        if stored.kind.lane() != WorkLane::Safety {
            check_lane(
                WorkLane::Safety,
                accounting.safety,
                projected.safety,
                limits.max_safety_frames,
                limits.max_safety_bytes,
            )?;
        }

        let current = accounting.projected()?;
        let additional_direct = stored.direct.finite_usage()?;
        let additional_headroom = stored.headroom.total()?.finite_usage()?;
        let mut additional = additional_direct;
        additional.add_assign(&additional_headroom)?;
        let mut projected_finite = current;
        projected_finite.add_assign(&additional)?;
        check_finite(
            FiniteResource::JournalEvents,
            current.journal_events,
            additional.journal_events,
            projected_finite.journal_events,
            limits.max_journal_events,
        )?;
        check_finite(
            FiniteResource::ColdBundleBytes,
            current.cold_bundle_bytes,
            additional.cold_bundle_bytes,
            projected_finite.cold_bundle_bytes,
            limits.max_cold_bundle_bytes,
        )?;
        if stored.kind == ObligationKind::OrdinaryGroup {
            let journal_percent =
                percent(projected_finite.journal_events, limits.max_journal_events);
            let bytes_percent = percent(
                projected_finite.cold_bundle_bytes,
                limits.max_cold_bundle_bytes,
            );
            let usage_percent = journal_percent.max(bytes_percent);
            if inhibit_ordinary && usage_percent >= ORDINARY_INHIBIT_PERCENT {
                return Err(UnpublishedWorkError::OrdinaryAdmissionInhibited { usage_percent });
            }
        }
        Ok(projected)
    }

    fn check_monitor(
        &self,
        stored: &StoredObligation,
        direct_unpublished: u64,
        limits: UnpublishedWorkLimits,
    ) -> Result<(), UnpublishedWorkError> {
        if direct_unpublished > limits.max_monitor_ticket_bytes {
            return Err(UnpublishedWorkError::MonitorLimitExceeded {
                resource: "ticketBytes",
                limit: limits.max_monitor_ticket_bytes,
                current: 0,
                additional: direct_unpublished,
            });
        }
        let mut domain_count = 0u64;
        let mut account_count = 0u64;
        for record in self.records.values() {
            if record.stored.kind == ObligationKind::MonitorTicket
                && matches!(record.status, ObligationStatus::Active)
                && record.stored.domain == stored.domain
            {
                domain_count = checked_add_u64(domain_count, 1)?;
                if record.stored.account == stored.account {
                    account_count = checked_add_u64(account_count, 1)?;
                }
            }
        }
        if account_count >= limits.max_monitor_tickets_per_account {
            return Err(UnpublishedWorkError::MonitorLimitExceeded {
                resource: "ticketsPerAccount",
                limit: limits.max_monitor_tickets_per_account,
                current: account_count,
                additional: 1,
            });
        }
        if domain_count >= limits.max_monitor_tickets_per_domain {
            return Err(UnpublishedWorkError::MonitorLimitExceeded {
                resource: "ticketsPerDomain",
                limit: limits.max_monitor_tickets_per_domain,
                current: domain_count,
                additional: 1,
            });
        }
        Ok(())
    }

    fn check_idle(
        &self,
        stored: &StoredObligation,
        limits: UnpublishedWorkLimits,
    ) -> Result<(), UnpublishedWorkError> {
        let mut active_slots = 0u64;
        for record in self.records.values() {
            if record.stored.kind == ObligationKind::IdlePublicationPair
                && matches!(record.status, ObligationStatus::Active)
            {
                active_slots = checked_add_u64(active_slots, 1)?;
                if record.stored.domain == stored.domain {
                    return Err(UnpublishedWorkError::PublicationSlotsExhausted {
                        limit: limits.max_publication_slots,
                    });
                }
            }
        }
        if active_slots >= limits.max_publication_slots {
            return Err(UnpublishedWorkError::PublicationSlotsExhausted {
                limit: limits.max_publication_slots,
            });
        }
        Ok(())
    }

    fn resolve(
        &mut self,
        id: ObligationId,
        generation: u64,
        consumed: HeadroomCharge,
        outcome: ResolutionOutcome,
    ) -> Result<WorkResolution, UnpublishedWorkError> {
        consumed.validate()?;
        let Some(record) = self.records.get(&id) else {
            return Err(UnpublishedWorkError::UnknownObligation(id));
        };
        if let Some(field) = consumed.excess(&record.stored.headroom) {
            return Err(UnpublishedWorkError::HeadroomExceeded { id, field });
        }
        let terminal_status = match outcome {
            ResolutionOutcome::Committed => ObligationStatus::Committed,
            ResolutionOutcome::Aborted => ObligationStatus::Aborted,
        };
        if record.status == terminal_status {
            if record.terminal_generation == Some(generation) && record.consumed == Some(consumed) {
                return Ok(WorkResolution {
                    id,
                    generation,
                    outcome,
                    consumed,
                    already_resolved: true,
                });
            }
            return Err(UnpublishedWorkError::ObligationConflict(id));
        }
        if !matches!(record.status, ObligationStatus::Active) {
            return Err(UnpublishedWorkError::ObligationConflict(id));
        }
        if outcome == ResolutionOutcome::Aborted
            && record.stored.kind == ObligationKind::ClosedLatch
            && self.records.values().any(|dependent| {
                dependent.stored.domain == record.stored.domain
                    && dependent.stored.kind != ObligationKind::ClosedLatch
                    && dependent.status == ObligationStatus::Active
            })
        {
            return Err(UnpublishedWorkError::MalformedInput(
                "active work depends on the closed latch",
            ));
        }
        if self.next_sequence >= MAX_LEDGER_EVENTS {
            return Err(UnpublishedWorkError::LedgerFull);
        }
        let stored = record.stored.clone();
        let mut projected = self
            .accounting
            .get(&stored.domain)
            .copied()
            .unwrap_or_default();
        projected.remove_active(stored.kind, &stored.direct, &stored.headroom)?;
        match outcome {
            ResolutionOutcome::Committed => projected.add_committed(&stored.direct, &consumed)?,
            ResolutionOutcome::Aborted => projected.add_consumed_only(&consumed)?,
        }
        let event = LedgerEvent::Resolve {
            sequence: self.next_sequence,
            id,
            generation,
            outcome,
            consumed,
        };
        let bytes = encode_event(&event)?;
        self.append_encoded_event(&bytes)?;
        self.accounting.insert(stored.domain, projected);
        let record = self
            .records
            .get_mut(&id)
            .ok_or(UnpublishedWorkError::Internal)?;
        record.status = terminal_status;
        record.terminal_generation = Some(generation);
        record.consumed = Some(consumed);
        Ok(WorkResolution {
            id,
            generation,
            outcome,
            consumed,
            already_resolved: false,
        })
    }

    fn append_encoded_event(&mut self, bytes: &[u8]) -> Result<(), UnpublishedWorkError> {
        let path = event_path(self.next_sequence)?;
        match self.storage.create_exclusive(&path, bytes) {
            Ok(()) => {}
            Err(StorageFailure::AlreadyExists) => {
                let existing = read_required_object(&mut self.storage, &path)?;
                if existing != bytes {
                    return Err(UnpublishedWorkError::LedgerCorrupted(
                        "event bytes conflict",
                    ));
                }
            }
            Err(failure) => return Err(UnpublishedWorkError::Storage(failure)),
        }
        self.storage.sync_dir(&ledger_dir_path()?)?;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(UnpublishedWorkError::AccountingOverflow)?;
        Ok(())
    }

    fn apply_event(&mut self, event: LedgerEvent) -> Result<(), UnpublishedWorkError> {
        match event {
            LedgerEvent::Reserve { sequence, stored } => {
                if self.records.contains_key(&stored.id) {
                    return Err(UnpublishedWorkError::LedgerCorrupted("duplicate reserve"));
                }
                self.check_prerequisites(&stored)
                    .map_err(|_| UnpublishedWorkError::LedgerCorrupted("reserve prerequisites"))?;
                let active_count = u64::try_from(self.active_by_sequence().len())
                    .map_err(|_| UnpublishedWorkError::AccountingOverflow)?;
                if !has_terminal_event_capacity(sequence, active_count) {
                    return Err(UnpublishedWorkError::LedgerCorrupted(
                        "terminal event capacity",
                    ));
                }
                // Operator ceilings can shrink after a restart. Replay validates the
                // immutable hard envelope; current ceilings govern only new admission.
                let accounting = self
                    .check_admission(&stored, UnpublishedWorkLimits::finite_domain(), false)
                    .map_err(|_| UnpublishedWorkError::LedgerCorrupted("reserve accounting"))?;
                self.accounting.insert(stored.domain, accounting);
                let reservation = WorkReservation {
                    id: stored.id,
                    domain: stored.domain,
                    account: stored.account,
                    kind: stored.kind,
                    lane: stored.kind.lane(),
                    sequence,
                    direct: stored.direct,
                    headroom: stored.headroom,
                };
                self.records.insert(
                    stored.id,
                    ObligationRecord {
                        stored: *stored,
                        reservation,
                        status: ObligationStatus::Active,
                        terminal_generation: None,
                        consumed: None,
                    },
                );
            }
            LedgerEvent::Resolve {
                id,
                generation,
                outcome,
                consumed,
                ..
            } => {
                let Some(record) = self.records.get_mut(&id) else {
                    return Err(UnpublishedWorkError::LedgerCorrupted("unknown terminal"));
                };
                if !matches!(record.status, ObligationStatus::Active) {
                    return Err(UnpublishedWorkError::LedgerCorrupted("duplicate terminal"));
                }
                if consumed.excess(&record.stored.headroom).is_some() {
                    return Err(UnpublishedWorkError::LedgerCorrupted("consumed headroom"));
                }
                let stored = record.stored.clone();
                let accounting = self.accounting.entry(stored.domain).or_default();
                accounting
                    .remove_active(stored.kind, &stored.direct, &stored.headroom)
                    .map_err(|_| UnpublishedWorkError::LedgerCorrupted("terminal accounting"))?;
                match outcome {
                    ResolutionOutcome::Committed => accounting
                        .add_committed(&stored.direct, &consumed)
                        .map_err(|_| UnpublishedWorkError::LedgerCorrupted("commit accounting"))?,
                    ResolutionOutcome::Aborted => accounting
                        .add_consumed_only(&consumed)
                        .map_err(|_| UnpublishedWorkError::LedgerCorrupted("abort accounting"))?,
                }
                record.status = match outcome {
                    ResolutionOutcome::Committed => ObligationStatus::Committed,
                    ResolutionOutcome::Aborted => ObligationStatus::Aborted,
                };
                record.terminal_generation = Some(generation);
                record.consumed = Some(consumed);
            }
        }
        Ok(())
    }
}

impl WorkCharge {
    fn validate_nonzero(&self) -> Result<(), UnpublishedWorkError> {
        self.unpublished_bytes()?;
        self.finite_usage()?;
        if self.is_zero() {
            Err(UnpublishedWorkError::MalformedInput("zero direct charge"))
        } else {
            Ok(())
        }
    }
}

fn percent(used: u64, limit: u64) -> u64 {
    used.saturating_mul(100)
        .checked_div(limit)
        .unwrap_or(u64::MAX)
}

fn check_lane(
    lane: WorkLane,
    current: LaneUsage,
    projected: LaneUsage,
    max_frames: u64,
    max_bytes: u64,
) -> Result<(), UnpublishedWorkError> {
    if projected.frames > max_frames {
        return Err(UnpublishedWorkError::LaneLimitExceeded {
            lane,
            resource: LaneResource::Frames,
            limit: max_frames,
            current: current.frames,
            additional: checked_sub_u64(projected.frames, current.frames)?,
        });
    }
    if projected.unpublished_bytes > max_bytes {
        return Err(UnpublishedWorkError::LaneLimitExceeded {
            lane,
            resource: LaneResource::UnpublishedBytes,
            limit: max_bytes,
            current: current.unpublished_bytes,
            additional: checked_sub_u64(projected.unpublished_bytes, current.unpublished_bytes)?,
        });
    }
    Ok(())
}

fn check_finite(
    resource: FiniteResource,
    current: u64,
    additional: u64,
    projected: u64,
    limit: u64,
) -> Result<(), UnpublishedWorkError> {
    if projected > limit {
        Err(UnpublishedWorkError::HistoryHorizonReached {
            resource,
            limit,
            current,
            additional,
        })
    } else {
        Ok(())
    }
}

fn read_optional_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Option<Vec<u8>>, UnpublishedWorkError> {
    let mut scratch = Vec::new();
    read_optional_object_with_scratch(storage, path, &mut scratch)
}

fn read_optional_object_with_scratch<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    scratch: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, UnpublishedWorkError> {
    use crate::storage::{read_bounded_object_with_scratch, BoundedReadError, BoundedReadOptions};
    let mut options =
        BoundedReadOptions::new(LEDGER_READ_CHUNK_BYTES, Some(MAX_LEDGER_EVENT_BYTES));
    options.stop_on_short_read = true;
    match read_bounded_object_with_scratch(storage, path, options, scratch) {
        Ok(output) => Ok(Some(output.bytes)),
        Err(BoundedReadError::NotFoundAtStart) => Ok(None),
        Err(BoundedReadError::NotFoundMidRead) => {
            Err(UnpublishedWorkError::Storage(StorageFailure::NotFound))
        }
        Err(BoundedReadError::Storage(failure)) => Err(UnpublishedWorkError::Storage(failure)),
        Err(
            BoundedReadError::ZeroReadBound
            | BoundedReadError::SizeLimitExceeded { .. }
            | BoundedReadError::OffsetOverflow { .. }
            | BoundedReadError::ProtocolCountViolation { .. },
        ) => Err(UnpublishedWorkError::Storage(internal_backend())),
    }
}

fn read_required_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Vec<u8>, UnpublishedWorkError> {
    read_optional_object(storage, path)?
        .ok_or(UnpublishedWorkError::Storage(StorageFailure::NotFound))
}

#[cfg(test)]
mod tests {
    use super::{
        decode_event, encode_event, has_terminal_event_capacity, AccountingState, HeadroomCharge,
        LedgerEvent, ObligationId, ObligationInput, ObligationKind, ResolutionOutcome,
        StoredObligation, UnpublishedWorkError, UnpublishedWorkLedger, UnpublishedWorkLimits,
        WorkCharge, MAX_LEDGER_EVENTS,
    };
    use crate::error::StorageFailure;
    use crate::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};
    use std::collections::BTreeMap;

    struct NoopStorage;

    impl StorageFs for NoopStorage {
        fn read_at(
            &mut self,
            _: &StoragePath,
            _: u64,
            _: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            Err(StorageFailure::NotFound)
        }
        fn stat(
            &mut self,
            _: &StoragePath,
        ) -> Result<crate::storage::StorageObjectMetadata, StorageFailure> {
            Err(StorageFailure::NotFound)
        }
        fn create_exclusive(&mut self, _: &StoragePath, _: &[u8]) -> Result<(), StorageFailure> {
            Err(StorageFailure::NotFound)
        }
        fn publish(
            &mut self,
            _: &StoragePath,
            _: &[u8],
            _: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            Err(StorageFailure::NotFound)
        }
        fn sync_dir(&mut self, _: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }
    }

    #[test]
    fn reserve_capacity_includes_terminal_events_for_all_active_work() {
        assert!(has_terminal_event_capacity(MAX_LEDGER_EVENTS - 2, 0));
        assert!(!has_terminal_event_capacity(MAX_LEDGER_EVENTS - 1, 0));
        assert!(has_terminal_event_capacity(MAX_LEDGER_EVENTS - 3, 1));
        assert!(!has_terminal_event_capacity(MAX_LEDGER_EVENTS - 2, 1));
        assert!(!has_terminal_event_capacity(MAX_LEDGER_EVENTS, u64::MAX));
    }

    #[test]
    fn replay_rejects_canonical_reserves_without_latch_and_over_hard_ceiling() {
        let mut ledger = UnpublishedWorkLedger {
            storage: NoopStorage,
            limits: UnpublishedWorkLimits::finite_domain(),
            records: BTreeMap::new(),
            accounting: BTreeMap::<[u8; 16], AccountingState>::new(),
            next_sequence: 0,
        };
        let input = |id, kind, frames| ObligationInput {
            id: ObligationId::from_u64(id),
            domain: [1; 16],
            account: [2; 16],
            generation: id,
            kind,
            direct: WorkCharge {
                journal_frames: frames,
                event_bytes: 1,
                referenced_bytes: 0,
                proof_replay_bytes: 0,
                history_bytes: 1,
            },
            headroom: HeadroomCharge::ZERO,
        };
        let no_latch = StoredObligation::from_input(&input(2, ObligationKind::OrdinaryGroup, 1));
        let no_latch = decode_event(
            &encode_event(&LedgerEvent::Reserve {
                sequence: 0,
                stored: Box::new(no_latch),
            })
            .expect("canonical event encodes"),
        )
        .expect("canonical event decodes");
        assert!(matches!(
            ledger.apply_event(no_latch),
            Err(UnpublishedWorkError::LedgerCorrupted(
                "reserve prerequisites"
            )),
        ));

        let latch = StoredObligation::from_input(&input(1, ObligationKind::ClosedLatch, 1));
        ledger
            .apply_event(LedgerEvent::Reserve {
                sequence: 0,
                stored: Box::new(latch),
            })
            .expect("valid latch reserve");
        ledger
            .apply_event(LedgerEvent::Resolve {
                sequence: 1,
                id: ObligationId::from_u64(1),
                generation: 1,
                outcome: ResolutionOutcome::Committed,
                consumed: HeadroomCharge::ZERO,
            })
            .expect("valid latch commit");
        let oversized = StoredObligation::from_input(&input(
            2,
            ObligationKind::OrdinaryGroup,
            super::HARD_MAX_ORDINARY_GROUP_FRAMES + 1,
        ));
        let oversized = decode_event(
            &encode_event(&LedgerEvent::Reserve {
                sequence: 2,
                stored: Box::new(oversized),
            })
            .expect("canonical event encodes"),
        )
        .expect("canonical event decodes");
        assert!(matches!(
            ledger.apply_event(oversized),
            Err(UnpublishedWorkError::LedgerCorrupted("reserve accounting")),
        ));
    }

    struct FallbackMemoryStorage {
        files: BTreeMap<StoragePath, Vec<u8>>,
        stat_calls: u64,
        read_calls: u64,
    }

    impl FallbackMemoryStorage {
        fn new() -> Self {
            Self {
                files: BTreeMap::new(),
                stat_calls: 0,
                read_calls: 0,
            }
        }
    }

    impl StorageFs for FallbackMemoryStorage {
        fn read_at(
            &mut self,
            path: &StoragePath,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            self.read_calls += 1;
            let Some(bytes) = self.files.get(path) else {
                return Err(StorageFailure::NotFound);
            };
            let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
            if start > bytes.len() {
                return Err(StorageFailure::OutOfRange);
            }
            let count = (bytes.len() - start).min(buf.len());
            buf[..count].copy_from_slice(&bytes[start..start + count]);
            Ok(count)
        }

        fn stat(
            &mut self,
            path: &StoragePath,
        ) -> Result<crate::storage::StorageObjectMetadata, StorageFailure> {
            self.stat_calls += 1;
            if self.files.contains_key(path) {
                Ok(crate::storage::StorageObjectMetadata {
                    generation: 0,
                    fence: crate::storage::FenceToken::new(0),
                })
            } else {
                Err(StorageFailure::NotFound)
            }
        }

        fn create_exclusive(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            if self.files.contains_key(path) {
                return Err(StorageFailure::AlreadyExists);
            }
            self.files.insert(path.clone(), bytes.to_vec());
            Ok(())
        }

        fn publish(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
            _mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }
        // Intentionally uses default StorageFs::list_prefix -> Ok(None).
    }

    fn encoded_latch_reserve(sequence: u64) -> Vec<u8> {
        let stored = StoredObligation::from_input(&ObligationInput {
            id: ObligationId::from_u64(1),
            domain: [1; 16],
            account: [2; 16],
            generation: 1,
            kind: ObligationKind::ClosedLatch,
            direct: WorkCharge {
                journal_frames: 1,
                event_bytes: 1,
                referenced_bytes: 0,
                proof_replay_bytes: 0,
                history_bytes: 1,
            },
            headroom: HeadroomCharge::ZERO,
        });
        encode_event(&LedgerEvent::Reserve {
            sequence,
            stored: Box::new(stored),
        })
        .expect("encode latch reserve")
    }

    #[test]
    fn recover_fallback_uses_stat_precheck_without_reading_missing_paths() {
        let storage = FallbackMemoryStorage::new();
        let (ledger, report) = UnpublishedWorkLedger::recover(
            storage,
            UnpublishedWorkLimits::finite_domain(),
            BTreeMap::new(),
        )
        .expect("empty fallback ledger recovers");
        assert_eq!(report.events_replayed, 0);
        assert_eq!(ledger.storage().stat_calls, MAX_LEDGER_EVENTS + 1);
        assert_eq!(ledger.storage().read_calls, 0);

        // Single valid event at sequence 0: only 1 read_at across entire scan.
        let mut storage = FallbackMemoryStorage::new();
        storage
            .create_exclusive(&super::event_path(0).unwrap(), &encoded_latch_reserve(0))
            .unwrap();
        let (ledger, report) = UnpublishedWorkLedger::recover(
            storage,
            UnpublishedWorkLimits::finite_domain(),
            BTreeMap::new(),
        )
        .expect("single-event fallback ledger recovers");
        assert_eq!(report.events_replayed, 1);
        assert_eq!(ledger.storage().stat_calls, MAX_LEDGER_EVENTS + 1);
        assert_eq!(ledger.storage().read_calls, 1);

        // Missing sequence 0 with sequence 1 present still fails closed.
        let mut storage = FallbackMemoryStorage::new();
        storage
            .create_exclusive(&super::event_path(1).unwrap(), &encoded_latch_reserve(1))
            .unwrap();
        assert_eq!(
            UnpublishedWorkLedger::recover(
                storage,
                UnpublishedWorkLimits::finite_domain(),
                BTreeMap::new(),
            )
            .err(),
            Some(UnpublishedWorkError::LedgerCorrupted(
                "non-prefix event sequence"
            ))
        );
    }

    struct ListedMemoryStorage {
        files: BTreeMap<StoragePath, Vec<u8>>,
        list_calls: u64,
        read_calls: u64,
    }

    impl ListedMemoryStorage {
        fn new() -> Self {
            Self {
                files: BTreeMap::new(),
                list_calls: 0,
                read_calls: 0,
            }
        }
    }

    impl StorageFs for ListedMemoryStorage {
        fn read_at(
            &mut self,
            path: &StoragePath,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            self.read_calls += 1;
            let Some(bytes) = self.files.get(path) else {
                return Err(StorageFailure::NotFound);
            };
            let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
            if start > bytes.len() {
                return Err(StorageFailure::OutOfRange);
            }
            let count = (bytes.len() - start).min(buf.len());
            buf[..count].copy_from_slice(&bytes[start..start + count]);
            Ok(count)
        }

        fn stat(
            &mut self,
            path: &StoragePath,
        ) -> Result<crate::storage::StorageObjectMetadata, StorageFailure> {
            if self.files.contains_key(path) {
                Ok(crate::storage::StorageObjectMetadata {
                    generation: 0,
                    fence: crate::storage::FenceToken::new(0),
                })
            } else {
                Err(StorageFailure::NotFound)
            }
        }

        fn create_exclusive(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            self.files.insert(path.clone(), bytes.to_vec());
            Ok(())
        }

        fn publish(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
            _mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }

        fn list_prefix(
            &mut self,
            prefix: &StoragePath,
            max_entries: usize,
        ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
            self.list_calls += 1;
            let mut out = Vec::new();
            for path in self.files.range(prefix..).map(|(p, _)| p) {
                if !path.starts_with(prefix) {
                    break;
                }
                if out.len() >= max_entries {
                    return Err(StorageFailure::BoundsExceeded);
                }
                out.push(path.clone());
            }
            Ok(Some(out))
        }
    }

    #[test]
    fn recover_with_list_prefix_rejects_unexpected_paths_and_sequence_mismatch() {
        for bad_path in [
            "unpublished/ledger/junk",
            "unpublished/ledger/000000000000000A",
            "unpublished/ledger/sub/0000000000000000",
            "unpublished/ledger",
        ] {
            let mut storage = ListedMemoryStorage::new();
            storage
                .create_exclusive(&StoragePath::parse(bad_path.as_bytes()).unwrap(), b"x")
                .unwrap();
            assert_eq!(
                UnpublishedWorkLedger::recover(
                    storage,
                    UnpublishedWorkLimits::finite_domain(),
                    BTreeMap::new(),
                )
                .err(),
                Some(UnpublishedWorkError::LedgerCorrupted(
                    "unexpected ledger path"
                )),
                "path {bad_path} must be rejected"
            );
        }

        // Sequence above MAX_LEDGER_EVENTS.
        let mut storage = ListedMemoryStorage::new();
        storage
            .create_exclusive(
                &super::event_path(MAX_LEDGER_EVENTS + 1).unwrap(),
                b"overflow",
            )
            .unwrap();
        assert_eq!(
            UnpublishedWorkLedger::recover(
                storage,
                UnpublishedWorkLimits::finite_domain(),
                BTreeMap::new(),
            )
            .err(),
            Some(UnpublishedWorkError::LedgerCorrupted(
                "sequence out of bounds"
            ))
        );

        // Payload sequence mismatch at path 0.
        let mut storage = ListedMemoryStorage::new();
        storage
            .create_exclusive(&super::event_path(0).unwrap(), &encoded_latch_reserve(1))
            .unwrap();
        assert_eq!(
            UnpublishedWorkLedger::recover(
                storage,
                UnpublishedWorkLimits::finite_domain(),
                BTreeMap::new(),
            )
            .err(),
            Some(UnpublishedWorkError::LedgerCorrupted("sequence mismatch"))
        );
    }

    #[test]
    fn recover_rejects_contiguous_max_ledger_events_sentinel_as_ledger_full() {
        let latch_commit = encode_event(&LedgerEvent::Resolve {
            sequence: 1,
            id: ObligationId::from_u64(1),
            generation: 1,
            outcome: ResolutionOutcome::Committed,
            consumed: HeadroomCharge::ZERO,
        })
        .expect("encode latch commit");

        // Listed path: contiguous 0, 1 plus sentinel at max_events=2 -> LedgerFull.
        let mut listed = ListedMemoryStorage::new();
        listed
            .create_exclusive(&super::event_path(0).unwrap(), &encoded_latch_reserve(0))
            .unwrap();
        listed
            .create_exclusive(&super::event_path(1).unwrap(), &latch_commit)
            .unwrap();
        listed
            .create_exclusive(&super::event_path(2).unwrap(), b"sentinel")
            .unwrap();
        assert_eq!(
            UnpublishedWorkLedger::recover_with_max_events(
                listed,
                UnpublishedWorkLimits::finite_domain(),
                BTreeMap::new(),
                2,
            )
            .err(),
            Some(UnpublishedWorkError::LedgerFull)
        );

        // Listed path with gap before sentinel -> LedgerCorrupted("non-prefix event sequence").
        let mut gapped = ListedMemoryStorage::new();
        gapped
            .create_exclusive(&super::event_path(0).unwrap(), &encoded_latch_reserve(0))
            .unwrap();
        gapped
            .create_exclusive(&super::event_path(2).unwrap(), b"sentinel")
            .unwrap();
        assert_eq!(
            UnpublishedWorkLedger::recover_with_max_events(
                gapped,
                UnpublishedWorkLimits::finite_domain(),
                BTreeMap::new(),
                2,
            )
            .err(),
            Some(UnpublishedWorkError::LedgerCorrupted(
                "non-prefix event sequence"
            ))
        );

        // Fallback (stat-precheck) path: contiguous 0, 1 plus sentinel at max_events=2 -> LedgerFull.
        let mut fallback = FallbackMemoryStorage::new();
        fallback
            .create_exclusive(&super::event_path(0).unwrap(), &encoded_latch_reserve(0))
            .unwrap();
        fallback
            .create_exclusive(&super::event_path(1).unwrap(), &latch_commit)
            .unwrap();
        fallback
            .create_exclusive(&super::event_path(2).unwrap(), b"sentinel")
            .unwrap();
        assert_eq!(
            UnpublishedWorkLedger::recover_with_max_events(
                fallback,
                UnpublishedWorkLimits::finite_domain(),
                BTreeMap::new(),
                2,
            )
            .err(),
            Some(UnpublishedWorkError::LedgerFull)
        );
    }
}
