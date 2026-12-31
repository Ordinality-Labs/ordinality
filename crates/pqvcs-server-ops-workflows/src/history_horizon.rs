//! History-horizon qualification evidence (M4 task 6.13).
//!
//! The finite-domain history horizon is not qualified by one isolated ledger
//! assertion. The canonical evidence set must exercise bounded churn that
//! never lands an ordinary group, empty and full monitor-log behavior, a held
//! backup reservation, cold export, the operator alarm before the irreversible
//! cap, exact reserve settlement, and refusal of the 65,537th journal
//! occurrence. This module pins that case set and compares runner-supplied
//! observations without performing host I/O.
//!
//! The comparator is deliberately closed and non-vacuous: every canonical case
//! must appear exactly once, the observation type must match its case, and the
//! observed facts must carry the required positive and negative controls. A
//! missing monitor overflow, a mismatched cold-export digest, a mutated refusal
//! path, or a wrong finite-domain boundary is a qualification refusal rather
//! than an absent or implicitly passing case.

use std::fmt;

use crate::checkpoint_validation::{
    collect_cases, fmt_incomplete, incomplete_any, push_invalid_fact, CheckpointCase,
    IncompleteCheckpoint,
};
use crate::unpublished_work::{HARD_MAX_COLD_BUNDLE_BYTES, HARD_MAX_JOURNAL_EVENTS};

/// Schema/version identifier required on runner execution evidence.
pub const HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION: &str = "m4-history-horizon-execution/v1";

/// Canonical number of no-land churn rounds.
pub const REQUIRED_NO_LAND_ROUNDS: u64 = 8;
/// Canonical outstanding-ticket limit used by the full-monitor-log case.
pub const REQUIRED_MONITOR_TICKET_LIMIT: u64 = 2;
/// Canonical backup-byte component in the held quota reservation.
pub const REQUIRED_HELD_BACKUP_BYTES: u64 = 50;
/// Scaled event horizon used by the alarm-ordering probe.
pub const ALARM_PROBE_EVENT_LIMIT: u64 = 20;
/// Warning percentage required before admission inhibition or the cap.
pub(crate) const REQUIRED_ALARM_WARNING_PERCENT: u64 = 75;
/// Ordinary-admission inhibition percentage required before the cap.
pub(crate) const REQUIRED_ALARM_INHIBIT_PERCENT: u64 = 90;

/// Canonical direct journal events in the reserve-settlement case.
pub const SETTLEMENT_DIRECT_EVENTS: u64 = 3;
/// Canonical direct cold-bundle bytes in the reserve-settlement case.
pub const SETTLEMENT_DIRECT_BYTES: u64 = 300;
/// Canonical reserved settlement-headroom events.
pub const SETTLEMENT_HEADROOM_EVENTS: u64 = 2;
/// Canonical reserved settlement-headroom bytes.
pub const SETTLEMENT_HEADROOM_BYTES: u64 = 200;
/// Canonical actually consumed settlement-headroom events.
pub const SETTLEMENT_CONSUMED_EVENTS: u64 = 1;
/// Canonical actually consumed settlement-headroom bytes.
pub const SETTLEMENT_CONSUMED_BYTES: u64 = 100;

/// One canonical history-horizon qualification case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HorizonCase {
    /// Idle and monitor growth continue while no ordinary group lands.
    BoundedNoLandChurn,
    /// An empty monitor intake log can answer without inventing a ticket.
    EmptyMonitorLog,
    /// A full monitor log refuses overflow without evicting prior tickets.
    FullMonitorLog,
    /// Backup bytes are held across restart and backup/hold behavior is verified.
    HoldAndBackup,
    /// A cold offline export rereads the exact complete capsule bytes.
    ColdExport,
    /// The operator alarm precedes ordinary inhibition and the irreversible cap.
    AlarmBeforeIrreversibleCap,
    /// Settlement consumes exact headroom and releases the unused reservation.
    ReserveSettlement,
    /// The finite domain admits at most 65,536 J occurrences.
    JournalOccurrence65537,
}

impl HorizonCase {
    /// Stable machine-readable case identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::BoundedNoLandChurn => "bounded-no-land-churn",
            Self::EmptyMonitorLog => "empty-monitor-log",
            Self::FullMonitorLog => "full-monitor-log",
            Self::HoldAndBackup => "hold-and-backup",
            Self::ColdExport => "cold-export",
            Self::AlarmBeforeIrreversibleCap => "alarm-before-irreversible-cap",
            Self::ReserveSettlement => "reserve-settlement",
            Self::JournalOccurrence65537 => "journal-occurrence-65537",
        }
    }

    /// Every canonical case in deterministic order.
    pub const fn all() -> [Self; 8] {
        [
            Self::BoundedNoLandChurn,
            Self::EmptyMonitorLog,
            Self::FullMonitorLog,
            Self::HoldAndBackup,
            Self::ColdExport,
            Self::AlarmBeforeIrreversibleCap,
            Self::ReserveSettlement,
            Self::JournalOccurrence65537,
        ]
    }
}

/// Runner-supplied observations for one qualification case.
///
/// All counts are exact execution facts, not estimates. Digest fields are the
/// independently reread cryptographic digests exposed by the offline bundle
/// reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HorizonObservation {
    /// Bounded no-land churn facts. The committed counters are deltas caused by
    /// idle and monitor work, excluding the latch allocation.
    BoundedNoLandChurn {
        /// Executed churn rounds.
        rounds: u64,
        /// Ordinary groups reserved or landed; must be zero.
        ordinary_groups: u64,
        /// Idle publication pairs committed.
        idle_pairs_committed: u64,
        /// Monitor ticket/growth obligations committed.
        monitor_tickets_committed: u64,
        /// Committed journal-event delta caused by the churn.
        committed_journal_events: u64,
        /// Committed cold-bundle byte delta caused by the churn.
        committed_cold_bundle_bytes: u64,
    },
    /// Empty monitor-log facts.
    EmptyMonitorLog {
        /// Intake tree size in the response.
        intake_tree_size: u64,
        /// Outstanding monitor tickets after the response.
        outstanding_tickets: u64,
        /// Whether the response invented or retained ticket bytes.
        response_includes_ticket: bool,
        /// Whether an exact retry after restart returned the original response.
        exact_retry_after_restart: bool,
    },
    /// Full monitor-log facts.
    FullMonitorLog {
        /// Configured outstanding-ticket limit.
        ticket_limit: u64,
        /// Outstanding tickets when overflow is attempted.
        outstanding_tickets: u64,
        /// Exact machine-readable overflow refusal code.
        overflow_refusal_code: String,
        /// Whether the first ticket still exact-retried after the refusal.
        first_ticket_exact_after_refusal: bool,
        /// Whether the overflow refusal performed no create/publish mutation.
        mutation_free_refusal: bool,
    },
    /// Held backup reservation and backup/hold evidence facts.
    HoldAndBackup {
        /// Reserved physical backup bytes.
        backup_bytes_reserved: u64,
        /// Whether the active backup reservation survived restart.
        held_across_restart: bool,
        /// Whether that reservation was terminally settled after recovery.
        settled_after_recovery: bool,
        /// Whether terminal settlement exact-retried without double charging.
        exact_terminal_retry: bool,
        /// Whether a verified backup was installed.
        backup_installed: bool,
        /// Whether the installed backup restored through verification.
        backup_restored: bool,
        /// Exact machine-readable hold-fence refusal code.
        hold_fence_refusal_code: String,
    },
    /// Cold offline-export facts.
    ColdExport {
        /// Published capsule byte length.
        byte_len: u64,
        /// Digest calculated while publishing.
        bundle_digest: [u8; 48],
        /// Digest calculated by the independent reread.
        reread_bundle_digest: [u8; 48],
        /// Manifest hash calculated while publishing.
        manifest_hash: [u8; 48],
        /// Manifest hash calculated by the independent reread.
        reread_manifest_hash: [u8; 48],
        /// Number of strict-proof items in the complete bundle.
        strict_items: usize,
        /// Whether every required section/item decoded completely.
        complete: bool,
    },
    /// Alarm ordering facts from the scaled 20-event probe.
    AlarmBeforeIrreversibleCap {
        /// Configured scaled journal-event horizon.
        event_limit: u64,
        /// Projected events at which the warning alarm was observed.
        warning_events: u64,
        /// Integer usage percent at the first warning observation.
        warning_percent: u64,
        /// Projected events at which ordinary admission inhibition was observed.
        inhibit_events: u64,
        /// Integer usage percent at ordinary inhibition.
        inhibit_percent: u64,
        /// Exact machine-readable ordinary-inhibition refusal code.
        inhibit_refusal_code: String,
        /// Whether the inhibited reservation mutated storage.
        refusal_mutated_storage: bool,
        /// Whether the irreversible cap had already been reached when the alarm first fired.
        cap_reached_when_alarm_first_observed: bool,
    },
    /// Reserve-settlement accounting facts. All values exclude the latch.
    ReserveSettlement {
        /// Direct reserved journal events.
        direct_journal_events: u64,
        /// Direct reserved cold-bundle bytes.
        direct_cold_bundle_bytes: u64,
        /// Reserved settlement-headroom events.
        reserved_headroom_events: u64,
        /// Reserved settlement-headroom bytes.
        reserved_headroom_bytes: u64,
        /// Actually consumed headroom events.
        consumed_headroom_events: u64,
        /// Actually consumed headroom bytes.
        consumed_headroom_bytes: u64,
        /// Committed journal events after settlement.
        committed_journal_events: u64,
        /// Committed cold-bundle bytes after settlement.
        committed_cold_bundle_bytes: u64,
        /// Projected journal events after settlement.
        projected_after_events: u64,
        /// Projected cold-bundle bytes after settlement.
        projected_after_bytes: u64,
        /// Released unused headroom events.
        unused_released_events: u64,
        /// Released unused headroom bytes.
        unused_released_bytes: u64,
        /// Whether exact terminal settlement retry was idempotent.
        exact_retry: bool,
    },
    /// Exact finite-domain journal boundary facts.
    JournalOccurrence65537 {
        /// Journal events already admitted or reserved.
        accepted_journal_events: u64,
        /// Occurrence number represented by the rejected request.
        attempted_occurrence: u64,
        /// Exact machine-readable horizon refusal code.
        refusal_code: String,
        /// Whether the refusal named the journal-event finite resource.
        refusal_resource_journal_events: bool,
        /// Whether the rejected obligation had no signing authority.
        signing_gate_closed: bool,
        /// Whether the refusal mutated storage.
        storage_mutated: bool,
    },
}

impl HorizonObservation {
    /// Case represented by this observation shape.
    pub const fn case(&self) -> HorizonCase {
        match self {
            Self::BoundedNoLandChurn { .. } => HorizonCase::BoundedNoLandChurn,
            Self::EmptyMonitorLog { .. } => HorizonCase::EmptyMonitorLog,
            Self::FullMonitorLog { .. } => HorizonCase::FullMonitorLog,
            Self::HoldAndBackup { .. } => HorizonCase::HoldAndBackup,
            Self::ColdExport { .. } => HorizonCase::ColdExport,
            Self::AlarmBeforeIrreversibleCap { .. } => HorizonCase::AlarmBeforeIrreversibleCap,
            Self::ReserveSettlement { .. } => HorizonCase::ReserveSettlement,
            Self::JournalOccurrence65537 { .. } => HorizonCase::JournalOccurrence65537,
        }
    }
}

/// One case/observation row supplied by the runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HorizonCaseFact {
    /// Canonical case identity.
    pub case: HorizonCase,
    /// Observed execution facts.
    pub observation: HorizonObservation,
}

/// Runner execution evidence for the complete case set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryHorizonExecution<'a> {
    /// Execution schema version.
    pub schema_version: &'a str,
    /// Case observations.
    pub facts: &'a [HorizonCaseFact],
}

/// Classified qualification incompleteness.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryHorizonIncomplete {
    /// Execution schema is not supported.
    pub wrong_schema_version: bool,
    /// Canonical cases absent from the evidence.
    pub missing_cases: Vec<&'static str>,
    /// Cases supplied more than once.
    pub duplicate_cases: Vec<&'static str>,
    /// Cases whose observation variant does not match the declared case.
    pub mismatched_observations: Vec<&'static str>,
    /// Case-specific fact violations, rendered as `case:field`.
    pub invalid_facts: Vec<String>,
}

impl CheckpointCase for HorizonCase {
    fn id(self) -> &'static str {
        HorizonCase::id(self)
    }
}

impl IncompleteCheckpoint for HistoryHorizonIncomplete {
    fn wrong_schema_version(&self) -> bool {
        self.wrong_schema_version
    }

    fn missing_cases(&self) -> &[&'static str] {
        &self.missing_cases
    }

    fn duplicate_cases(&self) -> &[&'static str] {
        &self.duplicate_cases
    }

    fn mismatched_observations(&self) -> &[&'static str] {
        &self.mismatched_observations
    }

    fn invalid_facts(&self) -> &[String] {
        &self.invalid_facts
    }

    fn missing_cases_mut(&mut self) -> &mut Vec<&'static str> {
        &mut self.missing_cases
    }

    fn duplicate_cases_mut(&mut self) -> &mut Vec<&'static str> {
        &mut self.duplicate_cases
    }
}

impl HistoryHorizonIncomplete {
    fn any(&self) -> bool {
        incomplete_any(self)
    }
}

/// History-horizon qualification failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryHorizonError {
    /// Evidence is incomplete, inconsistent, or non-canonical.
    Incomplete(Box<HistoryHorizonIncomplete>),
}

impl HistoryHorizonError {
    /// Stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Incomplete(_) => "ERR_HISTORY_HORIZON_QUALIFICATION_INCOMPLETE",
        }
    }
}

impl fmt::Display for HistoryHorizonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(incomplete) => fmt_incomplete(f, self.code(), incomplete.as_ref()),
        }
    }
}

impl std::error::Error for HistoryHorizonError {}

/// Accepted qualification summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HorizonQualificationReport {
    /// Number of canonical cases accepted.
    pub cases: usize,
    /// No-land churn rounds accepted.
    pub no_land_rounds: u64,
    /// Full-monitor ticket limit accepted.
    pub monitor_ticket_limit: u64,
    /// Backup bytes held and settled.
    pub backup_bytes: u64,
    /// Cold export byte length accepted.
    pub cold_export_bytes: u64,
    /// Hard finite-domain journal horizon verified.
    pub hard_journal_events: u64,
}

fn invalid(invalid_facts: &mut Vec<String>, case: HorizonCase, field: &'static str) {
    push_invalid_fact(invalid_facts, case, field);
}

fn nonzero_digest(digest: &[u8; 48]) -> bool {
    digest.iter().any(|byte| *byte != 0)
}

fn validate_no_land(
    invalid_facts: &mut Vec<String>,
    rounds: u64,
    ordinary_groups: u64,
    idle_pairs_committed: u64,
    monitor_tickets_committed: u64,
    committed_journal_events: u64,
    committed_cold_bundle_bytes: u64,
) {
    let case = HorizonCase::BoundedNoLandChurn;
    if rounds != REQUIRED_NO_LAND_ROUNDS {
        invalid(invalid_facts, case, "rounds");
    }
    if ordinary_groups != 0 {
        invalid(invalid_facts, case, "ordinaryGroups");
    }
    if idle_pairs_committed == 0 {
        invalid(invalid_facts, case, "idlePairsCommitted");
    }
    if monitor_tickets_committed == 0 {
        invalid(invalid_facts, case, "monitorTicketsCommitted");
    }
    if committed_journal_events == 0 {
        invalid(invalid_facts, case, "committedJournalEvents");
    }
    if committed_cold_bundle_bytes == 0 {
        invalid(invalid_facts, case, "committedColdBundleBytes");
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_empty_monitor(
    invalid_facts: &mut Vec<String>,
    intake_tree_size: u64,
    outstanding_tickets: u64,
    response_includes_ticket: bool,
    exact_retry_after_restart: bool,
) {
    let case = HorizonCase::EmptyMonitorLog;
    if intake_tree_size != 0 {
        invalid(invalid_facts, case, "intakeTreeSize");
    }
    if outstanding_tickets != 0 {
        invalid(invalid_facts, case, "outstandingTickets");
    }
    if response_includes_ticket {
        invalid(invalid_facts, case, "responseIncludesTicket");
    }
    if !exact_retry_after_restart {
        invalid(invalid_facts, case, "exactRetryAfterRestart");
    }
}

fn validate_full_monitor(
    invalid_facts: &mut Vec<String>,
    ticket_limit: u64,
    outstanding_tickets: u64,
    overflow_refusal_code: &str,
    first_ticket_exact_after_refusal: bool,
    mutation_free_refusal: bool,
) {
    let case = HorizonCase::FullMonitorLog;
    if ticket_limit != REQUIRED_MONITOR_TICKET_LIMIT {
        invalid(invalid_facts, case, "ticketLimit");
    }
    if outstanding_tickets != ticket_limit {
        invalid(invalid_facts, case, "outstandingTickets");
    }
    if overflow_refusal_code != "ERR_STOP_OBSERVATION_RETENTION_EXHAUSTED" {
        invalid(invalid_facts, case, "overflowRefusalCode");
    }
    if !first_ticket_exact_after_refusal {
        invalid(invalid_facts, case, "firstTicketExactAfterRefusal");
    }
    if !mutation_free_refusal {
        invalid(invalid_facts, case, "mutationFreeRefusal");
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_hold_backup(
    invalid_facts: &mut Vec<String>,
    backup_bytes_reserved: u64,
    held_across_restart: bool,
    settled_after_recovery: bool,
    exact_terminal_retry: bool,
    backup_installed: bool,
    backup_restored: bool,
    hold_fence_refusal_code: &str,
) {
    let case = HorizonCase::HoldAndBackup;
    if backup_bytes_reserved != REQUIRED_HELD_BACKUP_BYTES {
        invalid(invalid_facts, case, "backupBytesReserved");
    }
    if !held_across_restart {
        invalid(invalid_facts, case, "heldAcrossRestart");
    }
    if !settled_after_recovery {
        invalid(invalid_facts, case, "settledAfterRecovery");
    }
    if !exact_terminal_retry {
        invalid(invalid_facts, case, "exactTerminalRetry");
    }
    if !backup_installed {
        invalid(invalid_facts, case, "backupInstalled");
    }
    if !backup_restored {
        invalid(invalid_facts, case, "backupRestored");
    }
    if hold_fence_refusal_code != "ERR_BACKUP_REDACTED_RESURRECTION" {
        invalid(invalid_facts, case, "holdFenceRefusalCode");
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_cold_export(
    invalid_facts: &mut Vec<String>,
    byte_len: u64,
    bundle_digest: &[u8; 48],
    reread_bundle_digest: &[u8; 48],
    manifest_hash: &[u8; 48],
    reread_manifest_hash: &[u8; 48],
    strict_items: usize,
    complete: bool,
) {
    let case = HorizonCase::ColdExport;
    if byte_len == 0 || byte_len > HARD_MAX_COLD_BUNDLE_BYTES {
        invalid(invalid_facts, case, "byteLen");
    }
    if !nonzero_digest(bundle_digest) || bundle_digest != reread_bundle_digest {
        invalid(invalid_facts, case, "bundleDigest");
    }
    if !nonzero_digest(manifest_hash) || manifest_hash != reread_manifest_hash {
        invalid(invalid_facts, case, "manifestHash");
    }
    if strict_items == 0 {
        invalid(invalid_facts, case, "strictItems");
    }
    if !complete {
        invalid(invalid_facts, case, "complete");
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_alarm(
    invalid_facts: &mut Vec<String>,
    event_limit: u64,
    warning_events: u64,
    warning_percent: u64,
    inhibit_events: u64,
    inhibit_percent: u64,
    inhibit_refusal_code: &str,
    refusal_mutated_storage: bool,
    cap_reached_when_alarm_first_observed: bool,
) {
    let case = HorizonCase::AlarmBeforeIrreversibleCap;
    if event_limit != ALARM_PROBE_EVENT_LIMIT {
        invalid(invalid_facts, case, "eventLimit");
    }
    if warning_events >= inhibit_events || inhibit_events >= event_limit {
        invalid(invalid_facts, case, "eventOrdering");
    }
    if warning_percent != REQUIRED_ALARM_WARNING_PERCENT {
        invalid(invalid_facts, case, "warningPercent");
    }
    if inhibit_percent != REQUIRED_ALARM_INHIBIT_PERCENT {
        invalid(invalid_facts, case, "inhibitPercent");
    }
    if inhibit_refusal_code != "ERR_UNPUBLISHED_ORDINARY_INHIBITED" {
        invalid(invalid_facts, case, "inhibitRefusalCode");
    }
    if refusal_mutated_storage {
        invalid(invalid_facts, case, "refusalMutatedStorage");
    }
    if cap_reached_when_alarm_first_observed {
        invalid(invalid_facts, case, "capReachedBeforeAlarm");
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_settlement(
    invalid_facts: &mut Vec<String>,
    direct_journal_events: u64,
    direct_cold_bundle_bytes: u64,
    reserved_headroom_events: u64,
    reserved_headroom_bytes: u64,
    consumed_headroom_events: u64,
    consumed_headroom_bytes: u64,
    committed_journal_events: u64,
    committed_cold_bundle_bytes: u64,
    projected_after_events: u64,
    projected_after_bytes: u64,
    unused_released_events: u64,
    unused_released_bytes: u64,
    exact_retry: bool,
) {
    let case = HorizonCase::ReserveSettlement;
    if direct_journal_events != SETTLEMENT_DIRECT_EVENTS {
        invalid(invalid_facts, case, "directJournalEvents");
    }
    if direct_cold_bundle_bytes != SETTLEMENT_DIRECT_BYTES {
        invalid(invalid_facts, case, "directColdBundleBytes");
    }
    if reserved_headroom_events != SETTLEMENT_HEADROOM_EVENTS {
        invalid(invalid_facts, case, "reservedHeadroomEvents");
    }
    if reserved_headroom_bytes != SETTLEMENT_HEADROOM_BYTES {
        invalid(invalid_facts, case, "reservedHeadroomBytes");
    }
    if consumed_headroom_events != SETTLEMENT_CONSUMED_EVENTS {
        invalid(invalid_facts, case, "consumedHeadroomEvents");
    }
    if consumed_headroom_bytes != SETTLEMENT_CONSUMED_BYTES {
        invalid(invalid_facts, case, "consumedHeadroomBytes");
    }
    if direct_journal_events.checked_add(consumed_headroom_events) != Some(committed_journal_events)
    {
        invalid(invalid_facts, case, "committedJournalEvents");
    }
    if direct_cold_bundle_bytes.checked_add(consumed_headroom_bytes)
        != Some(committed_cold_bundle_bytes)
    {
        invalid(invalid_facts, case, "committedColdBundleBytes");
    }
    if projected_after_events != committed_journal_events {
        invalid(invalid_facts, case, "projectedAfterEvents");
    }
    if projected_after_bytes != committed_cold_bundle_bytes {
        invalid(invalid_facts, case, "projectedAfterBytes");
    }
    if reserved_headroom_events.checked_sub(consumed_headroom_events)
        != Some(unused_released_events)
    {
        invalid(invalid_facts, case, "unusedReleasedEvents");
    }
    if reserved_headroom_bytes.checked_sub(consumed_headroom_bytes) != Some(unused_released_bytes) {
        invalid(invalid_facts, case, "unusedReleasedBytes");
    }
    if !exact_retry {
        invalid(invalid_facts, case, "exactRetry");
    }
}

fn validate_boundary(
    invalid_facts: &mut Vec<String>,
    accepted_journal_events: u64,
    attempted_occurrence: u64,
    refusal_code: &str,
    refusal_resource_journal_events: bool,
    signing_gate_closed: bool,
    storage_mutated: bool,
) {
    let case = HorizonCase::JournalOccurrence65537;
    if accepted_journal_events != HARD_MAX_JOURNAL_EVENTS {
        invalid(invalid_facts, case, "acceptedJournalEvents");
    }
    if HARD_MAX_JOURNAL_EVENTS.checked_add(1) != Some(attempted_occurrence) {
        invalid(invalid_facts, case, "attemptedOccurrence");
    }
    if refusal_code != "ERR_HISTORY_HORIZON_REACHED" {
        invalid(invalid_facts, case, "refusalCode");
    }
    if !refusal_resource_journal_events {
        invalid(invalid_facts, case, "refusalResource");
    }
    if !signing_gate_closed {
        invalid(invalid_facts, case, "signingGateClosed");
    }
    if storage_mutated {
        invalid(invalid_facts, case, "storageMutated");
    }
}

fn validate_fact(fact: &HorizonCaseFact, incomplete: &mut HistoryHorizonIncomplete) {
    let invalid_facts = &mut incomplete.invalid_facts;
    match (&fact.case, &fact.observation) {
        (
            HorizonCase::BoundedNoLandChurn,
            HorizonObservation::BoundedNoLandChurn {
                rounds,
                ordinary_groups,
                idle_pairs_committed,
                monitor_tickets_committed,
                committed_journal_events,
                committed_cold_bundle_bytes,
            },
        ) => validate_no_land(
            invalid_facts,
            *rounds,
            *ordinary_groups,
            *idle_pairs_committed,
            *monitor_tickets_committed,
            *committed_journal_events,
            *committed_cold_bundle_bytes,
        ),
        (
            HorizonCase::EmptyMonitorLog,
            HorizonObservation::EmptyMonitorLog {
                intake_tree_size,
                outstanding_tickets,
                response_includes_ticket,
                exact_retry_after_restart,
            },
        ) => validate_empty_monitor(
            invalid_facts,
            *intake_tree_size,
            *outstanding_tickets,
            *response_includes_ticket,
            *exact_retry_after_restart,
        ),
        (
            HorizonCase::FullMonitorLog,
            HorizonObservation::FullMonitorLog {
                ticket_limit,
                outstanding_tickets,
                overflow_refusal_code,
                first_ticket_exact_after_refusal,
                mutation_free_refusal,
            },
        ) => validate_full_monitor(
            invalid_facts,
            *ticket_limit,
            *outstanding_tickets,
            overflow_refusal_code,
            *first_ticket_exact_after_refusal,
            *mutation_free_refusal,
        ),
        (
            HorizonCase::HoldAndBackup,
            HorizonObservation::HoldAndBackup {
                backup_bytes_reserved,
                held_across_restart,
                settled_after_recovery,
                exact_terminal_retry,
                backup_installed,
                backup_restored,
                hold_fence_refusal_code,
            },
        ) => validate_hold_backup(
            invalid_facts,
            *backup_bytes_reserved,
            *held_across_restart,
            *settled_after_recovery,
            *exact_terminal_retry,
            *backup_installed,
            *backup_restored,
            hold_fence_refusal_code,
        ),
        (
            HorizonCase::ColdExport,
            HorizonObservation::ColdExport {
                byte_len,
                bundle_digest,
                reread_bundle_digest,
                manifest_hash,
                reread_manifest_hash,
                strict_items,
                complete,
            },
        ) => validate_cold_export(
            invalid_facts,
            *byte_len,
            bundle_digest,
            reread_bundle_digest,
            manifest_hash,
            reread_manifest_hash,
            *strict_items,
            *complete,
        ),
        (
            HorizonCase::AlarmBeforeIrreversibleCap,
            HorizonObservation::AlarmBeforeIrreversibleCap {
                event_limit,
                warning_events,
                warning_percent,
                inhibit_events,
                inhibit_percent,
                inhibit_refusal_code,
                refusal_mutated_storage,
                cap_reached_when_alarm_first_observed,
            },
        ) => validate_alarm(
            invalid_facts,
            *event_limit,
            *warning_events,
            *warning_percent,
            *inhibit_events,
            *inhibit_percent,
            inhibit_refusal_code,
            *refusal_mutated_storage,
            *cap_reached_when_alarm_first_observed,
        ),
        (
            HorizonCase::ReserveSettlement,
            HorizonObservation::ReserveSettlement {
                direct_journal_events,
                direct_cold_bundle_bytes,
                reserved_headroom_events,
                reserved_headroom_bytes,
                consumed_headroom_events,
                consumed_headroom_bytes,
                committed_journal_events,
                committed_cold_bundle_bytes,
                projected_after_events,
                projected_after_bytes,
                unused_released_events,
                unused_released_bytes,
                exact_retry,
            },
        ) => validate_settlement(
            invalid_facts,
            *direct_journal_events,
            *direct_cold_bundle_bytes,
            *reserved_headroom_events,
            *reserved_headroom_bytes,
            *consumed_headroom_events,
            *consumed_headroom_bytes,
            *committed_journal_events,
            *committed_cold_bundle_bytes,
            *projected_after_events,
            *projected_after_bytes,
            *unused_released_events,
            *unused_released_bytes,
            *exact_retry,
        ),
        (
            HorizonCase::JournalOccurrence65537,
            HorizonObservation::JournalOccurrence65537 {
                accepted_journal_events,
                attempted_occurrence,
                refusal_code,
                refusal_resource_journal_events,
                signing_gate_closed,
                storage_mutated,
            },
        ) => validate_boundary(
            invalid_facts,
            *accepted_journal_events,
            *attempted_occurrence,
            refusal_code,
            *refusal_resource_journal_events,
            *signing_gate_closed,
            *storage_mutated,
        ),
        (_, observation) => {
            incomplete
                .mismatched_observations
                .push(observation.case().id());
        }
    }
}

/// Compare one complete runner execution against the canonical case set.
pub fn qualify_history_horizon(
    evidence: &HistoryHorizonExecution<'_>,
) -> Result<HorizonQualificationReport, HistoryHorizonError> {
    let mut incomplete = HistoryHorizonIncomplete {
        wrong_schema_version: evidence.schema_version != HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION,
        ..HistoryHorizonIncomplete::default()
    };
    let seen_cases = collect_cases(
        evidence.facts,
        HorizonCase::all(),
        &mut incomplete,
        |fact| fact.case,
        validate_fact,
    );
    if incomplete.any() {
        return Err(HistoryHorizonError::Incomplete(Box::new(incomplete)));
    }

    let mut report = HorizonQualificationReport {
        cases: seen_cases,
        no_land_rounds: 0,
        monitor_ticket_limit: 0,
        backup_bytes: 0,
        cold_export_bytes: 0,
        hard_journal_events: HARD_MAX_JOURNAL_EVENTS,
    };
    for fact in evidence.facts {
        match &fact.observation {
            HorizonObservation::BoundedNoLandChurn { rounds, .. } => {
                report.no_land_rounds = *rounds;
            }
            HorizonObservation::FullMonitorLog { ticket_limit, .. } => {
                report.monitor_ticket_limit = *ticket_limit;
            }
            HorizonObservation::HoldAndBackup {
                backup_bytes_reserved,
                ..
            } => {
                report.backup_bytes = *backup_bytes_reserved;
            }
            HorizonObservation::ColdExport { byte_len, .. } => {
                report.cold_export_bytes = *byte_len;
            }
            _ => {}
        }
    }
    Ok(report)
}
