use std::collections::BTreeMap;
use std::fmt;

use pqvcs_server_identity::authority_event::StopDisposition;

use super::codec::{Cause, MonitorTicket};

/// Exact cause evidence supplied by replay for causal-disposition verification.
///
/// The caller obtains these facts by replaying the witnessed journal prefix.
/// They are inputs, not trusted claims in the type-12 body. `cause` tuples are
/// `(causeSeq, causeHeader)` where the header is `(algorithmBytes, digestBytes)`
/// in the same representation used by `authority_event`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CausalState {
    /// Exact expected generation signed in the stop payload.
    pub expected_generation: u64,
    /// Installed generation of a matching kind-4 stop, if any.
    pub installed_generation: Option<u64>,
    /// Cause of the first matching installation, if any.
    pub installation_cause: Option<Cause>,
    /// Replay proved target supersession or terminal transition.
    pub target_superseded_or_terminal: bool,
    /// Cause of the first proven supersession/terminal transition, if any.
    pub supersession_cause: Option<Cause>,
    /// The named supersession is the first transition making this request stale
    /// or the target terminal; no matching installation intervened.
    pub supersession_is_first_stale_or_terminal: bool,
    /// Target generation is unchanged and nonterminal at disposition time.
    pub target_unchanged_nonterminal: bool,
    /// Issuer was eligible at the issue cut.
    pub issuer_eligible_at_issue: bool,
    /// First intervening issuer-disqualifying transition, if replay found one.
    pub disqualification_cause: Option<Cause>,
    /// That transition is the first intervening witnessed revocation/replacement
    /// or stop-authority withdrawal under the exact governing policy.
    pub disqualification_is_first_intervening: bool,
    /// The issuer credential has not regained eligibility.
    pub issuer_still_ineligible: bool,
    /// The apparent loss is only suspension retaining sibling-stop/stop-only rights.
    pub suspension_retains_stop_rights: bool,
    /// The apparent loss is clock-only expiry.
    pub clock_only_expiry: bool,
    /// A durable deny already exists for the request.
    pub durably_denied: bool,
    /// A matching installed claim already exists.
    pub installed_claim: bool,
    /// A matching F3 alert already exists.
    pub f3_alert: bool,
    /// A matching recovery-fence entry already exists.
    pub recovery_fence: bool,
}

/// Exact causal-disposition refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DispositionError {
    /// Outcome is not 1, 2 or 3.
    UnknownOutcome,
    /// The type-12 expected generation differs from the signed stop payload.
    ExpectedMismatch,
    /// Outcome 1 lacks the exact matching installation.
    MissingInstallation,
    /// Outcome 1 names the wrong cause.
    WrongInstallationCause,
    /// Installed generation is not exactly `expected + 1`.
    WrongInstalledGeneration,
    /// Outcome 2 is superseded by exact installation evidence.
    InstallationTakesPrecedence,
    /// Outcome 2 lacks proven supersession/terminal transition.
    MissingSupersession,
    /// Outcome 2 names the wrong cause.
    WrongSupersessionCause,
    /// The supersession is not the first stale/terminal transition.
    SupersessionNotFirst,
    /// Outcome 3 is unavailable because matching installation exists.
    MatchingInstallationExists,
    /// Outcome 3 is unavailable because a durable denial already exists.
    AlreadyDurablyDenied,
    /// Outcome 3 is unavailable because a durable claim/alert/fence exists.
    DurableStateExists,
    /// Target generation changed or became terminal.
    TargetChangedOrTerminal,
    /// Issuer was not eligible at the issue cut.
    IssuerNotEligibleAtIssue,
    /// No proven issuer-disqualifying transition exists.
    MissingDisqualification,
    /// Outcome 3 names the wrong cause.
    WrongDisqualificationCause,
    /// The disqualification is not the first intervening witnessed cause.
    DisqualificationNotFirst,
    /// The issuer credential regained eligibility.
    IssuerRegainedEligibility,
    /// Mere suspension retaining stop rights never qualifies as outcome 3.
    SuspensionRetainsStopRights,
    /// Clock-only expiry never qualifies as outcome 3.
    ClockOnlyExpiry,
    /// The disposition does not retire this ticket.
    TicketMismatch,
    /// Dictionary input was not sorted in canonical account/serial order.
    EntriesNotCanonical,
}

impl DispositionError {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownOutcome => "ERR_STOP_DISPOSITION_UNKNOWN_OUTCOME",
            Self::ExpectedMismatch => "ERR_STOP_DISPOSITION_EXPECTED_MISMATCH",
            Self::MissingInstallation => "ERR_STOP_DISPOSITION_MISSING_INSTALLATION",
            Self::WrongInstallationCause => "ERR_STOP_DISPOSITION_WRONG_INSTALLATION_CAUSE",
            Self::WrongInstalledGeneration => "ERR_STOP_DISPOSITION_WRONG_INSTALLED_GENERATION",
            Self::InstallationTakesPrecedence => "ERR_STOP_DISPOSITION_INSTALLATION_PRECEDES",
            Self::MissingSupersession => "ERR_STOP_DISPOSITION_MISSING_SUPERSESSION",
            Self::WrongSupersessionCause => "ERR_STOP_DISPOSITION_WRONG_SUPERSESSION_CAUSE",
            Self::SupersessionNotFirst => "ERR_STOP_DISPOSITION_SUPERSESSION_NOT_FIRST",
            Self::MatchingInstallationExists => "ERR_STOP_DISPOSITION_MATCHING_INSTALLATION",
            Self::AlreadyDurablyDenied => "ERR_STOP_DISPOSITION_ALREADY_DURABLY_DENIED",
            Self::DurableStateExists => "ERR_STOP_DISPOSITION_DURABLE_STATE_EXISTS",
            Self::TargetChangedOrTerminal => "ERR_STOP_DISPOSITION_TARGET_CHANGED",
            Self::IssuerNotEligibleAtIssue => "ERR_STOP_DISPOSITION_ISSUER_NOT_ELIGIBLE",
            Self::MissingDisqualification => "ERR_STOP_DISPOSITION_MISSING_DISQUALIFICATION",
            Self::WrongDisqualificationCause => "ERR_STOP_DISPOSITION_WRONG_DISQUALIFICATION_CAUSE",
            Self::DisqualificationNotFirst => "ERR_STOP_DISPOSITION_DISQUALIFICATION_NOT_FIRST",
            Self::IssuerRegainedEligibility => "ERR_STOP_DISPOSITION_ISSUER_REGAINED",
            Self::SuspensionRetainsStopRights => "ERR_STOP_DISPOSITION_SUSPENSION_ONLY",
            Self::ClockOnlyExpiry => "ERR_STOP_DISPOSITION_CLOCK_ONLY_EXPIRY",
            Self::TicketMismatch => "ERR_STOP_DISPOSITION_TICKET_MISMATCH",
            Self::EntriesNotCanonical => "ERR_STOP_DISPOSITION_ENTRIES_NOT_CANONICAL",
        }
    }
}

impl fmt::Display for DispositionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for DispositionError {}

fn cause_of(disposition: &StopDisposition) -> Cause {
    (disposition.cause_seq, disposition.cause_header.clone())
}

/// Verifies the exact causal-disposition rule for a decoded type-12 body.
///
/// The function is deterministic and side-effect free. Cause resolution is
/// priority ordered: exact installation first, then proven target supersession
/// or terminal transition, then proven issuer disqualification. Any mismatched
/// or lower-priority cause is refused. Outcome 3 requires all of: unchanged
/// nonterminal target generation, eligibility at `issueCut`, no matching
/// installation in the replayed prefix, a first intervening disqualifying
/// witnessed transition, continuing ineligibility, and no durable deny/claim,
/// F3 alert or recovery fence. Suspension alone and clock-only expiry refuse.
pub fn verify_causal_disposition(
    disposition: &StopDisposition,
    state: &CausalState,
) -> Result<(), DispositionError> {
    if !(1..=3).contains(&disposition.outcome) {
        return Err(DispositionError::UnknownOutcome);
    }
    if disposition.expected != state.expected_generation {
        return Err(DispositionError::ExpectedMismatch);
    }
    let installed = state.installed_generation.is_some() || state.installation_cause.is_some();
    match disposition.outcome {
        1 => {
            let Some(installed_generation) = state.installed_generation else {
                return Err(DispositionError::MissingInstallation);
            };
            if disposition.expected.checked_add(1) != Some(installed_generation) {
                return Err(DispositionError::WrongInstalledGeneration);
            }
            if state
                .installation_cause
                .as_ref()
                .is_none_or(|c| *c != cause_of(disposition))
            {
                return Err(DispositionError::WrongInstallationCause);
            }
            Ok(())
        }
        2 => {
            if installed {
                return Err(DispositionError::InstallationTakesPrecedence);
            }
            if !state.target_superseded_or_terminal {
                return Err(DispositionError::MissingSupersession);
            }
            if state
                .supersession_cause
                .as_ref()
                .is_none_or(|c| *c != cause_of(disposition))
            {
                return Err(DispositionError::WrongSupersessionCause);
            }
            if !state.supersession_is_first_stale_or_terminal {
                return Err(DispositionError::SupersessionNotFirst);
            }
            Ok(())
        }
        3 => {
            if installed {
                return Err(DispositionError::MatchingInstallationExists);
            }
            if state.durably_denied {
                return Err(DispositionError::AlreadyDurablyDenied);
            }
            if state.installed_claim || state.f3_alert || state.recovery_fence {
                return Err(DispositionError::DurableStateExists);
            }
            if !state.target_unchanged_nonterminal {
                return Err(DispositionError::TargetChangedOrTerminal);
            }
            if !state.issuer_eligible_at_issue {
                return Err(DispositionError::IssuerNotEligibleAtIssue);
            }
            if state.suspension_retains_stop_rights {
                return Err(DispositionError::SuspensionRetainsStopRights);
            }
            if state.clock_only_expiry {
                return Err(DispositionError::ClockOnlyExpiry);
            }
            if !state.issuer_still_ineligible {
                return Err(DispositionError::IssuerRegainedEligibility);
            }
            let Some(cause) = state.disqualification_cause.as_ref() else {
                return Err(DispositionError::MissingDisqualification);
            };
            if *cause != cause_of(disposition) {
                return Err(DispositionError::WrongDisqualificationCause);
            }
            if !state.disqualification_is_first_intervening {
                return Err(DispositionError::DisqualificationNotFirst);
            }
            Ok(())
        }
        _ => Err(DispositionError::UnknownOutcome),
    }
}

/// Checks that a type-12 disposition names exactly the same request as a ticket.
pub fn check_ticket_disposition(
    ticket: &MonitorTicket,
    disposition: &StopDisposition,
    issue_cut: u64,
) -> Result<(), DispositionError> {
    let stop = (
        ticket.leaf.stop_payload.alg.name().to_vec(),
        ticket.leaf.stop_payload.digest.clone(),
    );
    let head = (
        ticket.leaf.issue_j_head.alg.name().to_vec(),
        ticket.leaf.issue_j_head.digest.clone(),
    );
    let policy = (
        ticket.leaf.policy.alg.name().to_vec(),
        ticket.leaf.policy.digest.clone(),
    );
    if ticket.account == disposition.account
        && ticket.leaf.lineage == disposition.lineage
        && stop == disposition.stop_payload
        && head == disposition.issue_j_head
        && issue_cut == disposition.issue_cut
        && policy == disposition.policy
    {
        Ok(())
    } else {
        Err(DispositionError::TicketMismatch)
    }
}

/// Canonical dictionary key: account first, then serial, then operator/epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TicketKey {
    /// Account.
    pub account: [u8; 16],
    /// Intake serial.
    pub serial: u64,
    /// Operator.
    pub operator: [u8; 16],
    /// Roster epoch.
    pub roster_epoch: u64,
}

/// One role-indexed disposition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispositionEntry {
    /// Canonical ordering key.
    pub key: TicketKey,
    /// Ticket role object.
    pub ticket: MonitorTicket,
    /// Exact issue cut supplied by the original challenge/cut evidence.
    pub issue_cut: u64,
    /// Type-12 role object.
    pub disposition: StopDisposition,
    /// Replayed causal facts for this exact request.
    pub causal: CausalState,
}

/// A role-separated stop-disposition dictionary.
///
/// This is an in-memory verifier dictionary, not a wire object. Construction
/// enforces canonical ordering by `(account, serial, operator, rosterEpoch)`.
/// A ticket and a floor statement cannot occupy the same role because floor
/// bytes have no representation in this type at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispositionDictionary {
    entries: BTreeMap<TicketKey, DispositionEntry>,
}

impl Default for DispositionDictionary {
    fn default() -> Self {
        Self::new()
    }
}

impl DispositionDictionary {
    /// An empty dictionary.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts an entry only if it is role-consistent, disposition-consistent
    /// and causally valid. A duplicate account/serial/operator/epoch is a
    /// canonical duplicate and is refused as a ticket mismatch.
    pub fn insert(&mut self, entry: DispositionEntry) -> Result<(), DispositionError> {
        let key = TicketKey {
            account: entry.ticket.account,
            serial: entry.ticket.leaf.serial,
            operator: entry.ticket.operator,
            roster_epoch: entry.ticket.roster_epoch,
        };
        if key != entry.key || self.entries.contains_key(&key) {
            return Err(DispositionError::TicketMismatch);
        }
        check_ticket_disposition(&entry.ticket, &entry.disposition, entry.issue_cut)?;
        verify_causal_disposition(&entry.disposition, &entry.causal)?;
        self.entries.insert(key, entry);
        Ok(())
    }

    /// Builds from caller-ordered entries, requiring strict canonical order in
    /// the input as well as in the stored view. This is the negative inverse of
    /// wire canonicalization for a verifier-side dictionary: callers cannot
    /// rely on insertion sorting to launder duplicate or unsorted evidence.
    pub fn from_entries(entries: Vec<DispositionEntry>) -> Result<Self, DispositionError> {
        let mut out = Self::new();
        let mut previous: Option<TicketKey> = None;
        for entry in entries {
            if previous.is_some_and(|prev| prev >= entry.key) {
                return Err(DispositionError::EntriesNotCanonical);
            }
            previous = Some(entry.key);
            out.insert(entry)?;
        }
        Ok(out)
    }

    /// Iterates in canonical account/serial/operator/epoch order.
    pub fn iter(&self) -> impl Iterator<Item = &DispositionEntry> {
        self.entries.values()
    }
}
