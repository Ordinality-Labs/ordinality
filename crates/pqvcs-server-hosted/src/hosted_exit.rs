//! M7 trusted-time exit, custody-purge and portable-replay helpers.
//!
//! This module is deliberately sans-I/O. The service adapter supplies trusted
//! time intervals and exact custody facts; the reducer never reads a clock and
//! never treats tombstones or export bytes as proof evidence by themselves.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::hosted_archive::{decode_export_package, ArchiveObjectKind, HostedArchiveError};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_proofs::change_proof::{
    evaluate_verified_with_objects, ProofTrustAnchors, ProofVerdict,
};

/// Maximum bytes in one custodian or copy identifier.
pub const MAX_EXIT_COPY_ID_BYTES: usize = 4_096;

/// Trusted service time supplied by the hosting adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedServiceTime {
    /// A finite inclusive trusted interval.
    Known(TimeIntervalMs),
    /// The service has no trustworthy current time interval.
    Unknown,
}

impl TrustedServiceTime {
    /// Constructs a zero-width trusted instant.
    pub fn at(now_ms: u64) -> Self {
        match TimeIntervalMs::new(now_ms, now_ms) {
            Ok(interval) => Self::Known(interval),
            Err(_) => Self::Unknown,
        }
    }
}

/// Access decision for an exit-window read, export or download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitAccess {
    /// The complete trusted interval is inside the authorized window.
    Permitted,
    /// The trusted interval reaches beyond the cancellation cutoff.
    DenyScope,
    /// The trusted interval reaches beyond retention expiry without a later
    /// cancellation cutoff taking precedence.
    RetentionExpired,
    /// Time is unknown, so bytes cannot be released.
    TimeUnavailable,
}

/// Evaluates access under the pinned cancellation and retention deadlines.
///
/// Equality is still inside the service window. One millisecond after either
/// applicable deadline is outside it. Because cancellation is a scope denial,
/// a cancelled scope reports `DenyScope` when the interval reaches beyond the
/// cancellation cutoff even if retention would also have expired.
pub fn evaluate_exit_access(
    time: TrustedServiceTime,
    expires_at_ms: u64,
    cancellation_cutoff_ms: Option<u64>,
) -> ExitAccess {
    let TrustedServiceTime::Known(interval) = time else {
        return ExitAccess::TimeUnavailable;
    };
    if let Some(cutoff) = cancellation_cutoff_ms {
        if interval.end_ms() > cutoff {
            return ExitAccess::DenyScope;
        }
    }
    if interval.end_ms() > expires_at_ms {
        return ExitAccess::RetentionExpired;
    }
    ExitAccess::Permitted
}

/// Returns whether deletion may begin. Deletion requires the complete trusted
/// interval to be after expiry; exact expiry equality is not expired.
pub fn deletion_time_permitted(time: TrustedServiceTime, expires_at_ms: u64) -> bool {
    match time {
        TrustedServiceTime::Known(interval) => interval.start_ms() > expires_at_ms,
        TrustedServiceTime::Unknown => false,
    }
}

/// Checked lifecycle deadlines derived from pinned terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitDeadlines {
    /// Retention expiry.
    pub expires_at_ms: u64,
    /// Inclusive cancellation export/read cutoff, when cancelled.
    pub cancellation_cutoff_ms: Option<u64>,
    /// First time at which purge is due.
    pub purge_due_ms: u64,
    /// Approved backup retirement deadline.
    pub backup_deadline_ms: u64,
}

/// Computes deadlines using checked arithmetic. `backup_lag_ms` is measured
/// from retention expiry, matching the M7 purge/backup deadline ordering.
pub fn exit_deadlines(
    intake_ms: u64,
    retention_ms: u64,
    first_cancel_ms: Option<u64>,
    cancellation_export_ms: u64,
    deletion_lag_ms: u64,
    backup_lag_ms: u64,
) -> Result<ExitDeadlines, HostedExitError> {
    let expires_at_ms = intake_ms
        .checked_add(retention_ms)
        .ok_or(HostedExitError::InvalidSchedule("retention-expiry"))?;
    let cancellation_cutoff_ms = first_cancel_ms
        .map(|cancel| {
            cancel
                .checked_add(cancellation_export_ms)
                .ok_or(HostedExitError::InvalidSchedule("cancellation-cutoff"))
        })
        .transpose()?;
    let purge_due_ms = expires_at_ms
        .checked_add(deletion_lag_ms)
        .ok_or(HostedExitError::InvalidSchedule("purge-due"))?;
    let backup_deadline_ms = expires_at_ms
        .checked_add(backup_lag_ms)
        .ok_or(HostedExitError::InvalidSchedule("backup-deadline"))?;
    Ok(ExitDeadlines {
        expires_at_ms,
        cancellation_cutoff_ms,
        purge_due_ms,
        backup_deadline_ms,
    })
}

/// Copy classes that must be accounted for by an exit purge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostedCopyClass {
    /// Accepted original object bytes.
    AcceptedOriginal,
    /// Unpublished staging bytes.
    Staging,
    /// Derived index copies.
    Index,
    /// Derived report copies.
    Report,
    /// Derived projection copies.
    Projection,
    /// Copies embedded in queued work.
    QueuedCopy,
    /// Runtime or offline cache copies.
    Cache,
    /// Frozen export artifact copies.
    ExportArtifact,
    /// Replica copies in independent storage.
    Replica,
    /// Backup copies in backup custody.
    Backup,
}

impl HostedCopyClass {
    /// Every copy class in deterministic order.
    pub const ALL: [Self; 10] = [
        Self::AcceptedOriginal,
        Self::Staging,
        Self::Index,
        Self::Report,
        Self::Projection,
        Self::QueuedCopy,
        Self::Cache,
        Self::ExportArtifact,
        Self::Replica,
        Self::Backup,
    ];

    /// Stable diagnostic label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::AcceptedOriginal => "accepted-original",
            Self::Staging => "staging",
            Self::Index => "index",
            Self::Report => "report",
            Self::Projection => "projection",
            Self::QueuedCopy => "queued-copy",
            Self::Cache => "cache",
            Self::ExportArtifact => "export-artifact",
            Self::Replica => "replica",
            Self::Backup => "backup",
        }
    }
}

/// Per-item backup key-erasure posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupKeyErasure {
    /// The approved terms do not use per-item key erasure.
    NotPermitted,
    /// Per-item key erasure is explicitly permitted and independently verified.
    VerifiablePerItem,
}

/// Evidence that backup copies were retired inside the approved deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRetirementEvidence {
    /// Distinct custodians whose backup copies were retired.
    pub custodians: Vec<Vec<u8>>,
    /// Number of retired backup copies.
    pub copies_retired: usize,
    /// Key-erasure posture used for retirement.
    pub key_erasure: BackupKeyErasure,
    /// Trusted interval at which retirement completed.
    pub retired_at: TimeIntervalMs,
}

/// Purge outcome for one copy class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyClassOutcome {
    /// Copy class accounted for.
    pub class: HostedCopyClass,
    /// Number of copies removed.
    pub copies_removed: usize,
}

/// Complete copy-class purge report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyPurgeReport {
    /// One outcome for every copy class, including zero-count classes.
    pub class_outcomes: Vec<CopyClassOutcome>,
    /// Whether the authorized deletion marker is retained.
    pub deletion_marker_retained: bool,
    /// Whether the authorized retry marker is retained.
    pub retry_marker_retained: bool,
}

/// Errors in the trusted-time exit/custody reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedExitError {
    /// Deadline arithmetic overflowed or was inconsistent.
    InvalidSchedule(&'static str),
    /// A custodian or copy identifier was empty, oversized or duplicated.
    MalformedCopy(&'static str),
    /// Time is unknown and the operation is therefore blocked.
    TimeUnavailable,
    /// Backup retirement was attempted after the approved deadline.
    BackupDeadlineMissed,
    /// Verifiable per-item key erasure was claimed without verification.
    BackupErasureUnverified,
    /// Backup copies remain but no retirement evidence exists.
    BackupNotRetired,
    /// Backup custody was never represented.
    MissingBackupCustody,
    /// Backup retirement was repeated.
    DuplicateBackupRetirement,
    /// The requested residual marker is not authorized by the pinned terms.
    ResidualMarkerNotPermitted(&'static str),
    /// Purge was requested before the trusted interval was after expiry.
    PrematurePurge,
    /// A portable export proof was refused by the M5 verifier.
    PortableReplayRefused(&'static str),
    /// A portable export proof remained incomplete.
    PortableReplayIncomplete,
    /// Canonical export decoding failed.
    Archive(HostedArchiveError),
}

impl HostedExitError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidSchedule(_) => "ERR_M7_EXIT_SCHEDULE",
            Self::MalformedCopy(_) => "ERR_M7_EXIT_COPY",
            Self::TimeUnavailable => "ERR_M7_EXIT_TIME_UNKNOWN",
            Self::BackupDeadlineMissed => "ERR_M7_BACKUP_DEADLINE",
            Self::BackupErasureUnverified => "ERR_M7_BACKUP_KEY_ERASURE",
            Self::BackupNotRetired => "ERR_M7_BACKUP_NOT_RETIRED",
            Self::MissingBackupCustody => "ERR_M7_BACKUP_CUSTODY",
            Self::DuplicateBackupRetirement => "ERR_M7_BACKUP_RETIREMENT_CONFLICT",
            Self::ResidualMarkerNotPermitted(_) => "ERR_M7_RESIDUAL_MARKER",
            Self::PrematurePurge => "ERR_M7_PREMATURE_PURGE",
            Self::PortableReplayRefused(code) => code,
            Self::PortableReplayIncomplete => "ERR_PCC_MISSING_OBJECT",
            Self::Archive(error) => error.code(),
        }
    }
}

impl fmt::Display for HostedExitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl std::error::Error for HostedExitError {}

impl From<HostedArchiveError> for HostedExitError {
    fn from(error: HostedArchiveError) -> Self {
        Self::Archive(error)
    }
}

type CustodyCopyKey = (Vec<u8>, Vec<u8>);

/// Exact per-proof copy custody ledger used to certify exit purge evidence.
#[derive(Debug, Clone, Default)]
pub struct CustodyCopyLedger {
    copies: BTreeMap<HostedCopyClass, BTreeSet<CustodyCopyKey>>,
    backup_retirement: Option<BackupRetirementEvidence>,
    deletion_marker: bool,
    retry_marker: bool,
}

impl CustodyCopyLedger {
    /// Records one exact copy in a custodian. Copy identifiers are evidence
    /// references, never credentials or raw key material.
    pub fn record_copy(
        &mut self,
        class: HostedCopyClass,
        custodian: &[u8],
        copy_id: &[u8],
    ) -> Result<(), HostedExitError> {
        if custodian.is_empty()
            || custodian.len() > MAX_EXIT_COPY_ID_BYTES
            || copy_id.is_empty()
            || copy_id.len() > MAX_EXIT_COPY_ID_BYTES
        {
            return Err(HostedExitError::MalformedCopy("copy-identity"));
        }
        let inserted = self
            .copies
            .entry(class)
            .or_default()
            .insert((custodian.to_vec(), copy_id.to_vec()));
        if !inserted {
            return Err(HostedExitError::MalformedCopy("duplicate-copy"));
        }
        Ok(())
    }

    /// Retires every backup copy before or exactly at the approved deadline.
    /// Verifiable per-item key erasure requires the caller-supplied independent
    /// verification bit; this reducer never accepts unverifiable erasure claims.
    pub fn retire_backups(
        &mut self,
        time: TrustedServiceTime,
        backup_deadline_ms: u64,
        key_erasure: BackupKeyErasure,
        key_erasure_verified: bool,
    ) -> Result<BackupRetirementEvidence, HostedExitError> {
        let TrustedServiceTime::Known(interval) = time else {
            return Err(HostedExitError::TimeUnavailable);
        };
        if interval.end_ms() > backup_deadline_ms {
            return Err(HostedExitError::BackupDeadlineMissed);
        }
        if key_erasure == BackupKeyErasure::VerifiablePerItem && !key_erasure_verified {
            return Err(HostedExitError::BackupErasureUnverified);
        }
        if self.backup_retirement.is_some() {
            return Err(HostedExitError::DuplicateBackupRetirement);
        }
        let backup_copies = self.copies.entry(HostedCopyClass::Backup).or_default();
        if backup_copies.is_empty() {
            return Err(HostedExitError::MissingBackupCustody);
        }
        let mut custodians = BTreeSet::new();
        for (custodian, _) in backup_copies.iter() {
            custodians.insert(custodian.clone());
        }
        let copies_retired = backup_copies.len();
        backup_copies.clear();
        let evidence = BackupRetirementEvidence {
            custodians: custodians.into_iter().collect(),
            copies_retired,
            key_erasure,
            retired_at: interval,
        };
        self.backup_retirement = Some(evidence.clone());
        Ok(evidence)
    }

    /// Purges every primary copy class after expiry. Backup copies are not
    /// hidden inside this outcome: they remain explicitly visible until the
    /// separate approved backup-retirement step, which may complete later but
    /// never after its pinned deadline. Exactly the deletion and retry markers
    /// authorized by pinned terms are retained.
    pub fn purge_after_expiry(
        &mut self,
        time: TrustedServiceTime,
        expires_at_ms: u64,
        permitted_residual_markers: &[Vec<u8>],
    ) -> Result<CopyPurgeReport, HostedExitError> {
        if time == TrustedServiceTime::Unknown {
            return Err(HostedExitError::TimeUnavailable);
        }
        if !deletion_time_permitted(time, expires_at_ms) {
            return Err(HostedExitError::PrematurePurge);
        }
        if !permitted_residual_markers
            .iter()
            .any(|marker| marker.as_slice() == b"deletion-marker")
        {
            return Err(HostedExitError::ResidualMarkerNotPermitted(
                "deletion-marker",
            ));
        }
        if !permitted_residual_markers
            .iter()
            .any(|marker| marker.as_slice() == b"retry-marker")
        {
            return Err(HostedExitError::ResidualMarkerNotPermitted("retry-marker"));
        }
        let mut class_outcomes = Vec::new();
        for class in HostedCopyClass::ALL {
            let copies = self.copies.entry(class).or_default();
            let copies_removed = if class == HostedCopyClass::Backup {
                if self.backup_retirement.is_some() {
                    copies.len()
                } else {
                    0
                }
            } else {
                copies.len()
            };
            if class != HostedCopyClass::Backup || self.backup_retirement.is_some() {
                copies.clear();
            }
            class_outcomes.push(CopyClassOutcome {
                class,
                copies_removed,
            });
        }
        self.deletion_marker = true;
        self.retry_marker = true;
        Ok(CopyPurgeReport {
            class_outcomes,
            deletion_marker_retained: true,
            retry_marker_retained: true,
        })
    }

    /// Certifies that no byte-bearing copy remains in any class and only the
    /// two retained markers remain as residual state.
    pub fn residuals_only(&self) -> bool {
        self.deletion_marker && self.retry_marker && self.copies.values().all(BTreeSet::is_empty)
    }

    /// Returns backup retirement evidence, if retirement completed.
    pub fn backup_retirement(&self) -> Option<&BackupRetirementEvidence> {
        self.backup_retirement.as_ref()
    }
}

/// Portable replay result for a frozen export artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableReplayReport {
    /// Number of exported proof sets independently replayed.
    pub proof_count: usize,
    /// Proof IDs in canonical export order.
    pub proof_ids: Vec<[u8; 48]>,
    /// Accepted envelope digests in canonical export order.
    pub envelope_digests: Vec<[u8; 48]>,
}

/// Replays every proof embedded in a frozen export using only the export bytes,
/// the exact content-addressed objects embedded with each proof set, and
/// caller-supplied [`ProofTrustAnchors`].
///
/// This is the portable offline check: it does not consult service state,
/// network object lookup, diagnostic JSON or wall-clock time. It fails closed
/// when trust anchors are empty, when a proof set is missing an explicit
/// `evaluation_time_ms`, or when any cryptographic signature fails verification.
pub fn verify_export_portable(
    export_package: &[u8],
    trust_anchors: &ProofTrustAnchors,
) -> Result<PortableReplayReport, HostedExitError> {
    if trust_anchors.is_empty() {
        return Err(HostedExitError::PortableReplayRefused(
            "ERR_M7_PORTABLE_TRUST_ANCHORS",
        ));
    }
    let decoded = decode_export_package(export_package)?;
    let mut envelope_digests = Vec::new();
    for proof_set in &decoded.proof_sets {
        let evaluation_time_ms =
            proof_set
                .evaluation_time_ms
                .ok_or(HostedExitError::PortableReplayRefused(
                    "ERR_M7_PORTABLE_TIME_MISSING",
                ))?;
        let mut proof_bytes = None;
        let mut objects = BTreeMap::new();
        for object in &proof_set.objects {
            if object.kind == ArchiveObjectKind::Proof && object.object_id == proof_set.proof_id {
                proof_bytes = Some(object.bytes.as_slice());
            } else {
                objects.insert(object.object_id.to_vec(), object.bytes.clone());
            }
        }
        let proof_bytes = proof_bytes.ok_or(HostedExitError::Archive(
            HostedArchiveError::MalformedInput("proof object ordering"),
        ))?;
        match evaluate_verified_with_objects(
            proof_bytes,
            evaluation_time_ms,
            &objects,
            trust_anchors,
        ) {
            ProofVerdict::Accepted(accepted) => {
                if accepted.digests.change_proof_envelope != proof_set.proof_digest {
                    return Err(HostedExitError::PortableReplayRefused(
                        "ERR_M7_PORTABLE_DIGEST",
                    ));
                }
                envelope_digests.push(accepted.digests.change_proof_envelope);
            }
            ProofVerdict::Refused(refusal) => {
                return Err(HostedExitError::PortableReplayRefused(refusal.code_str()));
            }
            ProofVerdict::Incomplete(_) => {
                return Err(HostedExitError::PortableReplayIncomplete);
            }
        }
    }
    Ok(PortableReplayReport {
        proof_count: decoded.proof_sets.len(),
        proof_ids: decoded.proof_ids,
        envelope_digests,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ms: u64) -> TrustedServiceTime {
        TrustedServiceTime::at(ms)
    }

    #[test]
    fn m7exit_time_boundaries_cover_both_orderings_and_unknown_time() {
        assert_eq!(
            evaluate_exit_access(at(120), 200, Some(120)),
            ExitAccess::Permitted
        );
        assert_eq!(
            evaluate_exit_access(at(121), 200, Some(120)),
            ExitAccess::DenyScope
        );
        assert_eq!(
            evaluate_exit_access(at(200), 200, Some(300)),
            ExitAccess::Permitted
        );
        assert_eq!(
            evaluate_exit_access(at(201), 200, Some(300)),
            ExitAccess::RetentionExpired
        );
        assert_eq!(
            evaluate_exit_access(TrustedServiceTime::Unknown, 200, Some(300)),
            ExitAccess::TimeUnavailable
        );
        assert!(!deletion_time_permitted(at(200), 200));
        assert!(deletion_time_permitted(at(201), 200));
        assert!(!deletion_time_permitted(TrustedServiceTime::Unknown, 201));
    }

    #[test]
    fn m7exit_copy_purge_accounts_for_every_class_and_retains_markers_only() {
        let mut ledger = CustodyCopyLedger::default();
        for (index, class) in HostedCopyClass::ALL.iter().copied().enumerate() {
            let id = format!("copy-{index}");
            ledger
                .record_copy(class, b"data-custodian", id.as_bytes())
                .unwrap();
        }
        ledger
            .record_copy(HostedCopyClass::Backup, b"backup-custodian", b"backup-2")
            .unwrap();
        let retirement = ledger
            .retire_backups(at(220), 220, BackupKeyErasure::VerifiablePerItem, true)
            .unwrap();
        assert_eq!(retirement.copies_retired, 2);
        assert_eq!(retirement.custodians.len(), 2);
        let markers = vec![b"deletion-marker".to_vec(), b"retry-marker".to_vec()];
        assert_eq!(
            ledger
                .purge_after_expiry(at(200), 200, &markers)
                .unwrap_err(),
            HostedExitError::PrematurePurge
        );
        let report = ledger.purge_after_expiry(at(201), 200, &markers).unwrap();
        assert_eq!(report.class_outcomes.len(), HostedCopyClass::ALL.len());
        assert!(report.class_outcomes.iter().any(|outcome| {
            outcome.class == HostedCopyClass::QueuedCopy && outcome.copies_removed == 1
        }));
        assert!(ledger.residuals_only());
    }

    #[test]
    fn m7exit_backup_deadline_and_unverified_key_erasure_fail_closed() {
        let mut ledger = CustodyCopyLedger::default();
        ledger
            .record_copy(HostedCopyClass::Backup, b"backup-custodian", b"backup")
            .unwrap();
        assert_eq!(
            ledger
                .retire_backups(at(221), 220, BackupKeyErasure::NotPermitted, false)
                .unwrap_err(),
            HostedExitError::BackupDeadlineMissed
        );
        assert_eq!(
            ledger
                .retire_backups(at(220), 220, BackupKeyErasure::VerifiablePerItem, false)
                .unwrap_err(),
            HostedExitError::BackupErasureUnverified
        );
    }

    #[test]
    fn m7exit_portable_replay_refuses_empty_trust_anchors() {
        assert_eq!(
            verify_export_portable(b"not-even-decoded", &ProofTrustAnchors::empty()).unwrap_err(),
            HostedExitError::PortableReplayRefused("ERR_M7_PORTABLE_TRUST_ANCHORS")
        );
    }
}
