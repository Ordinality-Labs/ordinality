use std::collections::BTreeSet;

use crate::hosted_operations::AlertSeverity;

use super::containment::{validate_dual_recovery_approvals, RecoveryApproval};
use super::routing::{
    require_nonzero16, require_nonzero48, HostedIncidentError, IncidentRole, OnCallSchedule,
};
use super::{MAX_APPROVAL_FACTS, MAX_COMPLETED_DRILLS};

/// Drill families required before the synthetic release gate may pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IncidentDrillKind {
    /// Service outage drill.
    ServiceOutage,
    /// Suspected misdelivery drill.
    SuspectedMisdelivery,
    /// Key or operator compromise drill.
    KeyCompromise,
    /// Conflicting witness drill.
    ConflictingWitnesses,
    /// Failed restore drill.
    FailedRestore,
    /// Canary abort drill.
    CanaryAbort,
    /// Compatible rollback before successor commit.
    CompatibleRollback,
    /// Forward-only recovery after rotation or successor commit.
    ForwardRecoveryAfterRotation,
    /// Tenant cancellation, download, shutdown, isolated replay and deletion drill.
    TenantCancellationExit,
    /// Lost telemetry drill preserving proof/authorization verdicts.
    LostTelemetry,
    /// Rollout halt drill.
    HaltControl,
    /// Scoped write-freeze drill.
    ScopedWriteFreeze,
    /// Dual recovery approval drill.
    DualRecoveryApproval,
}

impl IncidentDrillKind {
    /// Required release-gate drill inventory in deterministic order.
    pub const fn required() -> [Self; 13] {
        [
            Self::ServiceOutage,
            Self::SuspectedMisdelivery,
            Self::KeyCompromise,
            Self::ConflictingWitnesses,
            Self::FailedRestore,
            Self::CanaryAbort,
            Self::CompatibleRollback,
            Self::ForwardRecoveryAfterRotation,
            Self::TenantCancellationExit,
            Self::LostTelemetry,
            Self::HaltControl,
            Self::ScopedWriteFreeze,
            Self::DualRecoveryApproval,
        ]
    }

    /// Stable machine-readable drill identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::ServiceOutage => "service-outage",
            Self::SuspectedMisdelivery => "suspected-misdelivery",
            Self::KeyCompromise => "key-compromise",
            Self::ConflictingWitnesses => "conflicting-witnesses",
            Self::FailedRestore => "failed-restore",
            Self::CanaryAbort => "canary-abort",
            Self::CompatibleRollback => "compatible-rollback",
            Self::ForwardRecoveryAfterRotation => "forward-recovery-after-rotation",
            Self::TenantCancellationExit => "tenant-cancellation-exit",
            Self::LostTelemetry => "lost-telemetry",
            Self::HaltControl => "halt-control",
            Self::ScopedWriteFreeze => "scoped-write-freeze",
            Self::DualRecoveryApproval => "dual-recovery-approval",
        }
    }
}

/// Approval authority families for external terms and named-rollout controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ApprovalAuthority {
    /// Founder approval of external terms.
    FounderTerms,
    /// Operations approval of external terms.
    OperationsTerms,
    /// Legal approval of external terms.
    LegalTerms,
    /// Tenant acknowledgement of the exact terms revision.
    TenantAcknowledgement,
    /// Release-owner approval of the named rollout control.
    ReleaseOwner,
    /// Operations approval of the named rollout control.
    OperationsRollout,
    /// Security approval of the named rollout control.
    SecurityRollout,
}

/// Required external-terms approval roles.
pub const TERMS_APPROVAL_ROLES: [ApprovalAuthority; 4] = [
    ApprovalAuthority::FounderTerms,
    ApprovalAuthority::OperationsTerms,
    ApprovalAuthority::LegalTerms,
    ApprovalAuthority::TenantAcknowledgement,
];

/// Required rollout approval roles.
pub const ROLLOUT_APPROVAL_ROLES: [ApprovalAuthority; 3] = [
    ApprovalAuthority::ReleaseOwner,
    ApprovalAuthority::OperationsRollout,
    ApprovalAuthority::SecurityRollout,
];

/// Decision carried by one signed approval fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ApprovalDecision {
    /// Continue is explicitly approved for the exact subject digest.
    Continue,
    /// Approval is still pending.
    Pending,
    /// Revision is required before any approval.
    Revise,
    /// Stop is explicitly decided.
    Stop,
}

/// Signed or independently authenticated approval fact supplied by an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedApprovalFact {
    /// Approval authority role.
    pub authority: ApprovalAuthority,
    /// Exact subject digest approved.
    pub subject_digest: [u8; 48],
    /// Digest of the approval record.
    pub approval_digest: [u8; 48],
    /// Pseudonymous signer alias.
    pub signer_alias: [u8; 16],
    /// Decision carried by the approval.
    pub decision: ApprovalDecision,
    /// Whether the approval is revoked.
    pub revoked: bool,
    /// Inclusive validity start.
    pub not_before_ms: u64,
    /// Time at which the decision was made.
    pub approved_at_ms: u64,
    /// Exclusive validity end.
    pub expires_at_ms: u64,
}

impl SignedApprovalFact {
    fn validate(
        &self,
        authority: ApprovalAuthority,
        subject_digest: &[u8; 48],
        evaluation_time_ms: u64,
    ) -> Result<(), HostedIncidentError> {
        if self.authority != authority {
            return Err(HostedIncidentError::ApprovalMismatch("approval authority"));
        }
        if self.subject_digest != *subject_digest {
            return Err(HostedIncidentError::ApprovalMismatch("approval subject"));
        }
        require_nonzero48(&self.approval_digest, "approval digest")?;
        require_nonzero16(&self.signer_alias, "approval signer")?;
        if self.decision != ApprovalDecision::Continue {
            return Err(HostedIncidentError::MissingApproval(
                "continue approval decision",
            ));
        }
        if self.revoked {
            return Err(HostedIncidentError::MissingApproval("revoked approval"));
        }
        if self.not_before_ms >= self.expires_at_ms
            || self.approved_at_ms < self.not_before_ms
            || self.approved_at_ms >= self.expires_at_ms
            || evaluation_time_ms < self.not_before_ms
            || evaluation_time_ms >= self.expires_at_ms
        {
            return Err(HostedIncidentError::MissingApproval("expired approval"));
        }
        Ok(())
    }
}

fn validate_approval_set(
    facts: &[SignedApprovalFact],
    required_roles: &[ApprovalAuthority],
    subject_digest: &[u8; 48],
    evaluation_time_ms: u64,
    family: &'static str,
) -> Result<u64, HostedIncidentError> {
    require_nonzero48(subject_digest, family)?;
    if facts.len() > MAX_APPROVAL_FACTS || facts.len() != required_roles.len() {
        return Err(HostedIncidentError::MissingApproval(family));
    }
    let mut seen_roles = BTreeSet::new();
    let mut seen_signers = BTreeSet::new();
    let mut valid_until = u64::MAX;
    for (index, role) in required_roles.iter().enumerate() {
        let Some(fact) = facts.get(index) else {
            return Err(HostedIncidentError::MissingApproval(family));
        };
        fact.validate(*role, subject_digest, evaluation_time_ms)?;
        if !seen_roles.insert(*role) || !seen_signers.insert(fact.signer_alias) {
            return Err(HostedIncidentError::ApprovalMismatch(
                "approval independence",
            ));
        }
        valid_until = valid_until.min(fact.expires_at_ms);
    }
    if seen_roles.len() != required_roles.len() {
        return Err(HostedIncidentError::MissingApproval(family));
    }
    Ok(valid_until)
}

/// Disposition of a named decision gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GateDisposition {
    /// Decision is absent.
    Missing,
    /// Decision is pending.
    Pending,
    /// Continue is explicitly approved for the exact revision.
    Continue,
    /// Revision is required.
    Revise,
    /// Stop is decided.
    Stop,
}

/// Environment represented by the release evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReleaseEnvironment {
    /// Disposable internal/synthetic control evaluation.
    Synthetic,
    /// External named-cohort admission. This M7 engineering reducer always blocks it.
    ExternalNamedCohort,
}

/// Input for synthetic release-gate evaluation.
#[derive(Debug, Clone, Copy)]
pub struct ReleaseControlInput<'a> {
    /// Environment being evaluated.
    pub environment: ReleaseEnvironment,
    /// External-terms disposition.
    pub terms_disposition: GateDisposition,
    /// Pilot disposition.
    pub pilot_disposition: GateDisposition,
    /// Named-cohort rollout disposition.
    pub cohort_disposition: GateDisposition,
    /// Exact signed terms digest.
    pub terms_digest: [u8; 48],
    /// Exact rollout-control digest binding cohort, build, terms and exit plan.
    pub rollout_digest: [u8; 48],
    /// Named cohort digest.
    pub cohort_digest: [u8; 48],
    /// Candidate build digest.
    pub build_digest: [u8; 48],
    /// Operator independence evidence digest.
    pub operator_evidence_digest: [u8; 48],
    /// Monitoring-window evidence digest.
    pub monitoring_window_digest: [u8; 48],
    /// Exit-plan evidence digest.
    pub exit_plan_digest: [u8; 48],
    /// Pseudonymous abort-owner alias.
    pub abort_owner_alias: [u8; 16],
    /// Digest of the validated on-call roster artifact.
    pub incident_roster_digest: [u8; 48],
    /// Terms approval facts in [`TERMS_APPROVAL_ROLES`] order.
    pub terms_approvals: &'a [SignedApprovalFact],
    /// Rollout approval facts in [`ROLLOUT_APPROVAL_ROLES`] order.
    pub rollout_approvals: &'a [SignedApprovalFact],
    /// Completed drill inventory.
    pub completed_drills: &'a [IncidentDrillKind],
    /// Scope used in the dual recovery approval drill.
    pub scope_digest: [u8; 48],
    /// Incident used in the dual recovery approval drill.
    pub incident_digest: [u8; 48],
    /// Recovery-plan digest used in the dual recovery approval drill.
    pub recovery_plan_digest: [u8; 48],
    /// Dual recovery approval facts.
    pub recovery_approvals: &'a [RecoveryApproval],
    /// Active alert, when any.
    pub active_alert: Option<AlertSeverity>,
    /// Whether a promotion halt is active.
    pub promotion_halt_active: bool,
    /// Whether a scoped write freeze is active.
    pub write_freeze_active: bool,
    /// Whether any external payload bytes were admitted.
    pub external_payload_present: bool,
    /// Evaluation timestamp.
    pub evaluation_time_ms: u64,
}

/// Synthetic release-control permit. This is not external enablement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntheticReleasePermit {
    /// Cohort digest.
    pub cohort_digest: [u8; 48],
    /// Rollout-control digest.
    pub rollout_digest: [u8; 48],
    /// Build digest.
    pub build_digest: [u8; 48],
    /// Earliest approval expiry.
    pub valid_until_ms: u64,
    /// Whether manual activation is required. Always true.
    pub manual_activation_required: bool,
    /// Whether automatic promotion is enabled. Always false.
    pub automatic_promotion: bool,
    /// Whether external payload admission is enabled. Always false.
    external_payload_admission: bool,
}

impl SyntheticReleasePermit {
    /// Whether this decision input enables external payload admission. Always false.
    pub const fn external_payload_admission(&self) -> bool {
        self.external_payload_admission
    }
}

/// Evaluates the fail-closed synthetic release gate.
pub fn evaluate_release_gate(
    input: ReleaseControlInput<'_>,
    schedule: &OnCallSchedule,
) -> Result<SyntheticReleasePermit, HostedIncidentError> {
    if input.environment != ReleaseEnvironment::Synthetic {
        return Err(HostedIncidentError::ReleaseBlocked(
            "external cohort admission closed",
        ));
    }
    if input.terms_disposition != GateDisposition::Continue
        || input.pilot_disposition != GateDisposition::Continue
        || input.cohort_disposition != GateDisposition::Continue
    {
        return Err(HostedIncidentError::ReleaseBlocked(
            "decision gate not continue",
        ));
    }
    for (digest, field) in [
        (&input.terms_digest, "terms digest"),
        (&input.rollout_digest, "rollout digest"),
        (&input.cohort_digest, "cohort digest"),
        (&input.build_digest, "build digest"),
        (&input.operator_evidence_digest, "operator evidence digest"),
        (&input.monitoring_window_digest, "monitoring window digest"),
        (&input.exit_plan_digest, "exit plan digest"),
        (&input.incident_roster_digest, "incident roster digest"),
        (&input.scope_digest, "scope digest"),
        (&input.incident_digest, "incident digest"),
        (&input.recovery_plan_digest, "recovery plan digest"),
    ] {
        require_nonzero48(digest, field)?;
    }
    require_nonzero16(&input.abort_owner_alias, "abort owner")?;
    if input.evaluation_time_ms == 0 {
        return Err(HostedIncidentError::InvalidInput("release evaluation time"));
    }
    for role in IncidentRole::all() {
        schedule.covering_assignment(role, input.evaluation_time_ms)?;
    }
    let terms_valid_until = validate_approval_set(
        input.terms_approvals,
        &TERMS_APPROVAL_ROLES,
        &input.terms_digest,
        input.evaluation_time_ms,
        "external terms approvals",
    )?;
    let rollout_valid_until = validate_approval_set(
        input.rollout_approvals,
        &ROLLOUT_APPROVAL_ROLES,
        &input.rollout_digest,
        input.evaluation_time_ms,
        "rollout approvals",
    )?;
    if input.completed_drills.len() > MAX_COMPLETED_DRILLS {
        return Err(HostedIncidentError::CapacityExceeded("completed drills"));
    }
    let mut drills = BTreeSet::new();
    for drill in input.completed_drills {
        if !drills.insert(*drill) {
            return Err(HostedIncidentError::ReleaseBlocked(
                "duplicate drill evidence",
            ));
        }
    }
    for required in IncidentDrillKind::required() {
        if !drills.contains(&required) {
            return Err(HostedIncidentError::ReleaseBlocked(required.id()));
        }
    }
    let dual = validate_dual_recovery_approvals(
        input.recovery_approvals,
        input.incident_digest,
        input.scope_digest,
        input.recovery_plan_digest,
        input.evaluation_time_ms,
    )?;
    if input.active_alert == Some(AlertSeverity::None) {
        return Err(HostedIncidentError::InvalidInput("active alert severity"));
    }
    if input.active_alert.is_some() {
        return Err(HostedIncidentError::ReleaseBlocked("active alert"));
    }
    if input.promotion_halt_active {
        return Err(HostedIncidentError::ReleaseBlocked("promotion halt"));
    }
    if input.write_freeze_active {
        return Err(HostedIncidentError::ReleaseBlocked("active write freeze"));
    }
    if input.external_payload_present {
        return Err(HostedIncidentError::ReleaseBlocked(
            "external payload admitted",
        ));
    }
    Ok(SyntheticReleasePermit {
        cohort_digest: input.cohort_digest,
        rollout_digest: input.rollout_digest,
        build_digest: input.build_digest,
        valid_until_ms: terms_valid_until
            .min(rollout_valid_until)
            .min(dual.valid_until_ms),
        manual_activation_required: true,
        automatic_promotion: false,
        external_payload_admission: false,
    })
}
