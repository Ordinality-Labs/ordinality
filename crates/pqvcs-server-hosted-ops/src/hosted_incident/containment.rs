use std::collections::BTreeSet;

use pqvcs_wire::sha384;

use super::routing::{require_nonzero16, require_nonzero48, HostedIncidentError, IncidentRole};
use super::{
    MAX_ACTIVE_WRITE_FREEZES, MAX_EVIDENCE_CAPABILITIES, MAX_EVIDENCE_ITEMS_PER_ACCESS,
    RECOVERY_APPROVAL_PAIR_TAG,
};

/// Fixed incident-evidence capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IncidentEvidenceCapability {
    /// Read redacted incident metadata and timestamps.
    ReadMetadata,
    /// Read independently checkpointed audit metadata.
    ReadAuditCheckpoint,
    /// Export redacted evidence references and digests.
    ExportRedactedEvidence,
    /// Open sealed preserved evidence under custody controls.
    OpenPreservedEvidence,
}

/// Access class granted for incident evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceAccessClass {
    /// Redacted metadata, digests, timestamps and references only.
    RedactedMetadata,
    /// Sealed preserved evidence; plaintext payload access has no representation.
    SealedPreservedEvidence,
}

/// Role capabilities in the frozen evidence-access matrix.
pub fn evidence_capabilities_for_role(role: IncidentRole) -> &'static [IncidentEvidenceCapability] {
    match role {
        IncidentRole::IncidentCommander => &[
            IncidentEvidenceCapability::ReadMetadata,
            IncidentEvidenceCapability::ReadAuditCheckpoint,
            IncidentEvidenceCapability::ExportRedactedEvidence,
        ],
        IncidentRole::OperationsResponder => &[
            IncidentEvidenceCapability::ReadMetadata,
            IncidentEvidenceCapability::ReadAuditCheckpoint,
        ],
        IncidentRole::SecurityCustodyOwner => &[
            IncidentEvidenceCapability::ReadMetadata,
            IncidentEvidenceCapability::ReadAuditCheckpoint,
            IncidentEvidenceCapability::ExportRedactedEvidence,
            IncidentEvidenceCapability::OpenPreservedEvidence,
        ],
        IncidentRole::RecoveryOwner => &[
            IncidentEvidenceCapability::ReadMetadata,
            IncidentEvidenceCapability::ReadAuditCheckpoint,
        ],
        IncidentRole::CommunicationsOwner => &[IncidentEvidenceCapability::ReadMetadata],
        IncidentRole::PostIncidentReviewer => &[
            IncidentEvidenceCapability::ReadMetadata,
            IncidentEvidenceCapability::ExportRedactedEvidence,
        ],
    }
}

/// Scoped, pseudonymous, expiring incident-evidence permit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentEvidencePermit {
    /// Scope digest.
    pub scope_digest: [u8; 48],
    /// Incident digest.
    pub incident_digest: [u8; 48],
    /// Pseudonymous actor alias.
    pub actor_alias: [u8; 16],
    /// Fixed role of the actor.
    pub role: IncidentRole,
    /// Capabilities granted by this permit.
    pub capabilities: BTreeSet<IncidentEvidenceCapability>,
    /// Inclusive start of permit validity.
    pub not_before_ms: u64,
    /// Exclusive end of permit validity.
    pub expires_at_ms: u64,
    /// Maximum evidence items in one access.
    pub max_items: u32,
}

impl IncidentEvidencePermit {
    fn validate(&self) -> Result<(), HostedIncidentError> {
        require_nonzero48(&self.scope_digest, "evidence permit scope")?;
        require_nonzero48(&self.incident_digest, "evidence permit incident")?;
        require_nonzero16(&self.actor_alias, "evidence permit actor")?;
        if self.capabilities.is_empty() || self.capabilities.len() > MAX_EVIDENCE_CAPABILITIES {
            return Err(HostedIncidentError::CapacityExceeded(
                "evidence capabilities",
            ));
        }
        if self.not_before_ms >= self.expires_at_ms {
            return Err(HostedIncidentError::InvalidInput(
                "evidence permit interval",
            ));
        }
        if self.max_items == 0 || self.max_items > MAX_EVIDENCE_ITEMS_PER_ACCESS {
            return Err(HostedIncidentError::CapacityExceeded(
                "evidence access items",
            ));
        }
        for capability in &self.capabilities {
            if !evidence_capabilities_for_role(self.role).contains(capability) {
                return Err(HostedIncidentError::EvidenceAccessDenied("role capability"));
            }
        }
        Ok(())
    }
}

/// Granted redacted evidence access. The adapter must audit this exact grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncidentEvidenceAccessGrant {
    /// Capability granted.
    pub capability: IncidentEvidenceCapability,
    /// Access class, never raw payload content.
    pub access_class: EvidenceAccessClass,
    /// Access timestamp.
    pub access_time_ms: u64,
    /// Number of evidence items covered.
    pub item_count: u32,
    /// Whether audit logging is mandatory. This is always true.
    pub audit_required: bool,
}

/// Authorizes one bounded incident-evidence access without exposing raw content.
pub fn authorize_evidence_access(
    permit: &IncidentEvidencePermit,
    scope_digest: &[u8; 48],
    incident_digest: &[u8; 48],
    capability: IncidentEvidenceCapability,
    access_time_ms: u64,
    item_count: u32,
) -> Result<IncidentEvidenceAccessGrant, HostedIncidentError> {
    permit.validate()?;
    if permit.scope_digest != *scope_digest || permit.incident_digest != *incident_digest {
        return Err(HostedIncidentError::EvidenceAccessDenied(
            "scope or incident",
        ));
    }
    if !permit.capabilities.contains(&capability)
        || !evidence_capabilities_for_role(permit.role).contains(&capability)
    {
        return Err(HostedIncidentError::EvidenceAccessDenied("capability"));
    }
    if access_time_ms < permit.not_before_ms || access_time_ms >= permit.expires_at_ms {
        return Err(HostedIncidentError::EvidenceAccessDenied("expired permit"));
    }
    if item_count == 0 || item_count > permit.max_items {
        return Err(HostedIncidentError::EvidenceAccessDenied("item bound"));
    }
    Ok(IncidentEvidenceAccessGrant {
        capability,
        access_class: if capability == IncidentEvidenceCapability::OpenPreservedEvidence {
            EvidenceAccessClass::SealedPreservedEvidence
        } else {
            EvidenceAccessClass::RedactedMetadata
        },
        access_time_ms,
        item_count,
        audit_required: true,
    })
}

/// Fixed reason for a scoped write freeze.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WriteFreezeReason {
    /// SEV1 integrity, disclosure, fork, rollback or missing acknowledged state.
    SeverityIntegrity,
    /// Explicit operator halt control.
    OperatorHalt,
    /// Recovery quarantine before independent reconciliation.
    RecoveryQuarantine,
}

/// Scoped write and unsafe-read freeze state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopedWriteFreeze {
    /// Scope digest controlled by the freeze.
    pub scope_digest: [u8; 48],
    /// Incident digest causing the freeze.
    pub incident_digest: [u8; 48],
    /// Freeze start timestamp.
    pub started_ms: u64,
    /// Lift timestamp, when approved.
    pub lifted_at_ms: Option<u64>,
    /// Fixed freeze reason.
    pub reason: WriteFreezeReason,
    /// Whether unsafe reads are frozen as well as writes.
    pub unsafe_reads_frozen: bool,
}

impl ScopedWriteFreeze {
    /// Validates the freeze shape.
    pub fn validate(&self) -> Result<(), HostedIncidentError> {
        require_nonzero48(&self.scope_digest, "write freeze scope")?;
        require_nonzero48(&self.incident_digest, "write freeze incident")?;
        if self.started_ms == 0 {
            return Err(HostedIncidentError::InvalidInput("write freeze start"));
        }
        if let Some(lifted) = self.lifted_at_ms
            && lifted < self.started_ms
        {
            return Err(HostedIncidentError::TimelineOrder("write freeze lift"));
        }
        Ok(())
    }

    /// Whether the freeze is active at `time_ms`.
    pub fn is_active_at(&self, time_ms: u64) -> bool {
        time_ms >= self.started_ms && self.lifted_at_ms.is_none_or(|lifted| time_ms < lifted)
    }
}

/// Scoped data-plane admission decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopedAccessDecision {
    /// Access is not blocked by this freeze control. Other authorization layers still apply.
    NotBlockedByFreeze,
    /// Write is blocked by an active scoped freeze.
    WriteFrozen {
        /// Fixed freeze reason.
        reason: WriteFreezeReason,
        /// Freeze start time.
        since_ms: u64,
    },
    /// Unsafe read is blocked by an active scoped freeze.
    UnsafeReadFrozen {
        /// Fixed freeze reason.
        reason: WriteFreezeReason,
        /// Freeze start time.
        since_ms: u64,
    },
}

fn evaluate_freeze_access(
    freezes: &[ScopedWriteFreeze],
    scope_digest: &[u8; 48],
    time_ms: u64,
    read: bool,
) -> Result<ScopedAccessDecision, HostedIncidentError> {
    if freezes.len() > MAX_ACTIVE_WRITE_FREEZES {
        return Err(HostedIncidentError::CapacityExceeded("write freezes"));
    }
    if time_ms == 0 {
        return Err(HostedIncidentError::InvalidInput("freeze evaluation time"));
    }
    for freeze in freezes {
        freeze.validate()?;
        if freeze.scope_digest != *scope_digest || !freeze.is_active_at(time_ms) {
            continue;
        }
        if read && freeze.unsafe_reads_frozen {
            return Ok(ScopedAccessDecision::UnsafeReadFrozen {
                reason: freeze.reason,
                since_ms: freeze.started_ms,
            });
        }
        if !read {
            return Ok(ScopedAccessDecision::WriteFrozen {
                reason: freeze.reason,
                since_ms: freeze.started_ms,
            });
        }
    }
    Ok(ScopedAccessDecision::NotBlockedByFreeze)
}

/// Evaluates whether a scoped write is blocked by active freezes.
pub fn evaluate_scoped_write(
    freezes: &[ScopedWriteFreeze],
    scope_digest: &[u8; 48],
    time_ms: u64,
) -> Result<ScopedAccessDecision, HostedIncidentError> {
    evaluate_freeze_access(freezes, scope_digest, time_ms, false)
}

/// Evaluates whether an unsafe scoped read is blocked by active freezes.
pub fn evaluate_unsafe_read(
    freezes: &[ScopedWriteFreeze],
    scope_digest: &[u8; 48],
    time_ms: u64,
) -> Result<ScopedAccessDecision, HostedIncidentError> {
    evaluate_freeze_access(freezes, scope_digest, time_ms, true)
}

/// One independent approval of a recovery plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryApproval {
    /// Incident digest approved for recovery.
    pub incident_digest: [u8; 48],
    /// Scope digest approved for recovery.
    pub scope_digest: [u8; 48],
    /// Exact recovery-plan digest.
    pub recovery_plan_digest: [u8; 48],
    /// Pseudonymous approver alias.
    pub actor_alias: [u8; 16],
    /// Approver role. Must be recovery owner or security/custody owner.
    pub role: IncidentRole,
    /// Digest of the signed or otherwise independently authenticated approval fact.
    pub approval_digest: [u8; 48],
    /// Inclusive approval validity start.
    pub not_before_ms: u64,
    /// Time at which approval was given.
    pub approved_at_ms: u64,
    /// Exclusive approval validity end.
    pub expires_at_ms: u64,
    /// Whether the approval has been revoked.
    pub revoked: bool,
}

impl RecoveryApproval {
    fn validate_binding(
        &self,
        incident_digest: &[u8; 48],
        scope_digest: &[u8; 48],
        recovery_plan_digest: &[u8; 48],
        evaluation_time_ms: u64,
    ) -> Result<(), HostedIncidentError> {
        require_nonzero48(&self.approval_digest, "recovery approval digest")?;
        require_nonzero16(&self.actor_alias, "recovery approver alias")?;
        if self.incident_digest != *incident_digest {
            return Err(HostedIncidentError::ApprovalMismatch("incident digest"));
        }
        if self.scope_digest != *scope_digest {
            return Err(HostedIncidentError::ApprovalMismatch("scope digest"));
        }
        if self.recovery_plan_digest != *recovery_plan_digest {
            return Err(HostedIncidentError::ApprovalMismatch(
                "recovery plan digest",
            ));
        }
        if self.revoked {
            return Err(HostedIncidentError::MissingApproval(
                "revoked recovery approval",
            ));
        }
        if self.not_before_ms >= self.expires_at_ms
            || self.approved_at_ms < self.not_before_ms
            || self.approved_at_ms >= self.expires_at_ms
            || evaluation_time_ms < self.not_before_ms
            || evaluation_time_ms >= self.expires_at_ms
        {
            return Err(HostedIncidentError::MissingApproval(
                "expired recovery approval",
            ));
        }
        Ok(())
    }
}

/// Validated dual recovery approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DualRecoveryApproval {
    /// Incident digest.
    pub incident_digest: [u8; 48],
    /// Scope digest.
    pub scope_digest: [u8; 48],
    /// Exact recovery-plan digest.
    pub recovery_plan_digest: [u8; 48],
    /// Recovery-owner alias.
    pub recovery_owner_alias: [u8; 16],
    /// Security/custody-owner alias.
    pub security_owner_alias: [u8; 16],
    /// Latest of the two approval timestamps.
    pub approved_at_ms: u64,
    /// Earliest expiry of the two approvals.
    pub valid_until_ms: u64,
    /// Canonical digest over the sorted pair of approval digests.
    pub approval_pair_digest: [u8; 48],
}

/// Validates exactly two distinct independent approvals for one recovery plan.
pub fn validate_dual_recovery_approvals(
    approvals: &[RecoveryApproval],
    incident_digest: [u8; 48],
    scope_digest: [u8; 48],
    recovery_plan_digest: [u8; 48],
    evaluation_time_ms: u64,
) -> Result<DualRecoveryApproval, HostedIncidentError> {
    require_nonzero48(&incident_digest, "incident digest")?;
    require_nonzero48(&scope_digest, "scope digest")?;
    require_nonzero48(&recovery_plan_digest, "recovery plan digest")?;
    if evaluation_time_ms == 0 {
        return Err(HostedIncidentError::InvalidInput(
            "approval evaluation time",
        ));
    }
    if approvals.is_empty() {
        return Err(HostedIncidentError::MissingApproval(
            "dual recovery approval",
        ));
    }
    if approvals.len() != 2 {
        return Err(HostedIncidentError::ApprovalMismatch("dual approval count"));
    }
    let mut recovery_owner: Option<RecoveryApproval> = None;
    let mut security_owner: Option<RecoveryApproval> = None;
    for approval in approvals {
        approval.validate_binding(
            &incident_digest,
            &scope_digest,
            &recovery_plan_digest,
            evaluation_time_ms,
        )?;
        match approval.role {
            IncidentRole::RecoveryOwner => {
                if recovery_owner.replace(*approval).is_some() {
                    return Err(HostedIncidentError::ApprovalMismatch(
                        "duplicate recovery owner",
                    ));
                }
            }
            IncidentRole::SecurityCustodyOwner => {
                if security_owner.replace(*approval).is_some() {
                    return Err(HostedIncidentError::ApprovalMismatch(
                        "duplicate security owner",
                    ));
                }
            }
            _ => {
                return Err(HostedIncidentError::ApprovalMismatch(
                    "recovery approval role",
                ))
            }
        }
    }
    let Some(recovery) = recovery_owner else {
        return Err(HostedIncidentError::MissingApproval(
            "recovery owner approval",
        ));
    };
    let Some(security) = security_owner else {
        return Err(HostedIncidentError::MissingApproval(
            "security custody approval",
        ));
    };
    if recovery.actor_alias == security.actor_alias {
        return Err(HostedIncidentError::ApprovalMismatch(
            "independent approver aliases",
        ));
    }
    let mut digest_input = Vec::from(RECOVERY_APPROVAL_PAIR_TAG);
    if recovery.approval_digest <= security.approval_digest {
        digest_input.extend_from_slice(&recovery.approval_digest);
        digest_input.extend_from_slice(&security.approval_digest);
    } else {
        digest_input.extend_from_slice(&security.approval_digest);
        digest_input.extend_from_slice(&recovery.approval_digest);
    }
    Ok(DualRecoveryApproval {
        incident_digest,
        scope_digest,
        recovery_plan_digest,
        recovery_owner_alias: recovery.actor_alias,
        security_owner_alias: security.actor_alias,
        approved_at_ms: recovery.approved_at_ms.max(security.approved_at_ms),
        valid_until_ms: recovery.expires_at_ms.min(security.expires_at_ms),
        approval_pair_digest: sha384(&digest_input),
    })
}

/// Lifts a scoped freeze after validated dual recovery approval.
pub fn lift_write_freeze(
    freeze: &ScopedWriteFreeze,
    approval: &DualRecoveryApproval,
    lift_time_ms: u64,
) -> Result<ScopedWriteFreeze, HostedIncidentError> {
    freeze.validate()?;
    if freeze.scope_digest != approval.scope_digest
        || freeze.incident_digest != approval.incident_digest
    {
        return Err(HostedIncidentError::ApprovalMismatch(
            "write freeze binding",
        ));
    }
    if freeze.lifted_at_ms.is_some() {
        return Err(HostedIncidentError::InvalidInput(
            "write freeze already lifted",
        ));
    }
    if lift_time_ms < freeze.started_ms || lift_time_ms == 0 {
        return Err(HostedIncidentError::TimelineOrder("write freeze lift"));
    }
    if lift_time_ms >= approval.valid_until_ms {
        return Err(HostedIncidentError::MissingApproval(
            "expired recovery approval",
        ));
    }
    let mut lifted = *freeze;
    lifted.lifted_at_ms = Some(lift_time_ms);
    Ok(lifted)
}
