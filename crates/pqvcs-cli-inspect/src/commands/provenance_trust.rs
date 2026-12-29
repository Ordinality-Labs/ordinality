//! Signer trust and revocation policy evaluation for revset-scoped provenance.

use std::collections::HashSet;

use pqvcs_kernel::crypto::KeyId;

use super::provenance::ProvenanceReport;
use crate::display::escape;
use crate::error::CliError;

/// Trust and revocation status of the device key that delegated an agent run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DelegatorTrust {
    /// Authorizing device `Key_ID` that delegated the agent run.
    pub key_id: Option<KeyId>,
    /// Optional human-readable label from the trust manifest.
    pub label: Option<String>,
    /// Whether the authorizing delegator is trusted by the repository trust policy.
    pub trusted: bool,
    /// Whether the authorizing delegator has been explicitly revoked.
    pub revoked: bool,
    /// Optional revocation reason when `revoked` is `true`.
    pub revocation_reason: Option<String>,
}

impl DelegatorTrust {
    /// Canonical trust status string (`"revoked"`, `"trusted"`, or `"untrusted"`).
    pub fn trust_status(&self) -> &'static str {
        if self.revoked {
            "revoked"
        } else if self.trusted {
            "trusted"
        } else {
            "untrusted"
        }
    }
}

/// Signer trust enforcement policy for revset-scoped provenance checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrustPolicy {
    /// Reject any untrusted or revoked human signer or agent delegator.
    pub require_trusted: bool,
    /// Reject any explicitly revoked human signer or agent delegator.
    pub fail_on_revoked: bool,
}

impl TrustPolicy {
    /// Returns `true` when at least one trust-gating flag is enabled.
    pub const fn is_active(self) -> bool {
        self.require_trusted || self.fail_on_revoked
    }
}

/// Signer keys that violated a [`TrustPolicy`] within a [`ProvenanceReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustPolicyViolations {
    /// Formatted revoked signer entries (`<key_id>` or `<key_id> (<escaped_reason>)`).
    pub revoked: Vec<String>,
    /// Hex-encoded `Key_ID` values of unrevoked untrusted signers or delegators.
    pub untrusted: Vec<String>,
}

impl TrustPolicyViolations {
    /// Returns `true` when no policy violations were detected.
    pub fn is_empty(&self) -> bool {
        self.revoked.is_empty() && self.untrusted.is_empty()
    }
}

/// Evaluates `policy` across every human signer and agent delegator in `report`.
pub fn evaluate_trust_policy(
    report: &ProvenanceReport,
    policy: TrustPolicy,
) -> TrustPolicyViolations {
    if !policy.is_active() {
        return TrustPolicyViolations::default();
    }

    let mut seen_revoked = HashSet::new();
    let mut revoked = Vec::new();
    let mut seen_untrusted = HashSet::new();
    let mut untrusted = Vec::new();

    let mut check = |key_id: KeyId, is_trusted: bool, is_revoked: bool, reason: Option<&str>| {
        if is_revoked {
            if seen_revoked.insert(key_id) {
                let id_hex = hex::encode(key_id.as_bytes());
                let entry = match reason {
                    Some(text) => format!("{id_hex} ({})", escape(text.as_bytes())),
                    None => id_hex,
                };
                revoked.push(entry);
            }
            return;
        }
        if policy.require_trusted && !is_trusted && seen_untrusted.insert(key_id) {
            untrusted.push(hex::encode(key_id.as_bytes()));
        }
    };

    for group in &report.human_signers {
        check(
            group.key_id,
            group.trusted,
            group.revoked,
            group.revocation_reason.as_deref(),
        );
    }
    for group in &report.agent_runs {
        let delegator_id = group.delegator.key_id.unwrap_or(group.key_id);
        check(
            delegator_id,
            group.delegator.trusted,
            group.delegator.revoked,
            group.delegator.revocation_reason.as_deref(),
        );
    }

    TrustPolicyViolations { revoked, untrusted }
}

/// Enforces `policy` across `report`, returning [`CliError::RevokedSigner`] or
/// [`CliError::UntrustedSigner`] on the first failing category (revoked first).
pub(crate) fn enforce_trust_policy(
    report: &ProvenanceReport,
    policy: TrustPolicy,
) -> Result<(), CliError> {
    let violations = evaluate_trust_policy(report, policy);
    if !violations.revoked.is_empty() {
        return Err(CliError::RevokedSigner {
            entries: violations.revoked,
        });
    }
    if !violations.untrusted.is_empty() {
        return Err(CliError::UntrustedSigner {
            key_ids: violations.untrusted,
        });
    }
    Ok(())
}
