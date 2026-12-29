//! Offline ML-DSA-87 signed commercial license verification and entitlement
//! policy for the self-hosted single-tenant Ordinality governance appliance.
//!
//! Security and open-core invariants:
//! - Verification is 100% offline using `pqvcs-kernel` ML-DSA-87 signatures
//!   backed by `aws-lc-rs`, with zero outbound network calls or phone-home
//!   telemetry.
//! - Read-only audit inspection, read-only evidence/policy access, and
//!   `pqvcs-appliance export` remain permanently unlocked even when a license
//!   is absent, tampered, or expired past its grace window.
//! - Enterprise governance write operations and enterprise appliance daemons
//!   fail closed with actionable diagnostic errors when unlicensed, tampered,
//!   mismatched, or expired past the grace window.

mod io;
mod reload;
mod vendor_roots;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use pqvcs_kernel::crypto::{verify_signature, KeyPair, PublicKey, SigAlgorithm, Signature};
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted_runtime::hosted_scope::HostedOperation;

use self::io::format_utc_ms;
pub use self::io::{
    current_time_ms, inspect_license_file, inspect_license_file_with_usage,
    load_and_verify_license, load_and_verify_pinned_license, LicenseInspectionReport,
};
pub use self::reload::SharedLicenseGate;
pub use self::vendor_roots::{is_pinned_vendor_issuer_key, pinned_vendor_issuer_keys};

/// Exact text-file schema for offline appliance license files.
const LICENSE_SCHEMA: &str = "pqvcs/appliance-license/v1";
/// Domain separation tag prepended to the canonical binary payload before
/// ML-DSA-87 signing and verification.
const LICENSE_SIGNATURE_DOMAIN_TAG: &[u8] = b"pqvcs/appliance-license/v1\0";
/// Domain separation tag for optional extensible quota metadata appended to the
/// canonical signing bytes only when `extra_quotas` is non-empty, preserving
/// byte-for-byte backward compatibility with existing v1 signed files.
const EXTRA_QUOTAS_DOMAIN_TAG: &[u8] = b"pqvcs/appliance-license/extra-quotas/v1\0";
/// Maximum number of optional extensible quota entries in a license payload.
const MAX_EXTRA_QUOTAS: usize = 32;
/// Maximum byte length of an extensible quota key.
const MAX_EXTRA_QUOTA_KEY_LEN: usize = 64;
/// Default pilot license validity window (30 days in milliseconds).
pub(crate) const DEFAULT_PILOT_VALIDITY_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Default post-expiry grace window (7 days in milliseconds).
pub(crate) const DEFAULT_GRACE_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Actionable renewal guidance included in CLI inspection and expiry errors.
pub(super) const RENEWAL_INSTRUCTIONS: &str =
    "Obtain a renewed offline ML-DSA-87 license via the self-serve portal or enterprise channel in \
     SUPPORT.md, replace the mounted license.txt file (or send SIGHUP) for zero-downtime hot \
     reload. Read-only audit inspection, `pqvcs-appliance export`, and offline `ord proof verify` \
     remain permanently unlocked.";

/// Recognized deployment modes for `pqvcs-m8-production-service`, enterprise
/// appliance daemons, IAM authorization, and `pqvcs-appliance license-status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentMode {
    /// Local synthetic M8 development/qualification boundary (`m8-local`).
    M8Local,
    /// Production single-tenant self-hosted appliance (`self-hosted-single-tenant`).
    /// Strictly verifies licenses against compiled-in vendor issuer root keys.
    SelfHostedSingleTenant,
    /// Explicit non-production local evaluation mode (`self-hosted-local-evaluation`).
    /// Permits a local self-minted ML-DSA-87 issuer key for evaluation only.
    SelfHostedLocalEvaluation,
}

impl DeploymentMode {
    /// Canonical string identifier used in `service-config.json` and daemon configs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::M8Local => "m8-local",
            Self::SelfHostedSingleTenant => "self-hosted-single-tenant",
            Self::SelfHostedLocalEvaluation => "self-hosted-local-evaluation",
        }
    }

    /// Parses a canonical deployment mode identifier.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "m8-local" => Some(Self::M8Local),
            "self-hosted-single-tenant" => Some(Self::SelfHostedSingleTenant),
            "self-hosted-local-evaluation" => Some(Self::SelfHostedLocalEvaluation),
            _ => None,
        }
    }

    /// Whether this mode represents a self-hosted appliance deployment
    /// (production or local evaluation) rather than `m8-local`.
    pub const fn is_self_hosted(self) -> bool {
        matches!(
            self,
            Self::SelfHostedSingleTenant | Self::SelfHostedLocalEvaluation
        )
    }

    /// Whether this mode strictly requires compiled-in vendor root pinning.
    pub const fn requires_pinned_vendor_root(self) -> bool {
        matches!(self, Self::SelfHostedSingleTenant)
    }

    /// Whether this mode is the explicit non-production local evaluation mode.
    pub const fn is_local_evaluation(self) -> bool {
        matches!(self, Self::SelfHostedLocalEvaluation)
    }
}

impl fmt::Display for DeploymentMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Commercial license tier encoded in a signed appliance license.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LicenseTier {
    /// Open-core Apache-2.0 community tier (local CLI, `pqvcs-sign`, offline verification).
    Community,
    /// Self-hosted single-tenant enterprise evaluation/pilot license.
    EnterprisePilot,
    /// Self-hosted single-tenant Team commercial license ($49/seat/month).
    Team,
    /// Full self-hosted single-tenant enterprise commercial license.
    Enterprise,
}

impl LicenseTier {
    /// Canonical lowercase identifier used in license text and canonical signing bytes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Community => "community",
            Self::EnterprisePilot => "enterprise-pilot",
            Self::Team => "team",
            Self::Enterprise => "enterprise",
        }
    }

    /// Parses a canonical tier name.
    pub fn parse(text: &str) -> Result<Self, LicenseError> {
        match text {
            "community" => Ok(Self::Community),
            "enterprise-pilot" => Ok(Self::EnterprisePilot),
            "team" => Ok(Self::Team),
            "enterprise" => Ok(Self::Enterprise),
            _ => Err(LicenseError::Malformed("unsupported license tier")),
        }
    }

    /// Whether this tier authorizes commercial self-hosted enterprise capabilities.
    pub const fn is_commercial_enterprise(self) -> bool {
        matches!(self, Self::EnterprisePilot | Self::Team | Self::Enterprise)
    }

    /// Returns the default set of entitlements granted for this tier.
    pub fn default_entitlements(self) -> BTreeSet<EnterpriseEntitlement> {
        match self {
            Self::Community => BTreeSet::new(),
            Self::Team => EnterpriseEntitlement::team_set(),
            Self::EnterprisePilot | Self::Enterprise => EnterpriseEntitlement::all_set(),
        }
    }
}

impl fmt::Display for LicenseTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fine-grained enterprise appliance entitlements gated by offline licenses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EnterpriseEntitlement {
    /// Multi-witness orchestration and witness-operator daemons.
    MultiWitnessOrchestration,
    /// Backup custody daemons and durable recovery custody writes.
    BackupCustodyDaemons,
    /// Compliance audit bundles, telemetry/audit daemons, and retention governance.
    ComplianceAuditBundles,
    /// Enterprise policy release publishing and governance mutations.
    PolicyPublishing,
    /// Contractual enterprise SLA support entitlement.
    EnterpriseSlaSupport,
}

impl EnterpriseEntitlement {
    /// All defined enterprise entitlements in canonical sorted order.
    pub const ALL: [Self; 5] = [
        Self::MultiWitnessOrchestration,
        Self::BackupCustodyDaemons,
        Self::ComplianceAuditBundles,
        Self::PolicyPublishing,
        Self::EnterpriseSlaSupport,
    ];

    /// Commercial entitlements included in the Team tier (excludes `enterprise-sla-support`).
    pub const TEAM: [Self; 4] = [
        Self::MultiWitnessOrchestration,
        Self::BackupCustodyDaemons,
        Self::ComplianceAuditBundles,
        Self::PolicyPublishing,
    ];

    /// Canonical lowercase identifier used in license text and canonical signing bytes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MultiWitnessOrchestration => "multi-witness-orchestration",
            Self::BackupCustodyDaemons => "backup-custody-daemons",
            Self::ComplianceAuditBundles => "compliance-audit-bundles",
            Self::PolicyPublishing => "policy-publishing",
            Self::EnterpriseSlaSupport => "enterprise-sla-support",
        }
    }

    /// Parses a canonical entitlement identifier.
    pub fn parse(text: &str) -> Result<Self, LicenseError> {
        match text {
            "multi-witness-orchestration" => Ok(Self::MultiWitnessOrchestration),
            "backup-custody-daemons" => Ok(Self::BackupCustodyDaemons),
            "compliance-audit-bundles" => Ok(Self::ComplianceAuditBundles),
            "policy-publishing" => Ok(Self::PolicyPublishing),
            "enterprise-sla-support" => Ok(Self::EnterpriseSlaSupport),
            _ => Err(LicenseError::Malformed(
                "unsupported enterprise entitlement",
            )),
        }
    }

    /// Returns all enterprise entitlements as a set.
    pub fn all_set() -> BTreeSet<Self> {
        Self::ALL.into_iter().collect()
    }

    /// Returns all Team-tier entitlements as a set (excluding `enterprise-sla-support`).
    pub fn team_set() -> BTreeSet<Self> {
        Self::TEAM.into_iter().collect()
    }
}

impl fmt::Display for EnterpriseEntitlement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Maps a hosted operation to the commercial entitlement it requires, or `None`
/// if the operation is permanently unlocked (read-only audit/evidence/policy
/// inspection and offline-verifiable `export`).
pub(crate) const fn operation_requires_entitlement(
    operation: HostedOperation,
) -> Option<EnterpriseEntitlement> {
    match operation {
        // Permanently unlocked even when a license is absent or expired:
        HostedOperation::ExportEvidence
        | HostedOperation::ReadAudit
        | HostedOperation::ReadEvidence
        | HostedOperation::ReadPolicy => None,
        // Commercial enterprise write/governance operations:
        HostedOperation::PublishPolicy => Some(EnterpriseEntitlement::PolicyPublishing),
        HostedOperation::SubmitWitness => Some(EnterpriseEntitlement::MultiWitnessOrchestration),
        HostedOperation::WriteEvidence => Some(EnterpriseEntitlement::BackupCustodyDaemons),
        HostedOperation::ChangeRetention => Some(EnterpriseEntitlement::ComplianceAuditBundles),
        HostedOperation::Enroll | HostedOperation::Review | HostedOperation::RevokeGrant => {
            Some(EnterpriseEntitlement::PolicyPublishing)
        }
    }
}

/// Maps an appliance daemon discriminator to its required enterprise entitlement.
pub(crate) fn daemon_required_entitlement(daemon_kind: &str) -> Option<EnterpriseEntitlement> {
    match daemon_kind {
        "witness-operator" => Some(EnterpriseEntitlement::MultiWitnessOrchestration),
        "backup-custody" => Some(EnterpriseEntitlement::BackupCustodyDaemons),
        "telemetry" => Some(EnterpriseEntitlement::ComplianceAuditBundles),
        _ => None,
    }
}

/// Exact failure returned during offline license loading, cryptographic
/// verification, or entitlement authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseError {
    /// No license file or issuer key was configured for an enterprise path.
    Missing,
    /// License file or issuer public key could not be read from disk.
    Io(String),
    /// License text or canonical payload failed structural validation.
    Malformed(&'static str),
    /// Issuer key or license signature does not use ML-DSA-87.
    UnsupportedAlgorithm,
    /// License `issuer_key_id` does not match the pinned issuer public key.
    IssuerKeyMismatch,
    /// ML-DSA-87 cryptographic signature verification failed (tampered or wrong key).
    InvalidSignature,
    /// License tenant ID does not match the appliance's configured tenant ID.
    TenantMismatch,
    /// License tier does not authorize commercial enterprise features.
    InsufficientTier(LicenseTier),
    /// Required enterprise entitlement is absent from the signed license.
    EntitlementMissing(EnterpriseEntitlement),
    /// Current or trusted service time precedes `issued_at_ms`.
    NotYetValid {
        /// License issue timestamp in epoch milliseconds.
        issued_at_ms: u64,
    },
    /// Current or trusted service time is past `expires_at_ms + grace_window_ms`.
    Expired {
        /// License expiry timestamp in epoch milliseconds.
        expires_at_ms: u64,
        /// End of grace window in epoch milliseconds.
        grace_ends_at_ms: u64,
    },
    /// Active seat or repository usage has reached or exceeded the licensed quota.
    QuotaExceeded {
        /// Quota resource name (`"seats"` or `"repositories"`).
        resource: &'static str,
        /// Current active usage count.
        active: u64,
        /// Licensed maximum limit.
        limit: u64,
    },
}

impl LicenseError {
    /// Stable machine-readable diagnostic code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Missing => "ERR_LICENSE_MISSING",
            Self::Io(_) => "ERR_LICENSE_IO",
            Self::Malformed(_) => "ERR_LICENSE_MALFORMED",
            Self::UnsupportedAlgorithm => "ERR_LICENSE_UNSUPPORTED_ALGORITHM",
            Self::IssuerKeyMismatch => "ERR_LICENSE_ISSUER_MISMATCH",
            Self::InvalidSignature => "ERR_LICENSE_INVALID_SIGNATURE",
            Self::TenantMismatch => "ERR_LICENSE_TENANT_MISMATCH",
            Self::InsufficientTier(_) => "ERR_LICENSE_TIER_INSUFFICIENT",
            Self::EntitlementMissing(_) => "ERR_LICENSE_ENTITLEMENT_MISSING",
            Self::NotYetValid { .. } => "ERR_LICENSE_NOT_YET_VALID",
            Self::Expired { .. } => "ERR_LICENSE_EXPIRED",
            Self::QuotaExceeded { .. } => "ERR_LICENSE_QUOTA_EXCEEDED",
        }
    }
}

impl fmt::Display for LicenseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => write!(
                f,
                "{}: no offline enterprise license is configured; mount a valid ML-DSA-87 signed license file. {RENEWAL_INSTRUCTIONS}",
                self.code()
            ),
            Self::Io(detail) => write!(f, "{}: {detail}", self.code()),
            Self::Malformed(field) => write!(f, "{}: malformed license ({field})", self.code()),
            Self::UnsupportedAlgorithm => write!(
                f,
                "{}: offline appliance licenses require ML-DSA-87 signatures",
                self.code()
            ),
            Self::IssuerKeyMismatch => write!(
                f,
                "{}: license issuer key ID does not match the pinned issuer public key",
                self.code()
            ),
            Self::InvalidSignature => write!(
                f,
                "{}: ML-DSA-87 license signature verification failed (license may be tampered or signed by an untrusted key)",
                self.code()
            ),
            Self::TenantMismatch => write!(
                f,
                "{}: license tenant ID does not match this appliance tenant",
                self.code()
            ),
            Self::InsufficientTier(tier) => write!(
                f,
                "{}: license tier `{tier}` does not unlock commercial enterprise operations. {RENEWAL_INSTRUCTIONS}",
                self.code()
            ),
            Self::EntitlementMissing(entitlement) => write!(
                f,
                "{}: license does not include required entitlement `{entitlement}`. {RENEWAL_INSTRUCTIONS}",
                self.code()
            ),
            Self::NotYetValid { issued_at_ms } => write!(
                f,
                "{}: license is not valid until {} ({issued_at_ms} ms)",
                self.code(),
                format_utc_ms(*issued_at_ms)
            ),
            Self::Expired {
                expires_at_ms,
                grace_ends_at_ms,
            } => write!(
                f,
                "{}: license expired at {} and grace period ended at {}. {RENEWAL_INSTRUCTIONS}",
                self.code(),
                format_utc_ms(*expires_at_ms),
                format_utc_ms(*grace_ends_at_ms)
            ),
            Self::QuotaExceeded {
                resource,
                active,
                limit,
            } => write!(
                f,
                "{}: licensed {resource} quota reached ({active}/{limit} active). {RENEWAL_INSTRUCTIONS}",
                self.code()
            ),
        }
    }
}

impl std::error::Error for LicenseError {}

/// Canonical unsigned license payload bound by an ML-DSA-87 signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplianceLicensePayload {
    /// Single-tenant identifier bound to this appliance.
    pub tenant_id: [u8; 16],
    /// Commercial license tier.
    pub tier: LicenseTier,
    /// Maximum licensed seats for this appliance.
    pub max_seats: u64,
    /// Maximum licensed repositories for this appliance.
    pub max_repos: u64,
    /// Issue timestamp in UTC epoch milliseconds.
    pub issued_at_ms: u64,
    /// Expiry timestamp in UTC epoch milliseconds.
    pub expires_at_ms: u64,
    /// Post-expiry grace window duration in milliseconds.
    pub grace_window_ms: u64,
    /// Active enterprise entitlements granted by this license.
    pub entitlements: BTreeSet<EnterpriseEntitlement>,
    /// Optional extensible quota metadata (e.g. `max_witnesses`, `max_storage_gb`).
    /// Empty for legacy `pqvcs/appliance-license/v1` payloads.
    pub extra_quotas: BTreeMap<String, u64>,
}

impl ApplianceLicensePayload {
    /// Validates structural invariants of the license payload.
    pub fn validate(&self) -> Result<(), LicenseError> {
        if self.tenant_id == [0u8; 16] {
            return Err(LicenseError::Malformed("tenant_id must be nonzero"));
        }
        if self.issued_at_ms == 0 || self.expires_at_ms < self.issued_at_ms {
            return Err(LicenseError::Malformed(
                "expires_at_ms must be >= issued_at_ms and nonzero",
            ));
        }
        if self
            .expires_at_ms
            .checked_add(self.grace_window_ms)
            .is_none()
        {
            return Err(LicenseError::Malformed("grace window overflow"));
        }
        if self.tier.is_commercial_enterprise() && (self.max_seats == 0 || self.max_repos == 0) {
            return Err(LicenseError::Malformed(
                "commercial tier requires nonzero max_seats and max_repos",
            ));
        }
        if self.tier == LicenseTier::Team
            && self
                .entitlements
                .contains(&EnterpriseEntitlement::EnterpriseSlaSupport)
        {
            return Err(LicenseError::Malformed(
                "team tier cannot include enterprise-sla-support",
            ));
        }
        if self.extra_quotas.len() > MAX_EXTRA_QUOTAS {
            return Err(LicenseError::Malformed("too many extra quota entries"));
        }
        for key in self.extra_quotas.keys() {
            if !is_valid_extra_quota_key(key) {
                return Err(LicenseError::Malformed("invalid extra quota key"));
            }
        }
        Ok(())
    }

    /// End of the post-expiry grace window in UTC epoch milliseconds.
    pub fn grace_ends_at_ms(&self) -> u64 {
        self.expires_at_ms.saturating_add(self.grace_window_ms)
    }

    /// Canonical domain-separated bytes signed with ML-DSA-87.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, LicenseError> {
        self.validate()?;
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(LICENSE_SIGNATURE_DOMAIN_TAG);
        out.extend_from_slice(&self.tenant_id);
        put_b(&mut out, self.tier.as_str().as_bytes())
            .map_err(|_| LicenseError::Malformed("encode tier"))?;
        put_u64(&mut out, self.max_seats);
        put_u64(&mut out, self.max_repos);
        put_u64(&mut out, self.issued_at_ms);
        put_u64(&mut out, self.expires_at_ms);
        put_u64(&mut out, self.grace_window_ms);
        put_n(&mut out, self.entitlements.len())
            .map_err(|_| LicenseError::Malformed("encode entitlements count"))?;
        for entitlement in &self.entitlements {
            put_b(&mut out, entitlement.as_str().as_bytes())
                .map_err(|_| LicenseError::Malformed("encode entitlement"))?;
        }
        if !self.extra_quotas.is_empty() {
            out.extend_from_slice(EXTRA_QUOTAS_DOMAIN_TAG);
            put_n(&mut out, self.extra_quotas.len())
                .map_err(|_| LicenseError::Malformed("encode extra_quotas count"))?;
            for (key, value) in &self.extra_quotas {
                put_b(&mut out, key.as_bytes())
                    .map_err(|_| LicenseError::Malformed("encode extra_quota key"))?;
                put_u64(&mut out, *value);
            }
        }
        Ok(out)
    }

    /// Evaluates temporal validity at `now_ms`.
    pub fn evaluate_status(&self, now_ms: u64) -> LicenseStatus {
        let grace_ends_at_ms = self.grace_ends_at_ms();
        if now_ms < self.issued_at_ms {
            LicenseStatus::NotYetValid
        } else if now_ms <= self.expires_at_ms {
            LicenseStatus::Active
        } else if now_ms <= grace_ends_at_ms {
            LicenseStatus::InGracePeriod { grace_ends_at_ms }
        } else {
            LicenseStatus::Expired { grace_ends_at_ms }
        }
    }

    /// Evaluates temporal validity against a bounded trusted service-time
    /// interval, failing closed on clock uncertainty.
    pub fn evaluate_interval(&self, interval: TimeIntervalMs) -> LicenseStatus {
        let grace_ends_at_ms = self.grace_ends_at_ms();
        if interval.end_ms() > grace_ends_at_ms {
            LicenseStatus::Expired { grace_ends_at_ms }
        } else if interval.start_ms() < self.issued_at_ms {
            LicenseStatus::NotYetValid
        } else if interval.end_ms() <= self.expires_at_ms {
            LicenseStatus::Active
        } else {
            LicenseStatus::InGracePeriod { grace_ends_at_ms }
        }
    }
}

/// Evaluated temporal status of a verified license.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseStatus {
    /// Within `[issued_at_ms, expires_at_ms]`.
    Active,
    /// Past `expires_at_ms` but still within `grace_window_ms`.
    InGracePeriod {
        /// End of grace window in UTC epoch milliseconds.
        grace_ends_at_ms: u64,
    },
    /// Before `issued_at_ms`.
    NotYetValid,
    /// Past `expires_at_ms + grace_window_ms`.
    Expired {
        /// End of grace window in UTC epoch milliseconds.
        grace_ends_at_ms: u64,
    },
}

impl LicenseStatus {
    /// Stable lowercase status label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::InGracePeriod { .. } => "grace-period",
            Self::NotYetValid => "not-yet-valid",
            Self::Expired { .. } => "expired",
        }
    }

    /// Whether enterprise writes and daemons are currently unlocked.
    pub const fn allows_enterprise_writes(self) -> bool {
        matches!(self, Self::Active | Self::InGracePeriod { .. })
    }
}

/// Offline ML-DSA-87 signed appliance license file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedApplianceLicense {
    /// Canonical license entitlements payload.
    pub payload: ApplianceLicensePayload,
    /// 48-byte KeyId of the ML-DSA-87 license issuer key.
    pub issuer_key_id: [u8; 48],
    /// Signature algorithm identifier (must be ML-DSA-87).
    pub signature_algorithm: Vec<u8>,
    /// Raw ML-DSA-87 signature over `payload.canonical_signing_bytes()`.
    pub signature: Vec<u8>,
}

impl SignedApplianceLicense {
    /// Signs a canonical license payload using an ML-DSA-87 `KeyPair`.
    pub fn sign(payload: ApplianceLicensePayload, issuer: &KeyPair) -> Result<Self, LicenseError> {
        if issuer.alg() != SigAlgorithm::MlDsa87 {
            return Err(LicenseError::UnsupportedAlgorithm);
        }
        let signing_bytes = payload.canonical_signing_bytes()?;
        let sig = issuer
            .sign(&signing_bytes)
            .map_err(|_| LicenseError::InvalidSignature)?;
        Ok(Self {
            payload,
            issuer_key_id: *issuer.key_id().as_bytes(),
            signature_algorithm: issuer.alg().id().to_vec(),
            signature: sig.bytes().to_vec(),
        })
    }

    /// Cryptographically verifies the ML-DSA-87 signature against the pinned
    /// issuer public key completely offline.
    pub fn verify(
        &self,
        issuer_public_key: &PublicKey,
    ) -> Result<VerifiedApplianceLicense, LicenseError> {
        if issuer_public_key.alg() != SigAlgorithm::MlDsa87 {
            return Err(LicenseError::UnsupportedAlgorithm);
        }
        if self.signature_algorithm.as_slice() != SigAlgorithm::MlDsa87.id() {
            return Err(LicenseError::UnsupportedAlgorithm);
        }
        if self.issuer_key_id != *issuer_public_key.key_id().as_bytes() {
            return Err(LicenseError::IssuerKeyMismatch);
        }
        let signing_bytes = self.payload.canonical_signing_bytes()?;
        let sig = Signature::new(SigAlgorithm::MlDsa87, self.signature.clone());
        verify_signature(issuer_public_key, &signing_bytes, &sig)
            .map_err(|_| LicenseError::InvalidSignature)?;
        Ok(VerifiedApplianceLicense {
            payload: self.payload.clone(),
            issuer_key_id: self.issuer_key_id,
        })
    }

    /// Cryptographically verifies the ML-DSA-87 signature against a set of
    /// pinned issuer root public keys completely offline.
    pub fn verify_against_pinned_roots(
        &self,
        pinned_roots: &[PublicKey],
    ) -> Result<VerifiedApplianceLicense, LicenseError> {
        let Some(matching_root) = pinned_roots.iter().find(|pk| {
            pk.alg() == SigAlgorithm::MlDsa87 && *pk.key_id().as_bytes() == self.issuer_key_id
        }) else {
            return Err(LicenseError::IssuerKeyMismatch);
        };
        self.verify(matching_root)
    }

    /// Encodes the signed license into a canonical human-inspectable `key = value`
    /// text file suitable for mounting into the appliance container.
    pub fn encode_text(&self) -> Result<String, LicenseError> {
        self.payload.validate()?;
        let entitlements = self
            .payload
            .entitlements
            .iter()
            .map(|e| e.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let sig_alg_text = std::str::from_utf8(&self.signature_algorithm)
            .map_err(|_| LicenseError::Malformed("signature_algorithm utf8"))?;
        let mut extra_quota_lines = String::new();
        for (key, value) in &self.payload.extra_quotas {
            extra_quota_lines.push_str(&format!("quota.{key} = {value}\n"));
        }
        Ok(format!(
            "schema = {LICENSE_SCHEMA}\n\
tenant_id_hex = {}\n\
tier = {}\n\
max_seats = {}\n\
max_repos = {}\n\
issued_at_ms = {}\n\
expires_at_ms = {}\n\
grace_window_ms = {}\n\
entitlements = {entitlements}\n\
{extra_quota_lines}\
issuer_key_id_hex = {}\n\
signature_algorithm = {sig_alg_text}\n\
signature_hex = {}\n",
            hex::encode(self.payload.tenant_id),
            self.payload.tier.as_str(),
            self.payload.max_seats,
            self.payload.max_repos,
            self.payload.issued_at_ms,
            self.payload.expires_at_ms,
            self.payload.grace_window_ms,
            hex::encode(self.issuer_key_id),
            hex::encode(&self.signature),
        ))
    }

    /// Decodes a signed appliance license from text.
    pub fn decode_text(input: &str) -> Result<Self, LicenseError> {
        let mut fields = BTreeMap::new();
        for raw_line in input.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(LicenseError::Malformed("line lacks '='"));
            };
            let key = key.trim();
            let value = value.trim();
            if fields.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err(LicenseError::Malformed("duplicate field"));
            }
        }
        let get = |key: &str| -> Result<&str, LicenseError> {
            fields
                .get(key)
                .map(String::as_str)
                .ok_or(LicenseError::Malformed("missing required field"))
        };
        if get("schema")? != LICENSE_SCHEMA {
            return Err(LicenseError::Malformed("unsupported schema"));
        }
        let tenant_id = decode_fixed_hex::<16>(get("tenant_id_hex")?, "tenant_id_hex")?;
        let tier = LicenseTier::parse(get("tier")?)?;
        let max_seats = parse_u64(get("max_seats")?, "max_seats")?;
        let max_repos = parse_u64(get("max_repos")?, "max_repos")?;
        let issued_at_ms = parse_u64(get("issued_at_ms")?, "issued_at_ms")?;
        let expires_at_ms = parse_u64(get("expires_at_ms")?, "expires_at_ms")?;
        let grace_window_ms = parse_u64(get("grace_window_ms")?, "grace_window_ms")?;

        let mut entitlements = BTreeSet::new();
        let ent_raw = get("entitlements")?;
        if !ent_raw.is_empty() {
            for item in ent_raw.split(',') {
                let item = item.trim();
                if item.is_empty() {
                    return Err(LicenseError::Malformed("empty entitlement entry"));
                }
                entitlements.insert(EnterpriseEntitlement::parse(item)?);
            }
        }

        let mut extra_quotas = BTreeMap::new();
        for (key, value) in &fields {
            if let Some(quota_key) = key.strip_prefix("quota.") {
                if !is_valid_extra_quota_key(quota_key) {
                    return Err(LicenseError::Malformed("invalid extra quota key"));
                }
                extra_quotas.insert(quota_key.to_owned(), parse_u64(value, "quota")?);
            }
        }

        let issuer_key_id = decode_fixed_hex::<48>(get("issuer_key_id_hex")?, "issuer_key_id_hex")?;
        let signature_algorithm = get("signature_algorithm")?.as_bytes().to_vec();
        let signature = hex::decode(get("signature_hex")?)
            .map_err(|_| LicenseError::Malformed("signature_hex"))?;

        let payload = ApplianceLicensePayload {
            tenant_id,
            tier,
            max_seats,
            max_repos,
            issued_at_ms,
            expires_at_ms,
            grace_window_ms,
            entitlements,
            extra_quotas,
        };
        payload.validate()?;

        Ok(Self {
            payload,
            issuer_key_id,
            signature_algorithm,
            signature,
        })
    }
}

/// Cryptographically verified offline license handle. Can only be obtained via
/// [`SignedApplianceLicense::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApplianceLicense {
    payload: ApplianceLicensePayload,
    issuer_key_id: [u8; 48],
}

impl VerifiedApplianceLicense {
    /// Verified canonical license payload.
    pub const fn payload(&self) -> &ApplianceLicensePayload {
        &self.payload
    }

    /// Verified 48-byte issuer key ID.
    pub const fn issuer_key_id(&self) -> &[u8; 48] {
        &self.issuer_key_id
    }

    /// Evaluates temporal status at `now_ms`.
    pub fn status_at(&self, now_ms: u64) -> LicenseStatus {
        self.payload.evaluate_status(now_ms)
    }

    /// Authorizes a specific commercial entitlement for `tenant_id` against a
    /// trusted time interval.
    pub fn authorize_entitlement_interval(
        &self,
        tenant_id: Option<[u8; 16]>,
        entitlement: EnterpriseEntitlement,
        trusted_time: TimeIntervalMs,
    ) -> Result<LicenseStatus, LicenseError> {
        if let Some(expected_tenant) = tenant_id
            && self.payload.tenant_id != expected_tenant
        {
            return Err(LicenseError::TenantMismatch);
        }
        if !self.payload.tier.is_commercial_enterprise() {
            return Err(LicenseError::InsufficientTier(self.payload.tier));
        }
        if !self.payload.entitlements.contains(&entitlement) {
            return Err(LicenseError::EntitlementMissing(entitlement));
        }
        let status = self.payload.evaluate_interval(trusted_time);
        match status {
            LicenseStatus::Active | LicenseStatus::InGracePeriod { .. } => Ok(status),
            LicenseStatus::NotYetValid => Err(LicenseError::NotYetValid {
                issued_at_ms: self.payload.issued_at_ms,
            }),
            LicenseStatus::Expired { grace_ends_at_ms } => Err(LicenseError::Expired {
                expires_at_ms: self.payload.expires_at_ms,
                grace_ends_at_ms,
            }),
        }
    }

    /// Authorizes a specific commercial entitlement at a point-in-time `now_ms`
    /// (used by daemon startup checks).
    pub fn authorize_entitlement_at(
        &self,
        tenant_id: Option<[u8; 16]>,
        entitlement: EnterpriseEntitlement,
        now_ms: u64,
    ) -> Result<LicenseStatus, LicenseError> {
        let interval =
            TimeIntervalMs::new(now_ms, now_ms).map_err(|_| LicenseError::Malformed("time"))?;
        self.authorize_entitlement_interval(tenant_id, entitlement, interval)
    }
}

/// Service-admission license gate attached to [`crate::admission::ScopedServiceAdmission`].
///
/// Even when the license is `Missing` or `Invalid`, read-only audit inspection
/// and `export` remain permanently unlocked; enterprise write operations fail
/// closed with the underlying [`LicenseError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseGate {
    /// A cryptographically verified offline ML-DSA-87 license.
    Verified(VerifiedApplianceLicense),
    /// No license file was provided to the self-hosted appliance.
    Missing,
    /// License loading or cryptographic verification failed at startup.
    Invalid(LicenseError),
}

impl LicenseGate {
    /// Wraps a verified license.
    pub const fn verified(license: VerifiedApplianceLicense) -> Self {
        Self::Verified(license)
    }

    /// Constructs a fail-closed gate for a missing license.
    pub const fn missing() -> Self {
        Self::Missing
    }

    /// Constructs a fail-closed gate preserving the verification/load error.
    pub const fn invalid(error: LicenseError) -> Self {
        Self::Invalid(error)
    }

    /// Loads and cryptographically verifies a license file and issuer public
    /// key file from disk, returning `LicenseGate::Invalid` on failure so
    /// read-only audit and export paths remain available.
    pub fn load_from_files(license_path: &Path, issuer_key_path: &Path) -> Self {
        match load_and_verify_license(license_path, issuer_key_path) {
            Ok(verified) => Self::Verified(verified),
            Err(err) => Self::Invalid(err),
        }
    }

    /// Loads and cryptographically verifies a license file against the
    /// compiled-in Ordinality Labs ML-DSA-87 vendor root key set, returning
    /// `LicenseGate::Invalid` on failure so read-only audit and export paths
    /// remain permanently available.
    pub fn load_from_files_pinned(license_path: &Path, issuer_key_path: Option<&Path>) -> Self {
        let roots = pinned_vendor_issuer_keys();
        Self::load_from_files_with_roots(license_path, issuer_key_path, &roots)
    }

    /// Loads and cryptographically verifies a license file against an explicit
    /// set of pinned ML-DSA-87 issuer root keys.
    pub fn load_from_files_with_roots(
        license_path: &Path,
        issuer_key_path: Option<&Path>,
        pinned_roots: &[PublicKey],
    ) -> Self {
        match load_and_verify_pinned_license(license_path, issuer_key_path, pinned_roots) {
            Ok(verified) => Self::Verified(verified),
            Err(err) => Self::Invalid(err),
        }
    }

    /// Evaluates whether `operation` is permitted under this license gate.
    ///
    /// Permanently unlocked operations (`ExportEvidence`, `ReadAudit`,
    /// `ReadEvidence`, `ReadPolicy`) always return `Ok(())`.
    pub fn authorize_operation(
        &self,
        operation: HostedOperation,
        tenant_id: [u8; 16],
        trusted_time: TimeIntervalMs,
    ) -> Result<(), LicenseError> {
        let Some(required_entitlement) = operation_requires_entitlement(operation) else {
            return Ok(());
        };
        match self {
            Self::Verified(verified) => verified
                .authorize_entitlement_interval(Some(tenant_id), required_entitlement, trusted_time)
                .map(|_| ()),
            Self::Missing => Err(LicenseError::Missing),
            Self::Invalid(err) => Err(err.clone()),
        }
    }
}

fn is_valid_extra_quota_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_EXTRA_QUOTA_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn parse_u64(text: &str, field: &'static str) -> Result<u64, LicenseError> {
    text.parse::<u64>()
        .map_err(|_| LicenseError::Malformed(field))
}

fn decode_fixed_hex<const N: usize>(
    text: &str,
    field: &'static str,
) -> Result<[u8; N], LicenseError> {
    let bytes = hex::decode(text).map_err(|_| LicenseError::Malformed(field))?;
    bytes.try_into().map_err(|_| LicenseError::Malformed(field))
}
