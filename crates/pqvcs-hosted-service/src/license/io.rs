//! Offline license file I/O, operator inspection reports, and UTC formatting
//! helpers for `pqvcs-appliance license-status`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::crypto::{PublicKey, SigAlgorithm};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use serde_json::{json, Value};

use crate::appliance::{count_active_oidc_seats, load_iam_state};

use super::{
    pinned_vendor_issuer_keys, DeploymentMode, LicenseError, LicenseStatus, SignedApplianceLicense,
    VerifiedApplianceLicense, RENEWAL_INSTRUCTIONS,
};

/// Maximum accepted license file size in bytes.
const MAX_LICENSE_FILE_BYTES: u64 = 64 * 1024;
/// Maximum accepted issuer public key file size in bytes.
const MAX_ISSUER_KEY_FILE_BYTES: u64 = 64 * 1024;

/// Loads a canonical `PublicKeyFile` from disk and ensures it is an ML-DSA-87 key.
fn load_issuer_public_key(path: &Path) -> Result<PublicKey, LicenseError> {
    let meta = fs::metadata(path).map_err(|err| {
        LicenseError::Io(format!(
            "cannot read license issuer key {}: {err}",
            path.display()
        ))
    })?;
    if !meta.is_file() || meta.len() > MAX_ISSUER_KEY_FILE_BYTES {
        return Err(LicenseError::Io(format!(
            "license issuer key {} is not a bounded regular file",
            path.display()
        )));
    }
    let bytes = fs::read(path).map_err(|err| {
        LicenseError::Io(format!(
            "cannot read license issuer key {}: {err}",
            path.display()
        ))
    })?;
    let key_file = PublicKeyFile::decode(&bytes)
        .map_err(|_| LicenseError::Malformed("issuer public key file"))?;
    if key_file.key.alg() != SigAlgorithm::MlDsa87 {
        return Err(LicenseError::UnsupportedAlgorithm);
    }
    Ok(key_file.key)
}

/// Loads and cryptographically verifies an offline ML-DSA-87 license file
/// against a pinned issuer public key file.
pub fn load_and_verify_license(
    license_path: &Path,
    issuer_key_path: &Path,
) -> Result<VerifiedApplianceLicense, LicenseError> {
    let issuer_pk = load_issuer_public_key(issuer_key_path)?;
    let signed = read_signed_license(license_path)?;
    signed.verify(&issuer_pk)
}

/// Loads and cryptographically verifies an offline ML-DSA-87 license file
/// strictly against a compiled-in or supplied set of pinned issuer root keys.
///
/// If `issuer_key_path` is provided, the key loaded from disk must match one of
/// `pinned_roots`; otherwise verification fails closed with
/// [`LicenseError::IssuerKeyMismatch`].
pub fn load_and_verify_pinned_license(
    license_path: &Path,
    issuer_key_path: Option<&Path>,
    pinned_roots: &[PublicKey],
) -> Result<VerifiedApplianceLicense, LicenseError> {
    let signed = read_signed_license(license_path)?;
    if let Some(key_path) = issuer_key_path {
        let issuer_pk = load_issuer_public_key(key_path)?;
        if !pinned_roots
            .iter()
            .any(|root| root.alg() == SigAlgorithm::MlDsa87 && root == &issuer_pk)
        {
            return Err(LicenseError::IssuerKeyMismatch);
        }
        return signed.verify(&issuer_pk);
    }
    signed.verify_against_pinned_roots(pinned_roots)
}

fn read_signed_license(license_path: &Path) -> Result<SignedApplianceLicense, LicenseError> {
    let meta = fs::metadata(license_path).map_err(|err| {
        LicenseError::Io(format!(
            "cannot read license file {}: {err}",
            license_path.display()
        ))
    })?;
    if !meta.is_file() || meta.len() > MAX_LICENSE_FILE_BYTES {
        return Err(LicenseError::Io(format!(
            "license file {} is not a bounded regular file",
            license_path.display()
        )));
    }
    let text = fs::read_to_string(license_path).map_err(|err| {
        LicenseError::Io(format!(
            "cannot read license file {}: {err}",
            license_path.display()
        ))
    })?;
    SignedApplianceLicense::decode_text(&text)
}

/// Human- and machine-readable license status report produced by
/// `pqvcs-appliance license-status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseInspectionReport {
    /// Recognized deployment mode read from `service-config.json`, if present.
    pub deployment_mode: Option<String>,
    /// Whether this report reflects non-production `self-hosted-local-evaluation` mode.
    pub non_production_evaluation: bool,
    /// Whether the ML-DSA-87 signature verified against the pinned issuer key.
    pub signature_valid: bool,
    /// Status string (`active`, `grace-period`, `not-yet-valid`, `expired`, or error code).
    pub status: String,
    /// Whether enterprise writes and daemons are currently unlocked.
    pub enterprise_writes_unlocked: bool,
    /// Tenant ID in lowercase hex, if decoded.
    pub tenant_id_hex: Option<String>,
    /// License tier, if decoded.
    pub tier: Option<String>,
    /// Current active OIDC seats in the appliance state, if inspected.
    pub active_seats: Option<u64>,
    /// Maximum seats, if decoded.
    pub max_seats: Option<u64>,
    /// Current active registered repositories in the appliance state, if inspected.
    pub active_repos: Option<u64>,
    /// Maximum repositories, if decoded.
    pub max_repos: Option<u64>,
    /// Issue timestamp in UTC epoch milliseconds, if decoded.
    pub issued_at_ms: Option<u64>,
    /// Expiry timestamp in UTC epoch milliseconds, if decoded.
    pub expires_at_ms: Option<u64>,
    /// Grace window end timestamp in UTC epoch milliseconds, if decoded.
    pub grace_ends_at_ms: Option<u64>,
    /// Active enterprise entitlements when unlocked (or listed entitlements when inspected).
    pub entitlements: Vec<String>,
    /// Optional extensible quota metadata encoded in the signed license.
    pub extra_quotas: BTreeMap<String, u64>,
    /// Diagnostic error message when invalid or expired.
    pub diagnostic: Option<String>,
    /// Actionable renewal instructions.
    pub renewal_instructions: String,
}

impl LicenseInspectionReport {
    /// Renders the report as human-readable operator CLI output.
    pub fn render_text(&self) -> String {
        let mut lines = Vec::new();
        if self.non_production_evaluation {
            lines.push(
                "WARNING: NON-PRODUCTION LOCAL EVALUATION MODE (self-hosted-local-evaluation) — NOT FOR PRODUCTION USE"
                    .to_owned(),
            );
        }
        if let Some(mode) = &self.deployment_mode {
            lines.push(format!("Deployment mode:            {mode}"));
        }
        lines.push(format!("License status:             {}", self.status));
        lines.push(format!(
            "Signature (ML-DSA-87):      {}",
            if self.signature_valid {
                "valid"
            } else {
                "INVALID"
            }
        ));
        lines.push(format!(
            "Enterprise writes/daemons:  {}",
            if self.enterprise_writes_unlocked {
                "unlocked"
            } else {
                "locked (fail-closed)"
            }
        ));
        lines.push(
            "Audit & offline export:     permanently unlocked (`pqvcs-appliance export`, `ord proof verify`)"
                .to_owned(),
        );
        if let Some(tenant) = &self.tenant_id_hex {
            lines.push(format!("Tenant ID:                  {tenant}"));
        }
        if let Some(tier) = &self.tier {
            lines.push(format!("Tier:                       {tier}"));
        }
        if let (Some(seats), Some(repos)) = (self.max_seats, self.max_repos) {
            if let (Some(active_seats), Some(active_repos)) = (self.active_seats, self.active_repos)
            {
                lines.push(format!(
                    "Seats usage:                {active_seats}/{seats}"
                ));
                lines.push(format!(
                    "Repositories usage:         {active_repos}/{repos}"
                ));
            }
            lines.push(format!(
                "Limits:                     {seats} seats / {repos} repositories"
            ));
        }
        if !self.extra_quotas.is_empty() {
            let formatted = self
                .extra_quotas
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!("Extra quotas:               {formatted}"));
        }
        if let Some(issued) = self.issued_at_ms {
            lines.push(format!(
                "Issued at:                  {} ({issued} ms)",
                format_utc_ms(issued)
            ));
        }
        if let Some(expires) = self.expires_at_ms {
            lines.push(format!(
                "Expires at:                 {} ({expires} ms)",
                format_utc_ms(expires)
            ));
        }
        if let Some(grace_end) = self.grace_ends_at_ms {
            lines.push(format!(
                "Grace period ends at:       {} ({grace_end} ms)",
                format_utc_ms(grace_end)
            ));
        }
        if self.entitlements.is_empty() {
            lines.push("Active entitlements:        (none)".to_owned());
        } else {
            lines.push(format!(
                "Active entitlements:        {}",
                self.entitlements.join(", ")
            ));
        }
        if let Some(diag) = &self.diagnostic {
            lines.push(format!("Diagnostic:                 {diag}"));
        }
        lines.push(format!(
            "Renewal instructions:       {}",
            self.renewal_instructions
        ));
        lines.join("\n")
    }

    /// Renders the report as structured JSON.
    pub fn to_json(&self) -> Value {
        json!({
            "schema": "pqvcs/appliance-license-status/v1",
            "deploymentMode": self.deployment_mode,
            "nonProductionEvaluation": self.non_production_evaluation,
            "signatureValid": self.signature_valid,
            "status": self.status,
            "enterpriseWritesUnlocked": self.enterprise_writes_unlocked,
            "auditAndExportPermanentlyUnlocked": true,
            "tenantIdHex": self.tenant_id_hex,
            "tier": self.tier,
            "activeSeats": self.active_seats,
            "maxSeats": self.max_seats,
            "activeRepos": self.active_repos,
            "maxRepos": self.max_repos,
            "issuedAtMs": self.issued_at_ms,
            "issuedAtUtc": self.issued_at_ms.map(format_utc_ms),
            "expiresAtMs": self.expires_at_ms,
            "expiresAtUtc": self.expires_at_ms.map(format_utc_ms),
            "graceEndsAtMs": self.grace_ends_at_ms,
            "graceEndsAtUtc": self.grace_ends_at_ms.map(format_utc_ms),
            "entitlements": self.entitlements,
            "extraQuotas": self.extra_quotas,
            "diagnostic": self.diagnostic,
            "renewalInstructions": self.renewal_instructions,
        })
    }
}

fn read_deployment_mode_from_appliance_dir(
    appliance_dir: Option<&Path>,
) -> Result<Option<DeploymentMode>, LicenseError> {
    let Some(dir) = appliance_dir else {
        return Ok(None);
    };
    let svc_cfg_path = dir.join("service-config.json");
    if !svc_cfg_path.is_file() {
        return Ok(None);
    }
    let bytes = fs::read(&svc_cfg_path).map_err(|err| {
        LicenseError::Io(format!(
            "cannot read service config {}: {err}",
            svc_cfg_path.display()
        ))
    })?;
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|_| LicenseError::Malformed("service-config.json"))?;
    match val.get("deploymentMode") {
        None => Ok(Some(DeploymentMode::SelfHostedSingleTenant)),
        Some(mode_val) => mode_val
            .as_str()
            .and_then(DeploymentMode::parse)
            .map(Some)
            .ok_or(LicenseError::Malformed("deploymentMode")),
    }
}

/// Inspects an offline license file against a pinned ML-DSA-87 issuer public
/// key at `now_ms`, returning a full operator report without outbound network I/O.
///
/// If an `iam-state.json` exists alongside `license_path`, active seat and
/// repository usage counts are automatically included in the report.
pub fn inspect_license_file(
    license_path: &Path,
    issuer_key_path: &Path,
    now_ms: u64,
) -> LicenseInspectionReport {
    inspect_license_file_with_usage(license_path, issuer_key_path, license_path.parent(), now_ms)
}

/// Inspects an offline license file against a pinned ML-DSA-87 issuer public
/// key at `now_ms`, optionally loading active seat and repository usage from
/// `appliance_dir/iam-state.json` and enforcing vendor-root pinning when
/// `appliance_dir/service-config.json` is in `self-hosted-single-tenant` mode.
pub fn inspect_license_file_with_usage(
    license_path: &Path,
    issuer_key_path: &Path,
    appliance_dir: Option<&Path>,
    now_ms: u64,
) -> LicenseInspectionReport {
    let (active_seats, active_repos) = appliance_dir
        .and_then(|dir| load_iam_state(dir).ok())
        .map(|state| {
            (
                Some(count_active_oidc_seats(&state, now_ms)),
                Some(state.repositories.len() as u64),
            )
        })
        .unwrap_or((None, None));
    let mode_result = read_deployment_mode_from_appliance_dir(appliance_dir);
    let deployment_mode = match &mode_result {
        Ok(mode) => *mode,
        Err(_) => None,
    };
    let non_production_evaluation =
        deployment_mode.is_some_and(DeploymentMode::is_local_evaluation);
    let deployment_mode_str = deployment_mode.map(|m| m.as_str().to_owned());

    let verify_result = match mode_result {
        Err(err) => Err(err),
        Ok(Some(mode)) if mode.requires_pinned_vendor_root() => {
            let issuer_opt = issuer_key_path.is_file().then_some(issuer_key_path);
            load_and_verify_pinned_license(license_path, issuer_opt, &pinned_vendor_issuer_keys())
        }
        Ok(Some(_)) | Ok(None) => load_and_verify_license(license_path, issuer_key_path),
    };

    match verify_result {
        Ok(verified) => {
            let p = verified.payload();
            let status = verified.status_at(now_ms);
            let unlocked = status.allows_enterprise_writes() && p.tier.is_commercial_enterprise();
            let entitlements = if unlocked {
                p.entitlements
                    .iter()
                    .map(|e| e.as_str().to_owned())
                    .collect()
            } else {
                Vec::new()
            };
            let diagnostic = match status {
                LicenseStatus::Active if p.tier.is_commercial_enterprise() => None,
                LicenseStatus::Active => Some(LicenseError::InsufficientTier(p.tier).to_string()),
                LicenseStatus::InGracePeriod { grace_ends_at_ms } => Some(format!(
                    "License expired at {}; operating in grace period until {}. Renew before grace ends to avoid write lockouts.",
                    format_utc_ms(p.expires_at_ms),
                    format_utc_ms(grace_ends_at_ms),
                )),
                LicenseStatus::NotYetValid => Some(
                    LicenseError::NotYetValid {
                        issued_at_ms: p.issued_at_ms,
                    }
                    .to_string(),
                ),
                LicenseStatus::Expired { grace_ends_at_ms } => Some(
                    LicenseError::Expired {
                        expires_at_ms: p.expires_at_ms,
                        grace_ends_at_ms,
                    }
                    .to_string(),
                ),
            };
            LicenseInspectionReport {
                deployment_mode: deployment_mode_str,
                non_production_evaluation,
                signature_valid: true,
                status: status.as_str().to_owned(),
                enterprise_writes_unlocked: unlocked,
                tenant_id_hex: Some(hex::encode(p.tenant_id)),
                tier: Some(p.tier.as_str().to_owned()),
                active_seats,
                max_seats: Some(p.max_seats),
                active_repos,
                max_repos: Some(p.max_repos),
                issued_at_ms: Some(p.issued_at_ms),
                expires_at_ms: Some(p.expires_at_ms),
                grace_ends_at_ms: Some(p.grace_ends_at_ms()),
                entitlements,
                extra_quotas: p.extra_quotas.clone(),
                diagnostic,
                renewal_instructions: RENEWAL_INSTRUCTIONS.to_owned(),
            }
        }
        Err(err) => LicenseInspectionReport {
            deployment_mode: deployment_mode_str,
            non_production_evaluation,
            signature_valid: false,
            status: err.code().to_owned(),
            enterprise_writes_unlocked: false,
            tenant_id_hex: None,
            tier: None,
            active_seats,
            max_seats: None,
            active_repos,
            max_repos: None,
            issued_at_ms: None,
            expires_at_ms: None,
            grace_ends_at_ms: None,
            entitlements: Vec::new(),
            extra_quotas: BTreeMap::new(),
            diagnostic: Some(err.to_string()),
            renewal_instructions: RENEWAL_INSTRUCTIONS.to_owned(),
        },
    }
}

/// Current wall-clock UTC timestamp in epoch milliseconds.
pub fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Formats UTC epoch milliseconds as an ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
/// without external date/time crate dependencies.
pub(super) fn format_utc_ms(ms: u64) -> String {
    let total_secs = ms / 1000;
    let secs_of_day = total_secs % 86_400;
    let days_since_epoch = (total_secs / 86_400) as i64;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC Gregorian calendar).
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}
