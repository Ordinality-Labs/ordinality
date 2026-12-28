//! Offline license authorization and active seat counting helpers for appliance IAM.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::iam::load_service_config_json;
use super::iam_types::ApplianceIamState;
use crate::license::{
    load_and_verify_license, LicenseError, LicenseStatus, VerifiedApplianceLicense,
};

/// Counts distinct active (non-revoked and non-expired) OIDC subjects at `now_ms`.
pub(crate) fn count_active_oidc_seats(state: &ApplianceIamState, now_ms: u64) -> u64 {
    active_oidc_subjects(state, now_ms).len() as u64
}

pub(super) fn active_oidc_subjects(state: &ApplianceIamState, now_ms: u64) -> BTreeSet<&str> {
    state
        .issued_credentials
        .iter()
        .filter(|cred| !cred.revoked && cred.expires_at_ms > now_ms)
        .map(|cred| cred.subject.as_str())
        .collect()
}

pub(super) fn load_and_authorize_appliance_license(
    appliance_dir: &Path,
    expected_tenant: [u8; 16],
    now_ms: u64,
) -> Result<VerifiedApplianceLicense, LicenseError> {
    let (license_path, issuer_path) = resolve_appliance_license_paths(appliance_dir);
    if !license_path.is_file() || !issuer_path.is_file() {
        return Err(LicenseError::Missing);
    }
    let verified = load_and_verify_license(&license_path, &issuer_path)?;
    let payload = verified.payload();
    if payload.tenant_id != expected_tenant {
        return Err(LicenseError::TenantMismatch);
    }
    if !payload.tier.is_commercial_enterprise() {
        return Err(LicenseError::InsufficientTier(payload.tier));
    }
    match verified.status_at(now_ms) {
        LicenseStatus::Active | LicenseStatus::InGracePeriod { .. } => Ok(verified),
        LicenseStatus::NotYetValid => Err(LicenseError::NotYetValid {
            issued_at_ms: payload.issued_at_ms,
        }),
        LicenseStatus::Expired { grace_ends_at_ms } => Err(LicenseError::Expired {
            expires_at_ms: payload.expires_at_ms,
            grace_ends_at_ms,
        }),
    }
}

pub(super) fn resolve_appliance_license_paths(appliance_dir: &Path) -> (PathBuf, PathBuf) {
    let default_license = appliance_dir.join("license.txt");
    let default_issuer = appliance_dir.join("keys").join("license-issuer.pub");
    let Ok(svc_cfg) = load_service_config_json(appliance_dir) else {
        return (default_license, default_issuer);
    };
    let Some(lic_obj) = svc_cfg.get("license").and_then(Value::as_object) else {
        return (default_license, default_issuer);
    };
    let license_path = lic_obj
        .get("file")
        .and_then(Value::as_str)
        .map(|rel| appliance_dir.join(rel))
        .unwrap_or(default_license);
    let issuer_path = lic_obj
        .get("issuerPublicKeyFile")
        .and_then(Value::as_str)
        .map(|rel| appliance_dir.join(rel))
        .unwrap_or(default_issuer);
    (license_path, issuer_path)
}
