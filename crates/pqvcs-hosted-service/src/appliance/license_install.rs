//! Validated atomic offline license installation and production-mode promotion
//! for the self-hosted Ordinality appliance.
//!
//! Used by both `PUT /v1/admin/license` and `pqvcs-appliance license-install`.
//! Every candidate `license.txt` is validated cryptographically via
//! [`SharedLicenseGate`] before touching disk; failed validation returns the
//! exact `ERR_LICENSE_*` code and leaves the active license untouched.

use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::PublicKey;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use serde_json::Value;

use super::iam::{
    load_iam_state, load_service_config_json, save_service_config_json, with_iam_state_lock,
};
use super::iam_license::{evict_verified_license_for, resolve_appliance_license_config};
use super::write_file_atomic;
use crate::license::{
    inspect_license_file_with_usage, pinned_vendor_issuer_keys, DeploymentMode, LicenseError,
    LicenseGate, LicenseInspectionReport, LicenseStatus, SharedLicenseGate,
    VerifiedApplianceLicense,
};

/// Maximum accepted raw `license.txt` size in bytes.
const MAX_UPLOAD_LICENSE_BYTES: usize = 64 * 1024;

/// Daemon configuration filenames updated when promoting a local-evaluation
/// appliance to `self-hosted-single-tenant` production mode.
const DAEMON_CONFIG_FILES: &[&str] = &[
    "witness-1.conf",
    "witness-2.conf",
    "backup.conf",
    "telemetry.conf",
];

/// Result of installing and activating a validated offline ML-DSA-87 license.
#[derive(Debug, Clone)]
pub struct LicenseInstallResult {
    /// Verified license payload that was atomically installed.
    pub verified: VerifiedApplianceLicense,
    /// Post-install inspection report matching `GET /v1/admin/license-status`.
    pub report: LicenseInspectionReport,
    /// Whether deployment mode was promoted from `self-hosted-local-evaluation`
    /// to `self-hosted-single-tenant`.
    pub promoted_to_production: bool,
}

/// Validates a candidate `license.txt` against the appliance's tenant ID and
/// trust roots, atomically replaces `license.txt` on disk, evicts cached IAM
/// license state, and optionally promotes `self-hosted-local-evaluation` to
/// `self-hosted-single-tenant` production mode.
///
/// On any validation failure, returns the exact [`LicenseError`] (`ERR_LICENSE_*`)
/// and leaves the previously active license and configs completely untouched.
pub(crate) fn install_appliance_license(
    appliance_dir: &Path,
    license_text: &str,
    promote_production: bool,
    now_ms: u64,
) -> Result<LicenseInstallResult, LicenseError> {
    install_appliance_license_with_roots(
        appliance_dir,
        license_text,
        promote_production,
        now_ms,
        None,
    )
}

/// Same as [`install_appliance_license`] with an optional explicit pinned root
/// key set override (defaults to [`pinned_vendor_issuer_keys`] when `None`).
pub fn install_appliance_license_with_roots(
    appliance_dir: &Path,
    license_text: &str,
    promote_production: bool,
    now_ms: u64,
    pinned_roots_override: Option<&[PublicKey]>,
) -> Result<LicenseInstallResult, LicenseError> {
    if license_text.trim().is_empty() {
        return Err(LicenseError::Malformed("empty license text"));
    }
    if license_text.len() > MAX_UPLOAD_LICENSE_BYTES {
        return Err(LicenseError::Malformed("license text exceeds 64 KiB limit"));
    }

    let mut lock_err: Option<LicenseError> = None;
    let outcome = with_iam_state_lock(appliance_dir, || {
        match install_appliance_license_locked(
            appliance_dir,
            license_text,
            promote_production,
            now_ms,
            pinned_roots_override,
        ) {
            Ok(result) => Ok(Some(result)),
            Err(err) => {
                lock_err = Some(err);
                Ok(None)
            }
        }
    });

    if let Some(err) = lock_err {
        return Err(err);
    }
    match outcome {
        Ok(Some(result)) => Ok(result),
        Ok(None) => Err(LicenseError::Io("license install lock failed".to_owned())),
        Err(msg) => Err(LicenseError::Io(msg)),
    }
}

fn install_appliance_license_locked(
    appliance_dir: &Path,
    license_text: &str,
    promote_production: bool,
    now_ms: u64,
    pinned_roots_override: Option<&[PublicKey]>,
) -> Result<LicenseInstallResult, LicenseError> {
    let (current_mode, license_path, issuer_path) =
        resolve_appliance_license_config(appliance_dir)?;
    let expected_tenant = resolve_expected_tenant(appliance_dir)?;
    let effective_mode = if promote_production {
        DeploymentMode::SelfHostedSingleTenant
    } else {
        current_mode
    };

    let tmp_path = write_candidate_temp_file(appliance_dir, license_text)?;
    let gate = SharedLicenseGate::new(LicenseGate::Missing);

    let verify_res = if effective_mode.requires_pinned_vendor_root() {
        let issuer_for_verify = if promote_production {
            None
        } else {
            issuer_path.is_file().then_some(issuer_path.as_path())
        };
        if let Some(roots) = pinned_roots_override {
            gate.reload_from_files_with_roots(&tmp_path, issuer_for_verify, roots, expected_tenant)
        } else {
            gate.reload_from_files_pinned(&tmp_path, issuer_for_verify, expected_tenant)
        }
    } else {
        gate.reload_from_files(&tmp_path, &issuer_path, expected_tenant)
    };

    let _ = fs::remove_file(&tmp_path);
    let verified = verify_res?;

    match verified.status_at(now_ms) {
        LicenseStatus::Active | LicenseStatus::InGracePeriod { .. } => {}
        LicenseStatus::NotYetValid => {
            return Err(LicenseError::NotYetValid {
                issued_at_ms: verified.payload().issued_at_ms,
            });
        }
        LicenseStatus::Expired { grace_ends_at_ms } => {
            return Err(LicenseError::Expired {
                expires_at_ms: verified.payload().expires_at_ms,
                grace_ends_at_ms,
            });
        }
    }

    write_file_atomic(&license_path, license_text.as_bytes(), false).map_err(LicenseError::Io)?;

    let promoted = promote_production && current_mode.is_local_evaluation();
    if promote_production {
        promote_configs_to_production(
            appliance_dir,
            &issuer_path,
            &verified,
            pinned_roots_override,
        )?;
    }

    evict_verified_license_for(appliance_dir);

    let report = if pinned_roots_override.is_some() && effective_mode.requires_pinned_vendor_root()
    {
        inspect_report_with_verified(appliance_dir, effective_mode, &verified, now_ms)
    } else {
        inspect_license_file_with_usage(&license_path, &issuer_path, Some(appliance_dir), now_ms)
    };

    Ok(LicenseInstallResult {
        verified,
        report,
        promoted_to_production: promoted,
    })
}

fn resolve_expected_tenant(appliance_dir: &Path) -> Result<Option<[u8; 16]>, LicenseError> {
    let Ok(state) = load_iam_state(appliance_dir) else {
        return Ok(None);
    };
    let bytes = hex::decode(state.team_id_hex.trim())
        .map_err(|_| LicenseError::Malformed("iam-state.json team_id_hex"))?;
    let tenant: [u8; 16] = bytes
        .try_into()
        .map_err(|_| LicenseError::Malformed("iam-state.json team_id_hex length"))?;
    Ok(Some(tenant))
}

fn write_candidate_temp_file(
    appliance_dir: &Path,
    license_text: &str,
) -> Result<PathBuf, LicenseError> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = appliance_dir.join(format!(
        ".license-candidate-{}-{nanos}.tmp",
        std::process::id()
    ));
    fs::write(&tmp_path, license_text.as_bytes()).map_err(|err| {
        LicenseError::Io(format!(
            "write candidate license {}: {err}",
            tmp_path.display()
        ))
    })?;
    Ok(tmp_path)
}

fn promote_configs_to_production(
    appliance_dir: &Path,
    issuer_path: &Path,
    verified: &VerifiedApplianceLicense,
    pinned_roots_override: Option<&[PublicKey]>,
) -> Result<(), LicenseError> {
    let roots_owned;
    let roots = match pinned_roots_override {
        Some(r) => r,
        None => {
            roots_owned = pinned_vendor_issuer_keys();
            &roots_owned
        }
    };
    if let Some(matching_root) = roots
        .iter()
        .find(|pk| *pk.key_id().as_bytes() == *verified.issuer_key_id())
    {
        let pub_file = PublicKeyFile {
            key: matching_root.clone(),
        };
        let encoded = pub_file
            .encode()
            .map_err(|err| LicenseError::Io(format!("encode vendor issuer key: {err}")))?;
        write_file_atomic(issuer_path, &encoded, false).map_err(LicenseError::Io)?;
    }

    if let Ok(mut svc_cfg) = load_service_config_json(appliance_dir)
        && let Some(obj) = svc_cfg.as_object_mut()
    {
        obj.insert(
            "deploymentMode".to_owned(),
            Value::String(DeploymentMode::SelfHostedSingleTenant.as_str().to_owned()),
        );
        if let Some(lic_obj) = obj.get_mut("license").and_then(Value::as_object_mut) {
            lic_obj.remove("issuerPublicKeyFile");
        }
        save_service_config_json(appliance_dir, &svc_cfg).map_err(LicenseError::Io)?;
    }

    let daemons_dir = appliance_dir.join("daemons");
    for name in DAEMON_CONFIG_FILES {
        let conf_path = daemons_dir.join(name);
        if !conf_path.is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&conf_path) else {
            continue;
        };
        let updated = raw.replace(
            "deployment_mode = self-hosted-local-evaluation",
            "deployment_mode = self-hosted-single-tenant",
        );
        if updated != raw {
            write_file_atomic(&conf_path, updated.as_bytes(), false).map_err(LicenseError::Io)?;
        }
    }
    Ok(())
}

fn inspect_report_with_verified(
    appliance_dir: &Path,
    mode: DeploymentMode,
    verified: &VerifiedApplianceLicense,
    now_ms: u64,
) -> LicenseInspectionReport {
    let (active_seats, active_repos) = load_iam_state(appliance_dir)
        .ok()
        .map(|state| {
            (
                Some(super::iam_license::count_active_oidc_seats(&state, now_ms)),
                Some(state.repositories.len() as u64),
            )
        })
        .unwrap_or((None, None));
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
    LicenseInspectionReport {
        deployment_mode: Some(mode.as_str().to_owned()),
        non_production_evaluation: mode.is_local_evaluation(),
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
        diagnostic: None,
        renewal_instructions: crate::license::RENEWAL_INSTRUCTIONS.to_owned(),
    }
}
