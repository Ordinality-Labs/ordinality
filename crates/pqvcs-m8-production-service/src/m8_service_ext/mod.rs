use std::net::SocketAddr;
use std::path::Path;

use pqvcs_hosted_service::admission::{
    FixtureControlDomain, ScopedServiceAdmission, SignedRevisionInputs,
};
use pqvcs_hosted_service::license::{DeploymentMode, LicenseError, LicenseGate};
use serde_json::Value;

pub(crate) mod scope_locks;
pub mod w3_life_exit;
pub mod w3_ops_dr;
pub mod w3_witness_prot;

#[cfg(test)]
mod concurrency_benchmarks;
#[cfg(test)]
pub(crate) mod concurrency_harness;
#[cfg(test)]
mod concurrency_tests;
#[cfg(test)]
mod license_tests;
#[cfg(test)]
mod tests;

pub(crate) fn parse_deployment_mode(config: &Value) -> Result<DeploymentMode, String> {
    let mode = match config.get("deploymentMode") {
        None => DeploymentMode::M8Local,
        Some(value) => match value.as_str().and_then(DeploymentMode::parse) {
            Some(parsed) => parsed,
            None => {
                return crate::fail(
                    "ERR_M8_SERVICE_CONFIG",
                    "deploymentMode must be m8-local, self-hosted-single-tenant, or self-hosted-local-evaluation",
                );
            }
        },
    };
    if !mode.is_self_hosted() && !crate::boolean(config, "syntheticOnly")? {
        return crate::fail("ERR_M8_SERVICE_BOUNDARY", "syntheticOnly must remain true");
    }
    Ok(mode)
}

pub(crate) fn log_startup_mode(mode: DeploymentMode, bind: SocketAddr) {
    if mode.is_local_evaluation() {
        eprintln!(
            "WARNING: pqvcs-m8-production-service starting in NON-PRODUCTION LOCAL EVALUATION MODE \
             (deploymentMode={mode}) on {bind}; local issuer key accepted — NOT for production use"
        );
    } else if mode.requires_pinned_vendor_root() {
        eprintln!(
            "pqvcs-m8-production-service starting in production mode \
             (deploymentMode={mode}) on {bind} (pinned vendor roots enforced)"
        );
    }
}

pub(crate) fn admit(
    inputs: &SignedRevisionInputs,
    domain: FixtureControlDomain,
    base: &Path,
    config: &Value,
) -> Result<ScopedServiceAdmission, String> {
    let mode = match config.get("deploymentMode") {
        None => DeploymentMode::M8Local,
        Some(value) => match value.as_str().and_then(DeploymentMode::parse) {
            Some(parsed) => parsed,
            None => {
                return crate::fail(
                    "ERR_M8_SERVICE_CONFIG",
                    "deploymentMode must be m8-local, self-hosted-single-tenant, or self-hosted-local-evaluation",
                );
            }
        },
    };
    let mut admission = ScopedServiceAdmission::isolated_fixture_control(inputs.clone(), domain);
    if mode.is_self_hosted() || config.get("license").is_some() {
        let license_gate = match config.get("license") {
            None => LicenseGate::missing(),
            Some(license_cfg) if license_cfg.is_object() => {
                let license_rel = license_cfg.get("file").and_then(Value::as_str);
                let issuer_rel = license_cfg
                    .get("issuerPublicKeyFile")
                    .and_then(Value::as_str);
                if mode.requires_pinned_vendor_root() {
                    match license_rel {
                        Some(lic_rel) => match crate::resolve_path(base, lic_rel) {
                            Ok(license_path) => match issuer_rel {
                                Some(iss_rel) => match crate::resolve_path(base, iss_rel) {
                                    Ok(issuer_path) => LicenseGate::load_from_files_pinned(
                                        &license_path,
                                        Some(&issuer_path),
                                    ),
                                    Err(_) => LicenseGate::invalid(LicenseError::Malformed(
                                        "license issuer key path",
                                    )),
                                },
                                None => LicenseGate::load_from_files_pinned(&license_path, None),
                            },
                            Err(_) => {
                                LicenseGate::invalid(LicenseError::Malformed("license file path"))
                            }
                        },
                        None => LicenseGate::missing(),
                    }
                } else {
                    match (license_rel, issuer_rel) {
                        (Some(lic_rel), Some(iss_rel)) => {
                            match (
                                crate::resolve_path(base, lic_rel),
                                crate::resolve_path(base, iss_rel),
                            ) {
                                (Ok(license_path), Ok(issuer_path)) => {
                                    LicenseGate::load_from_files(&license_path, &issuer_path)
                                }
                                _ => LicenseGate::invalid(LicenseError::Malformed(
                                    "license file path",
                                )),
                            }
                        }
                        _ => LicenseGate::missing(),
                    }
                }
            }
            Some(_) => {
                return crate::fail("ERR_M8_SERVICE_CONFIG", "license must be an object");
            }
        };
        admission = admission.with_license_gate(license_gate);
    }
    Ok(admission)
}

pub(crate) fn admit_for_run(
    inputs: &SignedRevisionInputs,
    domain: FixtureControlDomain,
    base: &Path,
    config: &Value,
    expected_tenant_id: [u8; 16],
) -> Result<
    (
        ScopedServiceAdmission,
        Option<crate::hot_reload::LicenseReloadConfig>,
    ),
    String,
> {
    let admission = admit(inputs, domain, base, config)?;
    let license_reload = license_reload_config(&admission, base, config, Some(expected_tenant_id));
    Ok((admission, license_reload))
}

pub(crate) fn license_reload_config(
    admission: &ScopedServiceAdmission,
    base: &Path,
    config: &Value,
    expected_tenant_id: Option<[u8; 16]>,
) -> Option<crate::hot_reload::LicenseReloadConfig> {
    let shared_gate = admission.shared_license_gate()?;
    let self_hosted_appliance =
        config.get("deploymentMode").and_then(Value::as_str) == Some("self-hosted-single-tenant");
    let license_cfg = config.get("license").and_then(Value::as_object)?;
    let license_rel = license_cfg.get("file").and_then(Value::as_str)?;
    let license_path = crate::resolve_path(base, license_rel).ok()?;
    let issuer_key_path = license_cfg
        .get("issuerPublicKeyFile")
        .and_then(Value::as_str)
        .and_then(|rel| crate::resolve_path(base, rel).ok());
    Some(crate::hot_reload::LicenseReloadConfig::new(
        shared_gate,
        license_path,
        issuer_key_path,
        self_hosted_appliance,
        expected_tenant_id,
    ))
}
