use std::path::Path;

use pqvcs_hosted_service::admission::{
    FixtureControlDomain, ScopedServiceAdmission, SignedRevisionInputs,
};
use pqvcs_hosted_service::license::{LicenseError, LicenseGate};
use serde_json::Value;

pub mod w3_life_exit;
pub mod w3_ops_dr;
pub mod w3_witness_prot;

#[cfg(test)]
pub(crate) mod concurrency_harness;
#[cfg(test)]
mod concurrency_tests;
#[cfg(test)]
mod license_tests;
#[cfg(test)]
mod tests;

pub(crate) fn parse_deployment_mode(config: &Value) -> Result<bool, String> {
    let self_hosted_appliance = match config.get("deploymentMode") {
        None => false,
        Some(value) => match value.as_str() {
            Some("m8-local") => false,
            Some("self-hosted-single-tenant") => true,
            _ => {
                return crate::fail(
                    "ERR_M8_SERVICE_CONFIG",
                    "deploymentMode must be m8-local or self-hosted-single-tenant",
                );
            }
        },
    };
    if !self_hosted_appliance && !crate::boolean(config, "syntheticOnly")? {
        return crate::fail("ERR_M8_SERVICE_BOUNDARY", "syntheticOnly must remain true");
    }
    Ok(self_hosted_appliance)
}

pub(crate) fn admit(
    inputs: &SignedRevisionInputs,
    domain: FixtureControlDomain,
    base: &Path,
    config: &Value,
) -> Result<ScopedServiceAdmission, String> {
    let self_hosted_appliance =
        config.get("deploymentMode").and_then(Value::as_str) == Some("self-hosted-single-tenant");
    let mut admission = ScopedServiceAdmission::isolated_fixture_control(inputs.clone(), domain);
    if self_hosted_appliance || config.get("license").is_some() {
        let license_gate = match config.get("license") {
            None => LicenseGate::missing(),
            Some(license_cfg) if license_cfg.is_object() => {
                let license_rel = license_cfg.get("file").and_then(Value::as_str);
                let issuer_rel = license_cfg
                    .get("issuerPublicKeyFile")
                    .and_then(Value::as_str);
                if self_hosted_appliance {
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
