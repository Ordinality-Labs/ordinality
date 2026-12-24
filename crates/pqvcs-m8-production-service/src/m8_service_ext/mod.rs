pub mod w3_life_exit;
pub mod w3_ops_dr;
pub mod w3_witness_prot;

#[cfg(test)]
mod concurrency_harness;
#[cfg(test)]
mod concurrency_tests;
#[cfg(test)]
mod tests;

pub(crate) fn parse_deployment_mode(config: &serde_json::Value) -> Result<bool, String> {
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
