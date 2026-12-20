//! Standalone loopback-mTLS witness-operator daemon for the M8 synthetic/local
//! production-style topology. Run one process per independently configured
//! operator identity/key-custody root.

use pqvcs_hosted_service::daemon_cli::run_daemon_main;
use pqvcs_hosted_service::daemon_witness::{
    WitnessOperatorDaemon, WitnessOperatorService, WITNESS_DAEMON_KIND,
};

fn main() {
    run_daemon_main("witness_operator", WITNESS_DAEMON_KIND, |path, config| {
        let daemon = WitnessOperatorDaemon::load(
            path,
            config.independence.logical_id.clone(),
            config.independence.key_custody.clone(),
            config.independence.failure_domain.clone(),
            config.storage_dir.clone(),
        )?;
        Ok(WitnessOperatorService::new(daemon))
    });
}
