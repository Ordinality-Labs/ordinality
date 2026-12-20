//! Standalone loopback-mTLS redacted telemetry and audit daemon for the M8
//! synthetic/local production-style topology. It has no external telemetry or
//! Sentry integration.

use pqvcs_hosted_service::daemon_cli::run_daemon_main;
use pqvcs_hosted_service::daemon_config::DaemonError;
use pqvcs_hosted_service::daemon_telemetry::{
    TelemetryDaemon, TelemetryService, TELEMETRY_DAEMON_KIND,
};

fn main() {
    run_daemon_main(
        "telemetry_server",
        TELEMETRY_DAEMON_KIND,
        |_path, config| {
            let daemon =
                TelemetryDaemon::new(config.storage_dir.clone()).map_err(DaemonError::from)?;
            Ok(TelemetryService::new(daemon))
        },
    );
}
