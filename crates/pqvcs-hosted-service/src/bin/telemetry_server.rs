//! Standalone loopback-mTLS redacted telemetry and audit daemon for the M8
//! synthetic/local production-style topology. It has no external telemetry or
//! Sentry integration.

#![cfg_attr(not(test), deny(clippy::wildcard_imports))]
use std::path::PathBuf;

use pqvcs_hosted_net::tls::TlsServiceListener;
use pqvcs_hosted_net::CancellationToken;
use pqvcs_hosted_service::daemon_config::{DaemonConfig, DaemonError};
use pqvcs_hosted_service::daemon_telemetry::{
    TelemetryDaemon, TelemetryService, TELEMETRY_DAEMON_KIND,
};

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn config_path() -> Result<PathBuf, DaemonError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("telemetry_server --config <pqvcs/m8-daemon-config/v1 file>");
        std::process::exit(0);
    }
    if args.len() != 2 || args[0] != "--config" {
        return Err(DaemonError::new(
            "ERR_M8_DAEMON_ARGS",
            "usage: telemetry_server --config <file>",
        ));
    }
    Ok(PathBuf::from(&args[1]))
}

fn run() -> Result<(), DaemonError> {
    let path = config_path()?;
    let config = DaemonConfig::load(&path, TELEMETRY_DAEMON_KIND)?;
    let daemon = TelemetryDaemon::new(config.storage_dir.clone()).map_err(DaemonError::from)?;
    let service = TelemetryService::new(daemon);
    let listener = TlsServiceListener::bind(config.tls.listener_config(), service)?;
    eprintln!(
        "telemetry_server {} listening on {} (mTLS loopback only)",
        config.independence.logical_id,
        listener.local_addr()?
    );
    listener.serve_until(&CancellationToken::new())?;
    Ok(())
}
