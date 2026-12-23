//! Standalone loopback-mTLS witness-operator daemon for the M8 synthetic/local
//! production-style topology. Run one process per independently configured
//! operator identity/key-custody root.

#![cfg_attr(not(test), deny(clippy::wildcard_imports))]
use std::path::PathBuf;

use pqvcs_hosted_net::tls::TlsServiceListener;
use pqvcs_hosted_net::CancellationToken;
use pqvcs_hosted_service::daemon_config::{DaemonConfig, DaemonError};
use pqvcs_hosted_service::daemon_witness::{
    WitnessOperatorDaemon, WitnessOperatorService, WITNESS_DAEMON_KIND,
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
        println!("witness_operator --config <pqvcs/m8-daemon-config/v1 file>");
        std::process::exit(0);
    }
    if args.len() != 2 || args[0] != "--config" {
        return Err(DaemonError::new(
            "ERR_M8_DAEMON_ARGS",
            "usage: witness_operator --config <file>",
        ));
    }
    Ok(PathBuf::from(&args[1]))
}

fn run() -> Result<(), DaemonError> {
    let path = config_path()?;
    let config = DaemonConfig::load(&path, WITNESS_DAEMON_KIND)?;
    let daemon = WitnessOperatorDaemon::load(
        &path,
        config.independence.logical_id.clone(),
        config.independence.key_custody.clone(),
        config.independence.failure_domain.clone(),
        config.storage_dir.clone(),
    )?;
    let service = WitnessOperatorService::new(daemon);
    let listener = TlsServiceListener::bind(config.tls.listener_config(), service)?;
    eprintln!(
        "witness_operator {} listening on {} (mTLS loopback only)",
        config.independence.logical_id,
        listener.local_addr()?
    );
    listener.serve_until(&CancellationToken::new())?;
    Ok(())
}
