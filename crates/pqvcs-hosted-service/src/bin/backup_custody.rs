//! Standalone loopback-mTLS backup-custody daemon for the M8 synthetic/local
//! production-style topology.

#![cfg_attr(not(test), deny(clippy::wildcard_imports))]
use std::path::PathBuf;

use pqvcs_hosted_net::tls::TlsServiceListener;
use pqvcs_hosted_net::CancellationToken;
use pqvcs_hosted_service::daemon_backup::{
    BackupCustodyDaemon, BackupCustodyService, BACKUP_DAEMON_KIND,
};
use pqvcs_hosted_service::daemon_config::{
    load_text_config, read_private_bounded, resolve_config_path, DaemonConfig, DaemonError,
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
        println!("backup_custody --config <pqvcs/m8-daemon-config/v1 file>");
        std::process::exit(0);
    }
    if args.len() != 2 || args[0] != "--config" {
        return Err(DaemonError::new(
            "ERR_M8_DAEMON_ARGS",
            "usage: backup_custody --config <file>",
        ));
    }
    Ok(PathBuf::from(&args[1]))
}

fn run() -> Result<(), DaemonError> {
    let path = config_path()?;
    let config = DaemonConfig::load(&path, BACKUP_DAEMON_KIND)?;
    let (text, root) = load_text_config(&path)?;
    let receipt_text = text.one("backup.receipt_secret_file").map_err(|_| {
        DaemonError::new(
            "ERR_M8_BACKUP_CONFIG",
            "backup.receipt_secret_file is required",
        )
    })?;
    let receipt_path = resolve_config_path(&root, receipt_text)?;
    let receipt_secret = read_private_bounded(&receipt_path, 256)?;
    let daemon = BackupCustodyDaemon::new(config.storage_dir.clone(), &receipt_secret)
        .map_err(DaemonError::from)?;
    let service = BackupCustodyService::new(daemon);
    let listener = TlsServiceListener::bind(config.tls.listener_config(), service)?;
    eprintln!(
        "backup_custody {} listening on {} (mTLS loopback only)",
        config.independence.logical_id,
        listener.local_addr()?
    );
    listener.serve_until(&CancellationToken::new())?;
    Ok(())
}
