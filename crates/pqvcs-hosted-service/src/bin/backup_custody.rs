//! Standalone loopback-mTLS backup-custody daemon for the M8 synthetic/local
//! production-style topology.

use pqvcs_hosted_service::daemon_backup::{
    BackupCustodyDaemon, BackupCustodyService, BACKUP_DAEMON_KIND,
};
use pqvcs_hosted_service::daemon_cli::run_daemon_main;
use pqvcs_hosted_service::daemon_config::{
    load_text_config, read_private_bounded, resolve_config_path, DaemonError,
};

fn main() {
    run_daemon_main("backup_custody", BACKUP_DAEMON_KIND, |path, config| {
        let (text, root) = load_text_config(path)?;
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
        Ok(BackupCustodyService::new(daemon))
    });
}
