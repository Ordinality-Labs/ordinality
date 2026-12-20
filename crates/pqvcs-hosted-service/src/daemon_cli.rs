//! Shared CLI argument parsing and mTLS listener bootstrap for M8 hosted
//! daemon binaries.

use std::path::{Path, PathBuf};

use pqvcs_hosted_net::tls::TlsServiceListener;
use pqvcs_hosted_net::{CancellationToken, ServiceHandler};

use crate::daemon_config::{DaemonConfig, DaemonError};

/// Parsed daemon CLI action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    /// Print the help text and exit with status 0.
    Help(String),
    /// Load configuration from the given path and serve requests.
    Run(PathBuf),
}

/// Parses `--help` or `--config <file>` CLI arguments for a daemon binary.
pub fn parse_args(binary_name: &str, args: &[String]) -> Result<CliAction, DaemonError> {
    if args.len() == 1 && args[0] == "--help" {
        return Ok(CliAction::Help(format!(
            "{binary_name} --config <pqvcs/m8-daemon-config/v1 file>"
        )));
    }
    if args.len() != 2 || args[0] != "--config" {
        return Err(DaemonError::new(
            "ERR_M8_DAEMON_ARGS",
            format!("usage: {binary_name} --config <file>"),
        ));
    }
    Ok(CliAction::Run(PathBuf::from(&args[1])))
}

/// Runs a daemon binary with explicit CLI arguments (excluding `argv[0]`).
pub fn run_daemon_with_args<S, F>(
    binary_name: &str,
    daemon_kind: &str,
    args: &[String],
    build_service: F,
) -> Result<(), DaemonError>
where
    S: ServiceHandler + 'static,
    F: FnOnce(&Path, &DaemonConfig) -> Result<S, DaemonError>,
{
    let path = match parse_args(binary_name, args)? {
        CliAction::Help(help) => {
            println!("{help}");
            return Ok(());
        }
        CliAction::Run(path) => path,
    };
    let config = DaemonConfig::load(&path, daemon_kind)?;
    let service = build_service(&path, &config)?;
    let listener = TlsServiceListener::bind(config.tls.listener_config(), service)?;
    eprintln!(
        "{binary_name} {} listening on {} (mTLS loopback only)",
        config.independence.logical_id,
        listener.local_addr()?
    );
    listener.serve_until(&CancellationToken::new())?;
    Ok(())
}

/// Entrypoint helper for standalone M8 hosted daemon binaries.
pub fn run_daemon_main<S, F>(binary_name: &str, daemon_kind: &str, build_service: F)
where
    S: ServiceHandler + 'static,
    F: FnOnce(&Path, &DaemonConfig) -> Result<S, DaemonError>,
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(error) = run_daemon_with_args(binary_name, daemon_kind, &args, build_service) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_supports_help_for_each_daemon_binary() {
        for binary in ["backup_custody", "telemetry_server", "witness_operator"] {
            let action = parse_args(binary, &["--help".to_owned()]).unwrap();
            assert_eq!(
                action,
                CliAction::Help(format!(
                    "{binary} --config <pqvcs/m8-daemon-config/v1 file>"
                ))
            );
        }
    }

    #[test]
    fn parse_args_accepts_config_path() {
        let action = parse_args(
            "backup_custody",
            &["--config".to_owned(), "/tmp/daemon.conf".to_owned()],
        )
        .unwrap();
        assert_eq!(action, CliAction::Run(PathBuf::from("/tmp/daemon.conf")));
    }

    #[test]
    fn parse_args_rejects_invalid_invocations_with_usage_error() {
        let invalid_cases: &[&[&str]] = &[
            &[],
            &["--config"],
            &["--unknown", "/tmp/daemon.conf"],
            &["--help", "--config"],
            &["--config", "/tmp/a.conf", "--extra"],
        ];
        for case in invalid_cases {
            let args: Vec<String> = case.iter().map(|s| (*s).to_owned()).collect();
            let err = parse_args("witness_operator", &args).unwrap_err();
            assert_eq!(err.code(), "ERR_M8_DAEMON_ARGS");
            assert_eq!(err.detail, "usage: witness_operator --config <file>");
        }
    }
}
