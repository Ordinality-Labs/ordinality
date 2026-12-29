//! Small development service listener for the M7 transport boundary.
//!
//! The listener is deliberately explicit about its echo handler. It is a
//! transport qualification harness, not a production adapter or trust root.

use pqvcs_hosted_net::tls::TlsServiceListener;
use pqvcs_hosted_net::{
    CancellationToken, HostedRequest, HostedResponse, PeerCredential, ServiceConfig,
    ServiceListener, TransportError,
};
use pqvcs_hosted_service::daemon_backup::{
    BackupCustodyDaemon, BackupCustodyService, BACKUP_DAEMON_KIND,
};
use pqvcs_hosted_service::daemon_config::{
    load_text_config, read_private_bounded, resolve_config_path, spawn_daemon_license_watcher,
    DaemonConfig, DaemonError, DaemonLicenseWatcherHandle, LicensedDaemonService,
    SharedDaemonLicense, DEFAULT_DAEMON_LICENSE_POLL_INTERVAL,
};
use pqvcs_hosted_service::daemon_telemetry::{
    TelemetryDaemon, TelemetryService, TELEMETRY_DAEMON_KIND,
};
use pqvcs_hosted_service::daemon_witness::{
    WitnessOperatorDaemon, WitnessOperatorService, WITNESS_DAEMON_KIND,
};
#[cfg(feature = "postgres")]
use pqvcs_hosted_service::ControlPlaneService;
#[cfg(feature = "postgres")]
use pqvcs_hosted_store::{PgHostedStore, StoreConfig};
#[cfg(feature = "postgres")]
use pqvcs_wire::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("daemon") {
        if let Err(error) = run_daemon(&args[1..]) {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(error) = run(args) {
        eprintln!("{}: {error}", error.code());
        std::process::exit(1);
    }
}

fn run_daemon(args: &[String]) -> Result<(), DaemonError> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return Err(DaemonError::new(
            "ERR_M8_DAEMON_ARGS",
            "usage: pqvcs-hosted-service daemon <backup-custody|telemetry-server|witness-operator> --config <file>",
        ));
    };
    if subcommand == "--help" {
        println!(
            "pqvcs-hosted-service daemon <backup-custody|telemetry-server|witness-operator> --config <pqvcs/m8-daemon-config/v1 file>"
        );
        std::process::exit(0);
    }
    let rest = &args[1..];
    match subcommand {
        "backup-custody" => run_backup_custody(rest),
        "telemetry-server" => run_telemetry_server(rest),
        "witness-operator" => run_witness_operator(rest),
        _ => Err(DaemonError::new(
            "ERR_M8_DAEMON_ARGS",
            "usage: pqvcs-hosted-service daemon <backup-custody|telemetry-server|witness-operator> --config <file>",
        )),
    }
}

fn daemon_config_path(subcommand: &str, args: &[String]) -> Result<PathBuf, DaemonError> {
    if args.len() == 1 && args[0] == "--help" {
        println!(
            "pqvcs-hosted-service daemon {subcommand} --config <pqvcs/m8-daemon-config/v1 file>"
        );
        std::process::exit(0);
    }
    if args.len() != 2 || args[0] != "--config" {
        return Err(DaemonError::new(
            "ERR_M8_DAEMON_ARGS",
            format!("usage: pqvcs-hosted-service daemon {subcommand} --config <file>"),
        ));
    }
    Ok(PathBuf::from(&args[1]))
}

fn start_daemon_license_reloader(
    config: &DaemonConfig,
) -> Result<
    (
        Option<SharedDaemonLicense>,
        Option<DaemonLicenseWatcherHandle>,
    ),
    DaemonError,
> {
    let (Some(initial), Some(spec)) = (config.license.clone(), config.license_spec.clone()) else {
        return Ok((None, None));
    };
    let shared = SharedDaemonLicense::new(config.daemon.clone(), initial, spec.check_time_ms);
    let watcher =
        spawn_daemon_license_watcher(spec, shared.clone(), DEFAULT_DAEMON_LICENSE_POLL_INTERVAL)
            .map_err(|err| {
                DaemonError::new(
                    "ERR_M8_DAEMON_RUNTIME",
                    format!("failed to spawn daemon license watcher: {err}"),
                )
            })?;
    Ok((Some(shared), Some(watcher)))
}

fn log_daemon_startup(daemon_name: &str, config: &DaemonConfig, addr: SocketAddr) {
    if config.deployment_mode.is_local_evaluation() {
        eprintln!(
            "WARNING: {daemon_name} {} listening on {} in NON-PRODUCTION LOCAL EVALUATION MODE \
             (deployment_mode={}) — NOT for production use",
            config.independence.logical_id, addr, config.deployment_mode
        );
    } else {
        eprintln!(
            "{daemon_name} {} listening on {} (deployment_mode={})",
            config.independence.logical_id, addr, config.deployment_mode
        );
    }
}

fn run_backup_custody(args: &[String]) -> Result<(), DaemonError> {
    let path = daemon_config_path("backup-custody", args)?;
    let config = DaemonConfig::load(&path, BACKUP_DAEMON_KIND)?;
    let (shared_license, _license_watcher) = start_daemon_license_reloader(&config)?;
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
    let service = LicensedDaemonService::new(
        BackupCustodyService::new(daemon),
        BACKUP_DAEMON_KIND,
        shared_license,
    );
    let listener = TlsServiceListener::bind(config.tls.listener_config(), service)?;
    log_daemon_startup("backup_custody", &config, listener.local_addr()?);
    listener.serve_until(&CancellationToken::new())?;
    Ok(())
}

fn run_telemetry_server(args: &[String]) -> Result<(), DaemonError> {
    let path = daemon_config_path("telemetry-server", args)?;
    let config = DaemonConfig::load(&path, TELEMETRY_DAEMON_KIND)?;
    let (shared_license, _license_watcher) = start_daemon_license_reloader(&config)?;
    let daemon = TelemetryDaemon::new(config.storage_dir.clone()).map_err(DaemonError::from)?;
    let service = LicensedDaemonService::new(
        TelemetryService::new(daemon),
        TELEMETRY_DAEMON_KIND,
        shared_license,
    );
    let listener = TlsServiceListener::bind(config.tls.listener_config(), service)?;
    log_daemon_startup("telemetry_server", &config, listener.local_addr()?);
    listener.serve_until(&CancellationToken::new())?;
    Ok(())
}

fn run_witness_operator(args: &[String]) -> Result<(), DaemonError> {
    let path = daemon_config_path("witness-operator", args)?;
    let config = DaemonConfig::load(&path, WITNESS_DAEMON_KIND)?;
    let (shared_license, _license_watcher) = start_daemon_license_reloader(&config)?;
    let daemon = WitnessOperatorDaemon::load(
        &path,
        config.independence.logical_id.clone(),
        config.independence.key_custody.clone(),
        config.independence.failure_domain.clone(),
        config.storage_dir.clone(),
    )?;
    let service = LicensedDaemonService::new(
        WitnessOperatorService::new(daemon),
        WITNESS_DAEMON_KIND,
        shared_license,
    );
    let listener = TlsServiceListener::bind(config.tls.listener_config(), service)?;
    log_daemon_startup("witness_operator", &config, listener.local_addr()?);
    listener.serve_until(&CancellationToken::new())?;
    Ok(())
}

fn run(args: Vec<String>) -> Result<(), TransportError> {
    let bind = parse_value(&args, "--bind")?
        .unwrap_or_else(|| "127.0.0.1:0".to_owned())
        .parse::<SocketAddr>()
        .map_err(|_| TransportError::Rejected("invalid --bind".into()))?;
    let identity = parse_value(&args, "--identity")?.unwrap_or_else(|| "service".to_owned());
    let peers = parse_peers(&args)?;
    let config = ServiceConfig {
        bind,
        challenge_lifetime: Duration::from_secs(30),
        service_identity: identity,
        peers,
    };
    if has_flag(&args, "--control-plane") {
        #[cfg(feature = "postgres")]
        {
            let connection = parse_value(&args, "--postgres")?.ok_or_else(|| {
                TransportError::Rejected("--control-plane requires --postgres".into())
            })?;
            let scope = parse_scope(&args)?;
            let store_config = StoreConfig::new(connection)
                .map_err(|_| TransportError::Rejected("invalid --postgres configuration".into()))?;
            let store = PgHostedStore::new(store_config, scope).map_err(|error| {
                TransportError::Rejected(format!("cannot open hosted store: {error}"))
            })?;
            if has_flag(&args, "--install-schema") {
                store.install_schema().map_err(|error| {
                    TransportError::Rejected(format!("cannot install hosted schema: {error}"))
                })?;
            }
            let service = ControlPlaneService::open(store)?;
            let listener = ServiceListener::bind(config, service)?;
            eprintln!(
                "pqvcs-hosted-service control plane listening on {}",
                listener.local_addr()?
            );
            return listener.serve_until(&CancellationToken::new());
        }
        #[cfg(not(feature = "postgres"))]
        {
            let _ = config;
            return Err(TransportError::Rejected(
                "--control-plane requires building pqvcs-hosted-service with `--features postgres`"
                    .into(),
            ));
        }
    }
    if !has_flag(&args, "--echo") {
        return Err(TransportError::Rejected(
            "the transport qualification listener requires explicit --echo or --control-plane"
                .into(),
        ));
    }
    let listener = ServiceListener::bind(config, |_role, request: HostedRequest| {
        HostedResponse::accepted(request.request_id, request.payload)
    })?;
    eprintln!(
        "pqvcs-hosted-service listening on {}",
        listener.local_addr()?
    );
    listener.serve_until(&CancellationToken::new())
}

#[cfg(feature = "postgres")]
fn parse_scope(args: &[String]) -> Result<HostedScope, TransportError> {
    let team = hex16(&required(args, "--scope-team")?)?;
    let repository = hex16(&required(args, "--scope-repository")?)?;
    let journal = hex16(&required(args, "--scope-journal")?)?;
    let target_log = hex16(&required(args, "--scope-target-log")?)?;
    let target = required(args, "--scope-target")?.into_bytes();
    let format = required(args, "--repository-format")?
        .parse::<u64>()
        .map_err(|_| TransportError::Rejected("invalid --repository-format".into()))?;
    let identity = HostedRepositoryIdentity::new(
        repository,
        format,
        required(args, "--hash-algorithm")?.into_bytes(),
        required(args, "--signature-profile")?.into_bytes(),
    )
    .map_err(|error| TransportError::Rejected(error.to_string()))?;
    HostedScope::new(team, identity, journal, target_log, target)
        .map_err(|error| TransportError::Rejected(error.to_string()))
}

#[cfg(feature = "postgres")]
fn required(args: &[String], name: &str) -> Result<String, TransportError> {
    parse_value(args, name)?.ok_or_else(|| TransportError::Rejected(format!("missing {name}")))
}

#[cfg(feature = "postgres")]
fn hex16(text: &str) -> Result<[u8; 16], TransportError> {
    let mut out = [0u8; 16];
    hex::decode_to_slice(text, &mut out)
        .map_err(|_| TransportError::Rejected("expected 16 lowercase hex bytes".into()))?;
    Ok(out)
}

fn parse_peers(args: &[String]) -> Result<Vec<PeerCredential>, TransportError> {
    let mut peers = Vec::new();
    for (index, arg) in args.iter().enumerate() {
        if arg != "--peer" {
            continue;
        }
        let values = args.get(index + 1..index + 4).ok_or_else(|| {
            TransportError::Rejected("--peer needs identity role secret-file".into())
        })?;
        if values.iter().any(|value| value.starts_with("--")) {
            return Err(TransportError::Rejected(
                "--peer needs identity role secret-file".into(),
            ));
        }
        let secret = std::fs::read(Path::new(&values[2])).map_err(|error| {
            TransportError::Io(format!("cannot read peer secret file: {error}"))
        })?;
        let credential = match values[1].as_str() {
            "client" => PeerCredential::client(values[0].clone(), secret),
            "operator" => PeerCredential::operator(values[0].clone(), secret),
            _ => {
                return Err(TransportError::Rejected(
                    "--peer role must be client or operator".into(),
                ));
            }
        };
        peers.push(credential);
    }
    if peers.is_empty() {
        return Err(TransportError::Rejected(
            "at least one --peer identity role secret-file is required".into(),
        ));
    }
    Ok(peers)
}

fn parse_value(args: &[String], name: &str) -> Result<Option<String>, TransportError> {
    let Some(index) = args.iter().position(|arg| arg == name) else {
        return Ok(None);
    };
    args.get(index.saturating_add(1))
        .cloned()
        .ok_or_else(|| TransportError::Rejected(format!("missing value for {name}")))
        .map(Some)
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|arg| arg == name)
}
