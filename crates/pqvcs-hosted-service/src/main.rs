//! Small development service listener for the M7 transport boundary.
//!
//! The listener is deliberately explicit about its echo handler. It is a
//! transport qualification harness, not a production adapter or trust root.

use pqvcs_hosted_net::{
    CancellationToken, HostedRequest, HostedResponse, PeerCredential, ServiceConfig,
    ServiceListener, TransportError,
};
#[cfg(feature = "postgres")]
use pqvcs_hosted_service::ControlPlaneService;
#[cfg(feature = "postgres")]
use pqvcs_hosted_store::{PgHostedStore, StoreConfig};
#[cfg(feature = "postgres")]
use pqvcs_wire::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

fn main() {
    if let Err(error) = run(std::env::args().skip(1).collect()) {
        eprintln!("{}: {error}", error.code());
        std::process::exit(1);
    }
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
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TransportError::Rejected(
            "expected 16 lowercase hex bytes".into(),
        ));
    }
    let mut out = [0u8; 16];
    for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
        out[index] = (hi << 4) | lo;
    }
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
