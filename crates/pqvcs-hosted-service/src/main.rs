//! Small development service listener for the M7 transport boundary.
//!
//! The listener is deliberately explicit about its echo handler. It is a
//! transport qualification harness, not a production adapter or trust root.

use pqvcs_hosted_net::{
    CancellationToken, HostedRequest, HostedResponse, PeerCredential, ServiceConfig,
    ServiceListener, TransportError,
};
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
    if !has_flag(&args, "--echo") {
        return Err(TransportError::Rejected(
            "the transport qualification listener requires explicit --echo".into(),
        ));
    }
    let peers = parse_peers(&args)?;
    let config = ServiceConfig {
        bind,
        challenge_lifetime: Duration::from_secs(30),
        service_identity: identity,
        peers,
    };
    let listener = ServiceListener::bind(config, |_role, request: HostedRequest| {
        HostedResponse::accepted(request.request_id, request.payload)
    })?;
    eprintln!(
        "pqvcs-hosted-service listening on {}",
        listener.local_addr()?
    );
    listener.serve_until(&CancellationToken::new())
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
