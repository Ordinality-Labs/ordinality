//! CLI entrypoint for the external Ordinality self-serve licensing portal.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use ordinality_license_portal::billing::StripeCompatibleProcessor;
use ordinality_license_portal::server::LicensePortalServer;
use ordinality_license_portal::signing_enclave::{
    IsolatedSigningService, LocalKeyEnclave, PilotRateLimitPolicy,
};
use pqvcs_kernel::crypto::{KeyPair, Profile, SecretKey};

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut bind: SocketAddr = "127.0.0.1:8090"
        .parse()
        .map_err(|err| format!("parse default bind: {err}"))?;
    let mut issuer_key_path: Option<PathBuf> = None;
    let mut ephemeral_dev_key = false;
    let mut webhook_secret = std::env::var("ORDINALITY_WEBHOOK_SECRET")
        .unwrap_or_else(|_| "dev-webhook-secret-change-me".to_owned());

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "ordinality-license-portal --bind <ADDR> (--issuer-key <FILE> | --ephemeral-dev-key) [--webhook-secret <SECRET>]"
                );
                return Ok(());
            }
            "--bind" => {
                i += 1;
                let raw = args.get(i).ok_or("--bind requires a value")?;
                bind = raw
                    .parse()
                    .map_err(|err| format!("invalid --bind `{raw}`: {err}"))?;
            }
            "--issuer-key" => {
                i += 1;
                issuer_key_path = Some(PathBuf::from(
                    args.get(i).ok_or("--issuer-key requires a value")?,
                ));
            }
            "--ephemeral-dev-key" => ephemeral_dev_key = true,
            "--webhook-secret" => {
                i += 1;
                webhook_secret = args
                    .get(i)
                    .ok_or("--webhook-secret requires a value")?
                    .clone();
            }
            other => return Err(format!("unknown flag `{other}`")),
        }
        i += 1;
    }

    let issuer = match (issuer_key_path, ephemeral_dev_key) {
        (Some(path), false) => {
            let text = std::fs::read_to_string(&path)
                .map_err(|err| format!("read issuer key {}: {err}", path.display()))?;
            let (_sec, kp) = SecretKey::from_text_with_key_pair(&text)
                .map_err(|err| format!("parse ML-DSA-87 issuer key: {err}"))?;
            kp
        }
        (None, true) => {
            let (kp, _) = KeyPair::generate_exportable(Profile::Strict)
                .map_err(|err| format!("generate ephemeral ML-DSA-87 dev key: {err}"))?;
            kp
        }
        _ => {
            return Err("specify exactly one of --issuer-key <FILE> or --ephemeral-dev-key".into());
        }
    };

    let enclave = LocalKeyEnclave::new(issuer).map_err(|err| err.to_string())?;
    let signer = Arc::new(IsolatedSigningService::new(
        enclave,
        PilotRateLimitPolicy::default(),
    ));
    let payments = Arc::new(StripeCompatibleProcessor::new(
        webhook_secret.into_bytes(),
        format!("http://{bind}"),
    ));
    let server = LicensePortalServer::bind(bind, signer, payments)?;
    let addr = server.local_addr()?;
    eprintln!("ordinality-license-portal listening on http://{addr}");
    server.serve_loop(&AtomicBool::new(false));
    Ok(())
}
