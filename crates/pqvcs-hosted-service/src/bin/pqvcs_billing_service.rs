//! Standalone isolated billing and ML-DSA-87 license-signing daemon.
//!
//! Runs strictly outside the `ordinality.dev` Cloudflare Worker and outside
//! customer self-hosted appliances. Loads the ML-DSA-87 vendor root signing
//! key from a mounted secret file (`PQVCS_LICENSE_SIGNING_KEY_FILE`, local software key file).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use pqvcs_hosted_service::billing::{
    BillingConfig, BillingHttpServer, BillingService, GcsStoreConfig, HttpPortalEmailSender,
    HttpStripeClient, PortalEmailSender, UnconfiguredPortalEmailSender,
};
use pqvcs_kernel::crypto::SecretKey;

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn required_env(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| format!("required environment variable `{name}` is not set"))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "pqvcs-billing-service\n\n\
             Isolated Stripe billing webhook and ML-DSA-87 offline license-signing service.\n\n\
             Environment variables:\n\
               PQVCS_BILLING_BIND               Bind address (default: 0.0.0.0:$PORT or 127.0.0.1:8088)\n\
               PQVCS_LICENSE_SIGNING_KEY_FILE   Path to mounted ML-DSA-87 secret key file (local software key)\n\
               PQVCS_BILLING_STATE_FILE         Optional path to atomic JSON billing state file\n\
               PQVCS_BILLING_GCS_BUCKET         Optional GCS bucket for durable multi-instance state\n\
               PQVCS_BILLING_GCS_OBJECT         Optional GCS state object name (default: billing-state.json)\n\
               STRIPE_SECRET_KEY                Stripe API secret key\n\
               STRIPE_WEBHOOK_SECRET            Stripe webhook HMAC signing secret\n\
               STRIPE_TEAM_PRICE_ID             Stripe annual Team per-seat Price ID\n\
               STRIPE_CA_CERT_FILE              Optional PEM CA bundle override for Stripe TLS\n\
               PQVCS_PORTAL_TOKEN_SECRET        HMAC secret for customer portal bearer tokens\n\
               PQVCS_PORTAL_EMAIL_API_URL       Optional HTTPS JSON email API URL for portal challenges\n\
               PQVCS_PORTAL_EMAIL_API_KEY       Bearer API key for PQVCS_PORTAL_EMAIL_API_URL\n\
               PQVCS_PORTAL_EMAIL_FROM          Sender address (default: billing@ordinality.dev)\n\
               PQVCS_BILLING_ALLOWED_ORIGIN     CORS origin (default: https://ordinality.dev)"
        );
        return Ok(());
    }

    let default_bind = std::env::var("PORT")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .map(|p| format!("0.0.0.0:{}", p.trim()))
        .unwrap_or_else(|| "127.0.0.1:8088".to_owned());
    let bind: SocketAddr = std::env::var("PQVCS_BILLING_BIND")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or(default_bind)
        .parse()
        .map_err(|_| "invalid PQVCS_BILLING_BIND socket address".to_owned())?;
    let key_file = PathBuf::from(required_env("PQVCS_LICENSE_SIGNING_KEY_FILE")?);
    let key_text = std::fs::read_to_string(&key_file)
        .map_err(|err| format!("read signing key {}: {err}", key_file.display()))?;
    let (_secret, issuer_key) = SecretKey::from_text_with_key_pair(&key_text)
        .map_err(|err| format!("parse ML-DSA-87 signing key: {err}"))?;

    let stripe_api_key = required_env("STRIPE_SECRET_KEY")?;
    let webhook_secret = required_env("STRIPE_WEBHOOK_SECRET")?;
    let team_price_id = required_env("STRIPE_TEAM_PRICE_ID")?;
    let portal_secret = required_env("PQVCS_PORTAL_TOKEN_SECRET")?;
    let allowed_origin = std::env::var("PQVCS_BILLING_ALLOWED_ORIGIN")
        .unwrap_or_else(|_| "https://ordinality.dev".to_owned());

    let mut cfg = BillingConfig::new(webhook_secret, team_price_id, portal_secret);
    cfg.public_site_origin = allowed_origin.clone();
    if let Ok(bucket) = std::env::var("PQVCS_BILLING_GCS_BUCKET")
        && !bucket.trim().is_empty()
    {
        let mut gcs = GcsStoreConfig::new(bucket.trim());
        if let Ok(obj) = std::env::var("PQVCS_BILLING_GCS_OBJECT")
            && !obj.trim().is_empty()
        {
            gcs.object = obj.trim().to_owned();
        }
        cfg.gcs_store = Some(gcs);
    } else if let Ok(path) = std::env::var("PQVCS_BILLING_STATE_FILE")
        && !path.trim().is_empty()
    {
        cfg.state_file = Some(PathBuf::from(path));
    }

    let mut stripe = HttpStripeClient::new(stripe_api_key);
    if let Ok(ca_path) = std::env::var("STRIPE_CA_CERT_FILE")
        && !ca_path.trim().is_empty()
    {
        let pem = std::fs::read(&ca_path)
            .map_err(|err| format!("read STRIPE_CA_CERT_FILE {ca_path}: {err}"))?;
        stripe = stripe.with_ca_cert_pem(pem);
    }

    let email_sender: Arc<dyn PortalEmailSender> = match std::env::var("PQVCS_PORTAL_EMAIL_API_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        Some(api_url) => {
            let api_key = required_env("PQVCS_PORTAL_EMAIL_API_KEY")?;
            let from_email = std::env::var("PQVCS_PORTAL_EMAIL_FROM")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "billing@ordinality.dev".to_owned());
            Arc::new(
                HttpPortalEmailSender::from_https_url(&api_url, api_key, from_email)
                    .map_err(|err| err.to_string())?,
            )
        }
        None => Arc::new(UnconfiguredPortalEmailSender),
    };

    let service = BillingService::with_email_sender(cfg, issuer_key, stripe, email_sender)
        .map_err(|err| err.to_string())?;
    let server = BillingHttpServer::bind(bind, service, allowed_origin)?;
    eprintln!("pqvcs-billing-service listening on {bind}");
    server.serve_forever()
}
