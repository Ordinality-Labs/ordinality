//! Self-hosted single-tenant Ordinality appliance bootstrap and operations CLI.
//!
//! Subcommands:
//! - `bootstrap`: Provision TLS certificates, peer credentials, PQ keys,
//!   signed admission inputs, daemon configs, enrollment bundle, and PostgreSQL schema.
//! - `policy-publish`: Sign and publish a `HostedPolicyRelease` over mTLS.
//! - `witness-record`: Submit a witness challenge to `witness_operator` over mTLS.
//! - `export`: Export archived `.ocp` proofs and audit manifest for offline use.
//! - `license-status` / `license-install`: Inspect or hot-reload offline ML-DSA-87 licenses.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_oidc, export_audit_jsonl, export_evidence, publish_policy,
    record_witness, register_repository, remote_configure_oidc, remote_export_audit,
    remote_register_repository, remote_revoke_user, revoke_user_credential,
    run_license_install_cli, run_saml_configure_cli, AdminAuthConfig, BootstrapOptions,
    BootstrapOutput, JwkKey, OidcConfig, OidcExchangeServer, OidcGroupBinding, RegisterRepoOptions,
    RemoteAdminClientConfig, SiemPayloadFormat, SiemPushConfig,
};
use pqvcs_hosted_service::license::{
    current_time_ms, inspect_license_file_with_usage, DeploymentMode,
};

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn print_usage() {
    println!(
        "pqvcs-appliance <subcommand> [options]\n\n\
Subcommands:\n\
  bootstrap        Provision single-tenant appliance config, TLS/PQ keys, enrollment bundle, and PostgreSQL schema\n\
  repo-add         Register an additional repository under an existing single-tenant appliance\n\
  oidc-configure   Configure OIDC JWT verification (JWKs) and group-to-HostedGrant RBAC mappings\n\
  saml-configure   Configure native SAML 2.0 Service Provider (IdP certs, ACS URL, group RBAC mappings)\n\
  oidc-serve       Run the TLS 1.3 HTTPS OIDC/SAML/Admin/SCIM endpoint for `ord hosted login`\n\
  user-revoke      Revoke a user's per-user mTLS credentials by OIDC subject, identity, or leaf digest\n\
  audit-export     Export the tamper-evident SIEM JSONL audit log\n\
  policy-publish   Sign and publish a HostedPolicyRelease to the appliance over mTLS\n\
  witness-record   Submit a witness challenge to a witness_operator daemon over mTLS\n\
  export           Export archived .ocp proofs and audit manifest for offline verification\n\
  license-status   Inspect offline ML-DSA-87 license status, expiry, entitlements, and renewal instructions\n\
  license-install  Validate and install/hot-reload an offline ML-DSA-87 license locally or remotely"
    );
}

fn parse_fixed_hex<const N: usize>(value: &str, flag: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(value).map_err(|_| format!("{flag} must be valid hex"))?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("{flag} must be {N} bytes (got {len})"))
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h" | "help") {
        print_usage();
        return Ok(());
    }
    match args[0].as_str() {
        "bootstrap" => run_bootstrap(&args[1..]),
        "repo-add" => run_repo_add(&args[1..]),
        "oidc-configure" => run_oidc_configure(&args[1..]),
        "saml-configure" => run_saml_configure_cli(&args[1..]),
        "oidc-serve" => run_oidc_serve(&args[1..]),
        "user-revoke" => run_user_revoke(&args[1..]),
        "audit-export" => run_audit_export(&args[1..]),
        "policy-publish" => run_policy_publish(&args[1..]),
        "witness-record" => run_witness_record(&args[1..]),
        "export" => run_export(&args[1..]),
        "license-status" => run_license_status(&args[1..]),
        "license-install" => run_license_install_cli(&args[1..]),
        other => Err(format!("unknown subcommand `{other}` (use --help)")),
    }
}

fn run_bootstrap(args: &[String]) -> Result<(), String> {
    let mut opts = BootstrapOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "pqvcs-appliance bootstrap --output-dir <DIR> [--postgres-url <URL>] [--skip-db]\n\
                     [--license-file <FILE>] [--license-issuer-key <PUBKEY_FILE>] [--local-evaluation-pilot]\n\
                     [--deployment-mode <self-hosted-single-tenant|self-hosted-local-evaluation>]\n\
                     [--service-bind <ADDR>] [--service-endpoint <HOST:PORT>] [--service-identity <DNS>]\n\
                     [--witness1-bind <ADDR>] [--witness2-bind <ADDR>] [--backup-bind <ADDR>] [--telemetry-bind <ADDR>]\n\
                     [--target <REF>] [--client-identity <DNS>] [--operator-identity <DNS>]"
                );
                return Ok(());
            }
            "--output-dir" => {
                opts.output_dir = PathBuf::from(next_arg(args, &mut i, "--output-dir")?)
            }
            "--postgres-url" => opts.postgres_url = Some(next_arg(args, &mut i, "--postgres-url")?),
            "--postgres-env" => {
                opts.postgres_connection_env = next_arg(args, &mut i, "--postgres-env")?
            }
            "--skip-db" => opts.skip_db = true,
            "--service-bind" => {
                let raw = next_arg(args, &mut i, "--service-bind")?;
                opts.service_bind = raw
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("invalid --service-bind `{raw}`"))?;
            }
            "--service-endpoint" => {
                opts.service_endpoint = next_arg(args, &mut i, "--service-endpoint")?;
            }
            "--service-identity" => {
                opts.service_identity = next_arg(args, &mut i, "--service-identity")?;
            }
            "--witness1-bind" => {
                let raw = next_arg(args, &mut i, "--witness1-bind")?;
                opts.witness1_bind = raw
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("invalid --witness1-bind `{raw}`"))?;
            }
            "--witness2-bind" => {
                let raw = next_arg(args, &mut i, "--witness2-bind")?;
                opts.witness2_bind = raw
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("invalid --witness2-bind `{raw}`"))?;
            }
            "--backup-bind" => {
                let raw = next_arg(args, &mut i, "--backup-bind")?;
                opts.backup_bind = raw
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("invalid --backup-bind `{raw}`"))?;
            }
            "--telemetry-bind" => {
                let raw = next_arg(args, &mut i, "--telemetry-bind")?;
                opts.telemetry_bind = raw
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("invalid --telemetry-bind `{raw}`"))?;
            }
            "--target" => opts.target = next_arg(args, &mut i, "--target")?,
            "--team-id" => {
                let raw = next_arg(args, &mut i, "--team-id")?;
                opts.team_id = Some(parse_fixed_hex::<16>(&raw, "--team-id")?);
            }
            "--repository-id" => {
                let raw = next_arg(args, &mut i, "--repository-id")?;
                opts.repository_id = Some(parse_fixed_hex::<16>(&raw, "--repository-id")?);
            }
            "--repository-hash" => {
                opts.repository_hash_algorithm = next_arg(args, &mut i, "--repository-hash")?;
            }
            "--repository-profile" => {
                opts.repository_signature_profile = next_arg(args, &mut i, "--repository-profile")?;
            }
            "--client-identity" => {
                opts.client_identity = next_arg(args, &mut i, "--client-identity")?
            }
            "--operator-identity" => {
                opts.operator_identity = next_arg(args, &mut i, "--operator-identity")?;
            }
            "--license-file" => {
                opts.license_file = Some(PathBuf::from(next_arg(args, &mut i, "--license-file")?));
            }
            "--license-issuer-key" => {
                opts.license_issuer_public_key = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--license-issuer-key",
                )?));
            }
            "--local-evaluation-pilot" => opts.local_evaluation_pilot = true,
            "--deployment-mode" => {
                let raw = next_arg(args, &mut i, "--deployment-mode")?;
                let parsed = DeploymentMode::parse(&raw).ok_or_else(|| {
                    format!(
                        "invalid --deployment-mode `{raw}` \
                         (expected `self-hosted-single-tenant` or `self-hosted-local-evaluation`)"
                    )
                })?;
                opts.deployment_mode = Some(parsed);
            }
            other => return Err(format!("unknown bootstrap flag `{other}`")),
        }
        i += 1;
    }

    let out: BootstrapOutput = bootstrap_appliance(&opts)?;
    if out.deployment_mode.is_local_evaluation() {
        eprintln!(
            "WARNING: NON-PRODUCTION LOCAL EVALUATION MODE ({}) — local self-signed pilot license accepted; NOT for production use.",
            out.deployment_mode
        );
    }
    println!("Appliance bootstrapped in {}", out.output_dir.display());
    println!("  deployment_mode:      {}", out.deployment_mode);
    println!("  service_config:       {}", out.service_config.display());
    println!(
        "  enrollment_bundle:    {}",
        out.enrollment_bundle.display()
    );
    println!(
        "  publisher_public_key: {}",
        out.publisher_public_key.display()
    );
    println!("  license_file:         {}", out.license_file.display());
    println!(
        "  license_issuer_key:   {}",
        out.license_issuer_public_key.display()
    );
    println!(
        "  client_credentials:   {}",
        out.client_credentials.display()
    );
    println!(
        "  operator_credentials: {}",
        out.operator_credentials.display()
    );
    println!("  preview_digest:       {}", out.preview_digest_hex);
    println!(
        "\nEnroll a client repository with:\n  ord hosted preview --from-bundle {}\n  ord hosted enroll --from-bundle {} --client-credentials {} --approve-digest {}",
        out.enrollment_bundle.display(),
        out.enrollment_bundle.display(),
        out.client_credentials.display(),
        out.preview_digest_hex,
    );
    Ok(())
}

fn run_policy_publish(args: &[String]) -> Result<(), String> {
    let mut bundle: Option<PathBuf> = None;
    let mut creds: Option<PathBuf> = None;
    let mut key: Option<PathBuf> = None;
    let mut policy_file: Option<PathBuf> = None;
    let mut epoch: u64 = 0;
    let mut version: u64 = 1;
    let mut endpoint: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => bundle = Some(PathBuf::from(next_arg(args, &mut i, "--bundle")?)),
            "--credentials" => {
                creds = Some(PathBuf::from(next_arg(args, &mut i, "--credentials")?))
            }
            "--publisher-key" => {
                key = Some(PathBuf::from(next_arg(args, &mut i, "--publisher-key")?))
            }
            "--policy-file" => {
                policy_file = Some(PathBuf::from(next_arg(args, &mut i, "--policy-file")?));
            }
            "--epoch" => {
                let raw = next_arg(args, &mut i, "--epoch")?;
                epoch = raw
                    .parse::<u64>()
                    .map_err(|_| "invalid --epoch".to_owned())?;
            }
            "--version" => {
                let raw = next_arg(args, &mut i, "--version")?;
                version = raw
                    .parse::<u64>()
                    .map_err(|_| "invalid --version".to_owned())?;
            }
            "--endpoint" => endpoint = Some(next_arg(args, &mut i, "--endpoint")?),
            other => return Err(format!("unknown policy-publish flag `{other}`")),
        }
        i += 1;
    }

    let bundle = bundle.ok_or("--bundle is required")?;
    let creds = creds.ok_or("--credentials is required")?;
    let key = key.ok_or("--publisher-key is required")?;
    let policy_file = policy_file.ok_or("--policy-file is required")?;
    let policy_bytes = std::fs::read(&policy_file)
        .map_err(|err| format!("read policy file {}: {err}", policy_file.display()))?;

    let digest = publish_policy(
        &bundle,
        &creds,
        &key,
        policy_bytes,
        epoch,
        version,
        endpoint.as_deref(),
    )?;
    println!(
        "Published policy epoch={epoch} version={version} digest={}",
        hex::encode(digest)
    );
    Ok(())
}

fn run_witness_record(args: &[String]) -> Result<(), String> {
    let mut bundle: Option<PathBuf> = None;
    let mut creds: Option<PathBuf> = None;
    let mut endpoint: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut leaf_digest: Option<[u8; 48]> = None;
    let mut roster_digest: Option<[u8; 48]> = None;
    let mut epoch: u64 = 0;
    let mut note: String = "ordinality-appliance-checkpoint\n1\n".to_owned();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => bundle = Some(PathBuf::from(next_arg(args, &mut i, "--bundle")?)),
            "--credentials" => {
                creds = Some(PathBuf::from(next_arg(args, &mut i, "--credentials")?))
            }
            "--endpoint" => endpoint = Some(next_arg(args, &mut i, "--endpoint")?),
            "--identity" => identity = Some(next_arg(args, &mut i, "--identity")?),
            "--leaf-digest" => {
                let raw = next_arg(args, &mut i, "--leaf-digest")?;
                leaf_digest = Some(parse_fixed_hex::<48>(&raw, "--leaf-digest")?);
            }
            "--roster-digest" => {
                let raw = next_arg(args, &mut i, "--roster-digest")?;
                roster_digest = Some(parse_fixed_hex::<48>(&raw, "--roster-digest")?);
            }
            "--epoch" => {
                let raw = next_arg(args, &mut i, "--epoch")?;
                epoch = raw
                    .parse::<u64>()
                    .map_err(|_| "invalid --epoch".to_owned())?;
            }
            "--note" => note = next_arg(args, &mut i, "--note")?,
            other => return Err(format!("unknown witness-record flag `{other}`")),
        }
        i += 1;
    }

    let component = record_witness(
        &bundle.ok_or("--bundle is required")?,
        &creds.ok_or("--credentials is required")?,
        &endpoint.ok_or("--endpoint is required")?,
        &identity.ok_or("--identity is required")?,
        leaf_digest.ok_or("--leaf-digest is required")?,
        roster_digest.ok_or("--roster-digest is required")?,
        epoch,
        note.into_bytes(),
    )?;
    println!(
        "Witness recorded: operator={} signatures={}",
        hex::encode(component.operator),
        component.signatures.len()
    );
    Ok(())
}

fn run_export(args: &[String]) -> Result<(), String> {
    let mut bundle: Option<PathBuf> = None;
    let mut creds: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut proof_ids: Vec<[u8; 48]> = Vec::new();
    let mut endpoint: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => bundle = Some(PathBuf::from(next_arg(args, &mut i, "--bundle")?)),
            "--credentials" => {
                creds = Some(PathBuf::from(next_arg(args, &mut i, "--credentials")?))
            }
            "--out-dir" => out_dir = Some(PathBuf::from(next_arg(args, &mut i, "--out-dir")?)),
            "--proof-id" => {
                let raw = next_arg(args, &mut i, "--proof-id")?;
                proof_ids.push(parse_fixed_hex::<48>(&raw, "--proof-id")?);
            }
            "--endpoint" => endpoint = Some(next_arg(args, &mut i, "--endpoint")?),
            other => return Err(format!("unknown export flag `{other}`")),
        }
        i += 1;
    }

    let summary = export_evidence(
        &bundle.ok_or("--bundle is required")?,
        &creds.ok_or("--credentials is required")?,
        &proof_ids,
        &out_dir.ok_or("--out-dir is required")?,
        endpoint.as_deref(),
    )?;
    println!(
        "Exported {} proof set(s) (revision={}, digest={}) to {}",
        summary.proof_set_count,
        summary.export_revision,
        summary.export_digest_hex,
        summary.out_dir.display()
    );
    Ok(())
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Default)]
struct RemoteFlags {
    admin_endpoint: Option<String>,
    credentials: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    admin_token: Option<String>,
    admin_token_env: Option<String>,
    server_name: Option<String>,
}

impl RemoteFlags {
    fn try_parse(&mut self, args: &[String], i: &mut usize) -> Result<bool, String> {
        match args[*i].as_str() {
            "--admin-endpoint" => {
                self.admin_endpoint = Some(next_arg(args, i, "--admin-endpoint")?);
                Ok(true)
            }
            "--credentials" => {
                self.credentials = Some(PathBuf::from(next_arg(args, i, "--credentials")?));
                Ok(true)
            }
            "--ca-cert" => {
                self.ca_cert = Some(PathBuf::from(next_arg(args, i, "--ca-cert")?));
                Ok(true)
            }
            "--admin-token" => {
                self.admin_token = Some(next_arg(args, i, "--admin-token")?);
                Ok(true)
            }
            "--admin-token-env" => {
                self.admin_token_env = Some(next_arg(args, i, "--admin-token-env")?);
                Ok(true)
            }
            "--server-name" => {
                self.server_name = Some(next_arg(args, i, "--server-name")?);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn into_client_config(self) -> Result<Option<RemoteAdminClientConfig>, String> {
        let Some(admin_endpoint) = self.admin_endpoint else {
            return Ok(None);
        };
        let admin_token = match (self.admin_token, self.admin_token_env) {
            (Some(_), Some(_)) => {
                return Err(
                    "specify either --admin-token or --admin-token-env, not both".to_owned(),
                );
            }
            (Some(tok), None) => Some(tok),
            (None, Some(env_name)) => Some(
                std::env::var(&env_name)
                    .map_err(|_| format!("environment variable `{env_name}` is not set"))?,
            ),
            (None, None) => std::env::var("PQVCS_ADMIN_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty()),
        };
        if self.credentials.is_none() && admin_token.is_none() {
            return Err(
                "remote admin calls require --credentials <FILE>, --admin-token, --admin-token-env, or PQVCS_ADMIN_TOKEN"
                    .to_owned(),
            );
        }
        Ok(Some(RemoteAdminClientConfig {
            admin_endpoint,
            ca_cert_file: self.ca_cert,
            operator_credentials_file: self.credentials,
            admin_token,
            server_name: self.server_name,
        }))
    }
}

fn run_repo_add(args: &[String]) -> Result<(), String> {
    let mut appliance_dir: Option<PathBuf> = None;
    let mut remote = RemoteFlags::default();
    let mut opts = RegisterRepoOptions {
        now_ms: current_unix_ms(),
        ..RegisterRepoOptions::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "pqvcs-appliance repo-add (--admin-endpoint <HTTPS_URL> [--credentials <FILE>] [--ca-cert <FILE>] [--admin-token-env <ENV>] | --appliance-dir <DIR>)\n\
                     [--repository-id <HEX>] [--target <REF>] [--repository-hash <ALG>] [--repository-profile <PROFILE>]"
                );
                return Ok(());
            }
            "--appliance-dir" => {
                appliance_dir = Some(PathBuf::from(next_arg(args, &mut i, "--appliance-dir")?))
            }
            "--repository-id" => {
                let raw = next_arg(args, &mut i, "--repository-id")?;
                opts.repository_id = Some(parse_fixed_hex::<16>(&raw, "--repository-id")?);
            }
            "--target" => opts.target = next_arg(args, &mut i, "--target")?,
            "--repository-hash" => {
                opts.repository_hash_algorithm = next_arg(args, &mut i, "--repository-hash")?;
            }
            "--repository-profile" => {
                opts.repository_signature_profile = next_arg(args, &mut i, "--repository-profile")?;
            }
            other => {
                if !remote.try_parse(args, &mut i)? {
                    return Err(format!("unknown repo-add flag `{other}`"));
                }
            }
        }
        i += 1;
    }
    let record = match (remote.into_client_config()?, appliance_dir) {
        (Some(_), Some(_)) => {
            return Err("specify either --admin-endpoint or --appliance-dir, not both".to_owned());
        }
        (Some(cfg), None) => remote_register_repository(&cfg, &opts)?,
        (None, Some(dir)) => register_repository(&dir, &opts)?,
        (None, None) => {
            return Err("either --admin-endpoint or --appliance-dir is required".to_owned())
        }
    };
    println!("Registered repository {}", record.repository_id_hex);
    println!("  enrollment_bundle: {}", record.enrollment_bundle_file);
    println!("  preview_digest:    {}", record.preview_digest_hex);
    println!("  scope_digest:      {}", record.scope_digest_hex);
    Ok(())
}

fn parse_group_binding_spec(spec: &str) -> Result<OidcGroupBinding, String> {
    let (group, rhs) = spec.split_once('=').ok_or_else(|| {
        format!("invalid --group-binding `{spec}`; expected GROUP=GRANT1,GRANT2[:REPO1,REPO2]")
    })?;
    let (grants_part, repos_part) = match rhs.split_once(':') {
        Some((g, r)) => (g, Some(r)),
        None => (rhs, None),
    };
    let grants: Vec<String> = grants_part
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let repository_ids: Vec<String> = repos_part
        .map(|r| {
            r.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(OidcGroupBinding {
        group: group.trim().to_owned(),
        grants,
        repository_ids,
    })
}

fn run_oidc_configure(args: &[String]) -> Result<(), String> {
    let mut appliance_dir: Option<PathBuf> = None;
    let mut remote = RemoteFlags::default();
    let mut issuer: Option<String> = None;
    let mut audience: Option<String> = None;
    let mut groups_claim = "groups".to_owned();
    let mut cert_ttl_secs: u64 = 3600;
    let mut jwks_file: Option<PathBuf> = None;
    let mut jwks_uri: Option<String> = None;
    let mut jwks_refresh_secs: u64 = pqvcs_hosted_service::appliance::DEFAULT_JWKS_REFRESH_SECS;
    let mut jwks_ca_cert_file: Option<String> = None;
    let mut group_bindings: Vec<OidcGroupBinding> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "pqvcs-appliance oidc-configure (--admin-endpoint <HTTPS_URL> [--credentials <FILE>] [--ca-cert <FILE>] | --appliance-dir <DIR>)\n\
                     --issuer <URL> --audience <AUD> (--jwks-file <JSON> | --jwks-uri <HTTPS_URL>) --group-binding <GROUP=GRANT1,GRANT2[:REPO1,REPO2]>...\n\
                     [--jwks-refresh-secs <SECS>] [--jwks-ca-cert <PATH>] [--groups-claim <CLAIM>] [--cert-ttl-secs <SECS>]"
                );
                return Ok(());
            }
            "--appliance-dir" => {
                appliance_dir = Some(PathBuf::from(next_arg(args, &mut i, "--appliance-dir")?))
            }
            "--issuer" => issuer = Some(next_arg(args, &mut i, "--issuer")?),
            "--audience" => audience = Some(next_arg(args, &mut i, "--audience")?),
            "--groups-claim" => groups_claim = next_arg(args, &mut i, "--groups-claim")?,
            "--cert-ttl-secs" => {
                let raw = next_arg(args, &mut i, "--cert-ttl-secs")?;
                cert_ttl_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --cert-ttl-secs `{raw}`"))?;
            }
            "--jwks-file" => {
                jwks_file = Some(PathBuf::from(next_arg(args, &mut i, "--jwks-file")?))
            }
            "--jwks-uri" => jwks_uri = Some(next_arg(args, &mut i, "--jwks-uri")?),
            "--jwks-refresh-secs" => {
                let raw = next_arg(args, &mut i, "--jwks-refresh-secs")?;
                jwks_refresh_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --jwks-refresh-secs `{raw}`"))?;
            }
            "--jwks-ca-cert" => jwks_ca_cert_file = Some(next_arg(args, &mut i, "--jwks-ca-cert")?),
            "--group-binding" => {
                let raw = next_arg(args, &mut i, "--group-binding")?;
                group_bindings.push(parse_group_binding_spec(&raw)?);
            }
            other => {
                if !remote.try_parse(args, &mut i)? {
                    return Err(format!("unknown oidc-configure flag `{other}`"));
                }
            }
        }
        i += 1;
    }

    if jwks_file.is_none() && jwks_uri.is_none() {
        return Err("either --jwks-file or --jwks-uri is required".to_owned());
    }
    let jwks = if let Some(jwks_path) = jwks_file {
        let jwks_bytes = std::fs::read(&jwks_path)
            .map_err(|err| format!("read JWKS file {}: {err}", jwks_path.display()))?;
        let jwks_json: serde_json::Value =
            serde_json::from_slice(&jwks_bytes).map_err(|err| format!("parse JWKS JSON: {err}"))?;
        let keys_arr = jwks_json
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .or_else(|| jwks_json.as_array())
            .ok_or_else(|| "JWKS file must be a JSON array or {\"keys\": [...]}".to_owned())?;
        keys_arr
            .iter()
            .map(JwkKey::from_json)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        Vec::new()
    };

    let cfg = OidcConfig {
        issuer: issuer.ok_or("--issuer is required")?,
        audience: audience.ok_or("--audience is required")?,
        groups_claim,
        cert_ttl_secs,
        jwks,
        jwks_uri,
        jwks_refresh_secs,
        jwks_ca_cert_file,
        group_bindings,
    };
    match (remote.into_client_config()?, appliance_dir) {
        (Some(_), Some(_)) => {
            return Err("specify either --admin-endpoint or --appliance-dir, not both".to_owned());
        }
        (Some(remote_cfg), None) => {
            remote_configure_oidc(&remote_cfg, &cfg)?;
            println!("Configured OIDC IAM on {}", remote_cfg.admin_endpoint);
        }
        (None, Some(dir)) => {
            configure_oidc(&dir, cfg, current_unix_ms())?;
            println!("Configured OIDC IAM on {}", dir.display());
        }
        (None, None) => {
            return Err("either --admin-endpoint or --appliance-dir is required".to_owned())
        }
    }
    Ok(())
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.trim().is_empty())
}

fn run_oidc_serve(args: &[String]) -> Result<(), String> {
    let mut appliance_dir: Option<PathBuf> = None;
    let mut bind: SocketAddr = SocketAddr::from(([0, 0, 0, 0], 8448));
    let mut admin_token_env: Option<String> = None;
    let mut scim_token_env: Option<String> = None;
    let mut siem_webhook_url: Option<String> = non_empty_env("PQVCS_SIEM_WEBHOOK_URL");
    let mut siem_auth_header_env: Option<String> = None;
    let mut siem_ca_cert: Option<String> = non_empty_env("PQVCS_SIEM_CA_CERT");
    let mut siem_state_file: Option<PathBuf> = None;
    let mut siem_format: Option<String> = non_empty_env("PQVCS_SIEM_FORMAT");
    let mut siem_dead_letter_file: Option<PathBuf> =
        non_empty_env("PQVCS_SIEM_DEAD_LETTER_FILE").map(PathBuf::from);
    let mut siem_max_retries: Option<String> = non_empty_env("PQVCS_SIEM_MAX_RETRIES");
    let mut allowed_private_jwks_hosts: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "pqvcs-appliance oidc-serve --appliance-dir <DIR> [--bind <ADDR>]\n\
                     [--admin-token-env <ENV>] [--scim-token-env <ENV>]\n\
                     [--jwks-allow-private-host <HOST>]...\n\
                     [--siem-webhook-url <URL>] [--siem-auth-header-env <ENV>] [--siem-ca-cert <PATH>]\n\
                     [--siem-state-file <PATH>] [--siem-format <raw|splunk_hec|datadog>]\n\
                     [--siem-dead-letter-file <PATH>] [--siem-max-retries <N>]"
                );
                return Ok(());
            }
            "--appliance-dir" => {
                appliance_dir = Some(PathBuf::from(next_arg(args, &mut i, "--appliance-dir")?))
            }
            "--bind" => {
                let raw = next_arg(args, &mut i, "--bind")?;
                bind = raw
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("invalid --bind `{raw}`"))?;
            }
            "--admin-token-env" => {
                admin_token_env = Some(next_arg(args, &mut i, "--admin-token-env")?);
            }
            "--scim-token-env" => {
                scim_token_env = Some(next_arg(args, &mut i, "--scim-token-env")?);
            }
            "--siem-webhook-url" => {
                siem_webhook_url = Some(next_arg(args, &mut i, "--siem-webhook-url")?);
            }
            "--siem-auth-header-env" => {
                siem_auth_header_env = Some(next_arg(args, &mut i, "--siem-auth-header-env")?);
            }
            "--siem-ca-cert" => {
                siem_ca_cert = Some(next_arg(args, &mut i, "--siem-ca-cert")?);
            }
            "--siem-state-file" => {
                siem_state_file = Some(PathBuf::from(next_arg(args, &mut i, "--siem-state-file")?));
            }
            "--siem-format" => {
                siem_format = Some(next_arg(args, &mut i, "--siem-format")?);
            }
            "--siem-dead-letter-file" => {
                siem_dead_letter_file = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--siem-dead-letter-file",
                )?));
            }
            "--siem-max-retries" => {
                siem_max_retries = Some(next_arg(args, &mut i, "--siem-max-retries")?);
            }
            "--jwks-allow-private-host" => {
                allowed_private_jwks_hosts.push(next_arg(
                    args,
                    &mut i,
                    "--jwks-allow-private-host",
                )?);
            }
            other => return Err(format!("unknown oidc-serve flag `{other}`")),
        }
        i += 1;
    }

    let dir = appliance_dir.ok_or("--appliance-dir is required")?;
    if let Ok(bytes) = std::fs::read(dir.join("service-config.json"))
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && val
            .get("deploymentMode")
            .and_then(serde_json::Value::as_str)
            .and_then(DeploymentMode::parse)
            .is_some_and(DeploymentMode::is_local_evaluation)
    {
        eprintln!(
            "WARNING: pqvcs-appliance oidc-serve starting in NON-PRODUCTION LOCAL EVALUATION MODE \
             (deploymentMode=self-hosted-local-evaluation) — NOT for production use."
        );
    }
    let mut auth = AdminAuthConfig::default();
    if let Some(env_name) = admin_token_env {
        let tok = std::env::var(&env_name)
            .map_err(|_| format!("environment variable `{env_name}` is not set"))?;
        auth = auth.with_admin_token("admin-api", &tok)?;
    } else if let Ok(tok) = std::env::var("PQVCS_ADMIN_TOKEN")
        && !tok.trim().is_empty()
    {
        auth = auth.with_admin_token("admin-api", &tok)?;
    }
    if let Some(env_name) = scim_token_env {
        let tok = std::env::var(&env_name)
            .map_err(|_| format!("environment variable `{env_name}` is not set"))?;
        auth = auth.with_scim_token("idp-scim", &tok)?;
    } else if let Ok(tok) = std::env::var("PQVCS_SCIM_TOKEN")
        && !tok.trim().is_empty()
    {
        auth = auth.with_scim_token("idp-scim", &tok)?;
    }

    let mut server = OidcExchangeServer::bind(dir.clone(), bind)?
        .with_admin_auth(auth)
        .with_allowed_private_jwks_hosts(allowed_private_jwks_hosts);
    if let Some(sink_url) = siem_webhook_url {
        let auth_header = if let Some(env_name) = siem_auth_header_env {
            Some(
                std::env::var(&env_name)
                    .map_err(|_| format!("environment variable `{env_name}` is not set"))?,
            )
        } else {
            non_empty_env("PQVCS_SIEM_AUTH_HEADER")
        };
        let state_file =
            siem_state_file.unwrap_or_else(|| dir.join("data/audit/siem-forwarder-offset.json"));
        let mut siem_cfg =
            SiemPushConfig::new(dir.join("data/audit/events.jsonl"), state_file, sink_url);
        siem_cfg.auth_header = auth_header;
        siem_cfg.ca_cert_file = siem_ca_cert;
        if let Some(fmt_raw) = siem_format {
            siem_cfg.payload_format = Some(SiemPayloadFormat::parse(&fmt_raw)?);
        }
        siem_cfg.dead_letter_path = siem_dead_letter_file;
        if let Some(retries_raw) = siem_max_retries {
            siem_cfg.max_retries = retries_raw
                .trim()
                .parse::<u32>()
                .map_err(|_| format!("invalid --siem-max-retries `{retries_raw}`"))?;
        }
        siem_cfg.validate()?;
        server = server.with_siem_push(siem_cfg);
    }
    let addr = server.local_addr()?;
    println!("Appliance TLS 1.3 HTTPS server listening on https://{addr} (/v1/oidc/exchange, /v1/saml/*, /v1/admin/*, /scim/v2/*, /healthz, /readyz, /metrics)");
    let stop = AtomicBool::new(false);
    server.try_serve_loop(&stop)?;
    Ok(())
}

fn run_user_revoke(args: &[String]) -> Result<(), String> {
    let mut appliance_dir: Option<PathBuf> = None;
    let mut remote = RemoteFlags::default();
    let mut subject: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "pqvcs-appliance user-revoke (--admin-endpoint <HTTPS_URL> [--credentials <FILE>] [--ca-cert <FILE>] | --appliance-dir <DIR>) --subject <SUB_OR_IDENTITY>"
                );
                return Ok(());
            }
            "--appliance-dir" => {
                appliance_dir = Some(PathBuf::from(next_arg(args, &mut i, "--appliance-dir")?))
            }
            "--subject" => subject = Some(next_arg(args, &mut i, "--subject")?),
            other => {
                if !remote.try_parse(args, &mut i)? {
                    return Err(format!("unknown user-revoke flag `{other}`"));
                }
            }
        }
        i += 1;
    }

    let target = subject.ok_or("--subject is required")?;
    let res = match (remote.into_client_config()?, appliance_dir) {
        (Some(_), Some(_)) => {
            return Err("specify either --admin-endpoint or --appliance-dir, not both".to_owned());
        }
        (Some(cfg), None) => remote_revoke_user(&cfg, &target)?,
        (None, Some(dir)) => revoke_user_credential(&dir, &target, current_unix_ms())?,
        (None, None) => {
            return Err("either --admin-endpoint or --appliance-dir is required".to_owned())
        }
    };
    println!(
        "Revoked {} credential(s) for `{}` (leaf digests: {})",
        res.revoked_identities.len(),
        res.target,
        res.revoked_leaf_digests_hex.join(", ")
    );
    Ok(())
}

fn run_audit_export(args: &[String]) -> Result<(), String> {
    let mut appliance_dir: Option<PathBuf> = None;
    let mut remote = RemoteFlags::default();
    let mut output: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "pqvcs-appliance audit-export (--admin-endpoint <HTTPS_URL> [--credentials <FILE>] [--ca-cert <FILE>] | --appliance-dir <DIR>) [--output <PATH>]"
                );
                return Ok(());
            }
            "--appliance-dir" => {
                appliance_dir = Some(PathBuf::from(next_arg(args, &mut i, "--appliance-dir")?))
            }
            "--output" => output = Some(PathBuf::from(next_arg(args, &mut i, "--output")?)),
            other => {
                if !remote.try_parse(args, &mut i)? {
                    return Err(format!("unknown audit-export flag `{other}`"));
                }
            }
        }
        i += 1;
    }

    let content = match (remote.into_client_config()?, appliance_dir) {
        (Some(_), Some(_)) => {
            return Err("specify either --admin-endpoint or --appliance-dir, not both".to_owned());
        }
        (Some(cfg), None) => remote_export_audit(&cfg, output.as_deref())?,
        (None, Some(dir)) => export_audit_jsonl(&dir, output.as_deref())?,
        (None, None) => {
            return Err("either --admin-endpoint or --appliance-dir is required".to_owned())
        }
    };
    if let Some(out) = output {
        println!(
            "Exported {} SIEM JSONL audit line(s) to {}",
            content.lines().filter(|l| !l.trim().is_empty()).count(),
            out.display()
        );
    } else {
        print!("{content}");
    }
    Ok(())
}

fn run_license_status(args: &[String]) -> Result<(), String> {
    let mut appliance_dir: Option<PathBuf> = None;
    let mut license_path: Option<PathBuf> = None;
    let mut issuer_key_path: Option<PathBuf> = None;
    let mut now_ms: Option<u64> = None;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "pqvcs-appliance license-status [--appliance-dir <DIR>] [--license <FILE>] [--issuer-key <PUBKEY_FILE>] [--now-ms <EPOCH_MS>] [--json]"
                );
                return Ok(());
            }
            "--appliance-dir" => {
                appliance_dir = Some(PathBuf::from(next_arg(args, &mut i, "--appliance-dir")?));
            }
            "--license" => {
                license_path = Some(PathBuf::from(next_arg(args, &mut i, "--license")?));
            }
            "--issuer-key" => {
                issuer_key_path = Some(PathBuf::from(next_arg(args, &mut i, "--issuer-key")?));
            }
            "--now-ms" => {
                let raw = next_arg(args, &mut i, "--now-ms")?;
                now_ms = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --now-ms `{raw}`"))?,
                );
            }
            "--json" => json_output = true,
            other => return Err(format!("unknown license-status flag `{other}`")),
        }
        i += 1;
    }

    let license_path = match (license_path, &appliance_dir) {
        (Some(p), _) => p,
        (None, Some(dir)) => dir.join("license.txt"),
        (None, None) => return Err("--license or --appliance-dir is required".to_owned()),
    };
    let issuer_key_path = match (issuer_key_path, &appliance_dir) {
        (Some(p), _) => p,
        (None, Some(dir)) => dir.join("keys").join("license-issuer.pub"),
        (None, None) => return Err("--issuer-key or --appliance-dir is required".to_owned()),
    };
    let usage_dir = appliance_dir.as_deref().or_else(|| license_path.parent());
    let report = inspect_license_file_with_usage(
        &license_path,
        &issuer_key_path,
        usage_dir,
        now_ms.unwrap_or_else(current_time_ms),
    );
    if json_output {
        let formatted = serde_json::to_string_pretty(&report.to_json())
            .map_err(|err| format!("serialize license status JSON: {err}"))?;
        println!("{formatted}");
    } else {
        println!("{}", report.render_text());
    }
    Ok(())
}
