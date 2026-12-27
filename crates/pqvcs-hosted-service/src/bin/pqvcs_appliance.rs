//! Self-hosted single-tenant Ordinality appliance bootstrap and operations CLI.
//!
//! Subcommands:
//! - `bootstrap`: Provision TLS certificates, peer credentials, PQ keys,
//!   signed admission inputs, daemon configs, signed enrollment bundle, and
//!   PostgreSQL schema.
//! - `policy-publish`: Sign and publish a `HostedPolicyRelease` over mTLS.
//! - `witness-record`: Submit a witness challenge to `witness_operator` over mTLS.
//! - `export`: Export archived `.ocp` proofs and audit manifest for offline use.
//! - `license-status`: Inspect offline ML-DSA-87 license status, expiry, active
//!   entitlements, and renewal instructions.

use std::net::SocketAddr;
use std::path::PathBuf;

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, export_evidence, publish_policy, record_witness, BootstrapOptions,
    BootstrapOutput,
};
use pqvcs_hosted_service::license::{current_time_ms, inspect_license_file};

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
  policy-publish   Sign and publish a HostedPolicyRelease to the appliance over mTLS\n\
  witness-record   Submit a witness challenge to a witness_operator daemon over mTLS\n\
  export           Export archived .ocp proofs and audit manifest for offline verification\n\
  license-status   Inspect offline ML-DSA-87 license status, expiry, entitlements, and renewal instructions"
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
        "policy-publish" => run_policy_publish(&args[1..]),
        "witness-record" => run_witness_record(&args[1..]),
        "export" => run_export(&args[1..]),
        "license-status" => run_license_status(&args[1..]),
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
            other => return Err(format!("unknown bootstrap flag `{other}`")),
        }
        i += 1;
    }

    let out: BootstrapOutput = bootstrap_appliance(&opts)?;
    println!("Appliance bootstrapped in {}", out.output_dir.display());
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

fn run_license_status(args: &[String]) -> Result<(), String> {
    let mut license_path: Option<PathBuf> = None;
    let mut issuer_key_path: Option<PathBuf> = None;
    let mut now_ms: Option<u64> = None;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "pqvcs-appliance license-status --license <FILE> --issuer-key <PUBKEY_FILE> [--now-ms <EPOCH_MS>] [--json]"
                );
                return Ok(());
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

    let license_path = license_path.ok_or("--license is required")?;
    let issuer_key_path = issuer_key_path.ok_or("--issuer-key is required")?;
    let report = inspect_license_file(
        &license_path,
        &issuer_key_path,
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
