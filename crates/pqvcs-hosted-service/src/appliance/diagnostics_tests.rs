use std::fs;
use std::path::Path;

use super::diagnostics::{
    collect_appliance_diagnostics, redact_appliance_text, CheckStatus, APPLIANCE_BUGREPORT_SCHEMA,
    APPLIANCE_DOCTOR_SCHEMA,
};
use super::diagnostics_cli::{run_bugreport_cli, run_doctor_cli};
use crate::appliance::{bootstrap_appliance, BootstrapOptions};
use crate::license::current_time_ms;

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-appliance-diag-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn doctor_and_bugreport_inspect_bootstrapped_appliance_and_redact_secrets() {
    let dir = temp_dir("bootstrapped");
    let opts = BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    };
    let boot = bootstrap_appliance(&opts).expect("bootstrap appliance");

    // Read actual secret snippets to verify they NEVER appear in doctor or bugreport outputs.
    let client_creds = fs::read_to_string(&boot.client_credentials).expect("read client creds");
    let peer_secret_val = client_creds
        .lines()
        .find_map(|l| l.strip_prefix("peer_secret_hex = "))
        .or_else(|| {
            client_creds
                .lines()
                .find_map(|l| l.strip_prefix("peer_secret = "))
        })
        .map(str::trim)
        .unwrap_or("");
    let priv_key_val = client_creds
        .lines()
        .find_map(|l| l.strip_prefix("private_key_pkcs8_der_hex = "))
        .or_else(|| {
            client_creds
                .lines()
                .find_map(|l| l.strip_prefix("private_key_pkcs8_der = "))
        })
        .map(str::trim)
        .unwrap_or("");
    let pub_secret = fs::read_to_string(&boot.publisher_secret_key).expect("read publisher key");

    let now_ms = current_time_ms();
    let diag = collect_appliance_diagnostics(&dir, now_ms);

    // Local evaluation pilot yields Warn on license, Ok on config/iam/tls/postgres.
    assert_eq!(diag.overall, CheckStatus::Warn);
    assert!(diag
        .checks
        .iter()
        .any(|c| c.name == "service_config" && c.status == CheckStatus::Ok));
    assert!(diag
        .checks
        .iter()
        .any(|c| c.name == "iam_state" && c.status == CheckStatus::Ok));
    assert!(diag
        .checks
        .iter()
        .any(|c| c.name == "tls_and_keys" && c.status == CheckStatus::Ok));
    assert!(diag
        .checks
        .iter()
        .any(|c| c.name == "license" && c.status == CheckStatus::Warn));

    let doctor_json = diag.to_doctor_json();
    assert_eq!(
        doctor_json.get("schema").and_then(|v| v.as_str()),
        Some(APPLIANCE_DOCTOR_SCHEMA)
    );
    let doctor_text = diag.render_doctor_text();
    let bugreport_md = diag.render_bugreport_markdown(&dir);
    let bugreport_json = diag.to_bugreport_json(&dir);
    assert_eq!(
        bugreport_json.get("schema").and_then(|v| v.as_str()),
        Some(APPLIANCE_BUGREPORT_SCHEMA)
    );
    let bugreport_json_str = serde_json::to_string_pretty(&bugreport_json).unwrap();

    for output in [&doctor_text, &bugreport_md, &bugreport_json_str] {
        if !peer_secret_val.is_empty() {
            assert!(
                !output.contains(peer_secret_val),
                "peer_secret leaked in diagnostic output"
            );
        }
        if !priv_key_val.is_empty() {
            assert!(
                !output.contains(priv_key_val),
                "private_key_pkcs8_der leaked in diagnostic output"
            );
        }
        assert!(
            !output.contains(pub_secret.trim()),
            "publisher secret key leaked in diagnostic output"
        );
    }
    // Bugreport must not leak raw appliance_dir path.
    let dir_str = dir.to_string_lossy();
    assert!(
        !bugreport_md.contains(dir_str.as_ref()),
        "appliance dir path leaked in bugreport markdown"
    );

    // CLI entrypoints work read-only and write bugreport to file.
    let out_file = dir.join("support-bundle.md");
    run_doctor_cli(&[
        "--appliance-dir".to_owned(),
        dir.display().to_string(),
        "--json".to_owned(),
    ])
    .expect("doctor cli should succeed");
    run_bugreport_cli(&[
        "--appliance-dir".to_owned(),
        dir.display().to_string(),
        "--output".to_owned(),
        out_file.display().to_string(),
    ])
    .expect("bugreport cli should succeed");
    assert!(out_file.is_file());

    // Permanently unlocked even when license is missing or far-future expired.
    fs::remove_file(&boot.license_file).expect("remove license");
    let diag_no_lic = collect_appliance_diagnostics(&dir, now_ms);
    assert_eq!(diag_no_lic.overall, CheckStatus::Fail);
    assert!(diag_no_lic
        .checks
        .iter()
        .any(|c| c.name == "license" && c.status == CheckStatus::Fail));
    run_doctor_cli(&["--appliance-dir".to_owned(), dir.display().to_string()])
        .expect("doctor must stay unlocked when license is missing");
    assert!(
        run_doctor_cli(&[
            "--appliance-dir".to_owned(),
            dir.display().to_string(),
            "--strict".to_owned(),
        ])
        .is_err(),
        "--strict must return error on fail status"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redact_appliance_text_strips_secrets_urls_pem_and_paths() {
    let dir = Path::new("/srv/ordinality/prod-appliance");
    let pem_begin = format!("{0}BEGIN PRIVATE KEY{0}", "-----");
    let pem_end = format!("{0}END PRIVATE KEY{0}", "-----");
    let pem_body = "SYNTHETIC_PEM_BODY_NOT_A_REAL_KEY";
    let raw = format!(
        "path=/srv/ordinality/prod-appliance/keys/publisher.key\n\
home=/home/alice/secrets\n\
db=postgres://admin:supersecretpass@db.internal:5432/ord\n\
auth=Authorization: Bearer eyJhbGciOiJFUzI1NiJ9.secret.sig\n\
peer_secret_hex = deadbeef01020304\n\
private_key_pkcs8_der_hex = cafebabe05060708\n\
{pem_begin}\n\
{pem_body}\n\
{pem_end}\n"
    );
    let redacted = redact_appliance_text(&raw, dir);
    assert!(!redacted.contains("/srv/ordinality/prod-appliance"));
    assert!(!redacted.contains("alice"));
    assert!(!redacted.contains("supersecretpass"));
    assert!(!redacted.contains("eyJhbGciOiJFUzI1NiJ9"));
    assert!(!redacted.contains("deadbeef01020304"));
    assert!(!redacted.contains("cafebabe05060708"));
    assert!(!redacted.contains(pem_body));
    assert!(redacted.contains("<appliance-dir>"));
    assert!(redacted.contains("<redacted>@db.internal:5432"));
    assert!(redacted.contains("<redacted-pem-block>"));
}
