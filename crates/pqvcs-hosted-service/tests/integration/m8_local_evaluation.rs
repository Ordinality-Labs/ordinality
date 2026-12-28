//! Integration tests for explicit `self-hosted-local-evaluation` deployment mode,
//! strict vendor-root pinning in `self-hosted-single-tenant`, `license-status`
//! banners/JSON metadata, and SIEM audit tagging.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, register_repository, BootstrapOptions, RegisterRepoOptions,
};
use pqvcs_hosted_service::daemon_backup::BACKUP_DAEMON_KIND;
use pqvcs_hosted_service::daemon_config::DaemonConfig;
use pqvcs_hosted_service::daemon_telemetry::TELEMETRY_DAEMON_KIND;
use pqvcs_hosted_service::daemon_witness::WITNESS_DAEMON_KIND;
use pqvcs_hosted_service::license::{inspect_license_file_with_usage, DeploymentMode};

fn random_hex8() -> String {
    let mut buf = [0u8; 8];
    SystemRandom::new().fill(&mut buf).expect("rng");
    hex::encode(buf)
}

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", random_hex8()));
    fs::create_dir_all(&dir).expect("mkdir temp dir");
    dir
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
}

#[test]
fn local_evaluation_pilot_writes_explicit_mode_and_tags_status_and_siem_audit() {
    let dir = temp_dir("pqvcs-local-eval-mode");
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap local evaluation pilot");

    assert_eq!(
        out.deployment_mode,
        DeploymentMode::SelfHostedLocalEvaluation
    );

    // 1. service-config.json explicitly records self-hosted-local-evaluation.
    let service_cfg_text = fs::read_to_string(&out.service_config).expect("read service-config");
    let service_cfg: serde_json::Value =
        serde_json::from_str(&service_cfg_text).expect("parse service-config");
    assert_eq!(
        service_cfg["deploymentMode"],
        "self-hosted-local-evaluation"
    );

    // 2. All 4 daemon config files explicitly record deployment_mode = self-hosted-local-evaluation
    //    and load cleanly using the local self-signed issuer key.
    for (path, kind) in [
        (&out.witness1_config, WITNESS_DAEMON_KIND),
        (&out.witness2_config, WITNESS_DAEMON_KIND),
        (&out.backup_config, BACKUP_DAEMON_KIND),
        (&out.telemetry_config, TELEMETRY_DAEMON_KIND),
    ] {
        let conf_text = fs::read_to_string(path).expect("read daemon conf");
        assert!(
            conf_text.contains("deployment_mode = self-hosted-local-evaluation"),
            "expected deployment_mode in {}: {conf_text}",
            path.display()
        );
        let loaded = DaemonConfig::load(path, kind).expect("daemon config loads in local eval");
        assert_eq!(
            loaded.deployment_mode,
            DeploymentMode::SelfHostedLocalEvaluation
        );
    }

    // 3. license-status clearly marks non-production local evaluation in both text and JSON.
    let now = now_ms();
    let report = inspect_license_file_with_usage(
        &out.license_file,
        &out.license_issuer_public_key,
        Some(&dir),
        now,
    );
    assert!(report.signature_valid);
    assert_eq!(report.status, "active");
    assert!(report.enterprise_writes_unlocked);
    assert!(report.non_production_evaluation);
    assert_eq!(
        report.deployment_mode.as_deref(),
        Some("self-hosted-local-evaluation")
    );

    let text = report.render_text();
    assert!(
        text.contains("NON-PRODUCTION LOCAL EVALUATION MODE"),
        "expected non-production banner in text output: {text}"
    );
    assert!(
        text.contains("Deployment mode:            self-hosted-local-evaluation"),
        "expected deployment mode line in text output: {text}"
    );

    let json = report.to_json();
    assert_eq!(json["deploymentMode"], "self-hosted-local-evaluation");
    assert_eq!(json["nonProductionEvaluation"], true);
    assert_eq!(json["auditAndExportPermanentlyUnlocked"], true);

    // 4. IAM write operations succeed in local evaluation and tag SIEM JSONL audit metadata.
    register_repository(
        &dir,
        &RegisterRepoOptions {
            target: "refs/heads/main".to_owned(),
            now_ms: now,
            ..RegisterRepoOptions::default()
        },
    )
    .expect("register_repository in local evaluation mode");

    let audit_log = fs::read_to_string(dir.join("data").join("audit").join("events.jsonl"))
        .expect("read SIEM JSONL audit log");
    let matching_lines: Vec<serde_json::Value> = audit_log
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse SIEM audit JSONL line"))
        .collect();
    assert!(
        !matching_lines.is_empty(),
        "expected at least one SIEM audit record"
    );
    assert!(
        matching_lines.iter().any(|rec| {
            rec["deployment_mode"] == "self-hosted-local-evaluation"
                && rec["non_production_evaluation"] == true
        }),
        "expected SIEM audit record tagged with self-hosted-local-evaluation, got: {audit_log}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bootstrap_rejects_local_evaluation_pilot_combined_with_production_mode() {
    let dir = temp_dir("pqvcs-local-eval-conflict");
    let err = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        deployment_mode: Some(DeploymentMode::SelfHostedSingleTenant),
        ..BootstrapOptions::default()
    })
    .expect_err("combining local_evaluation_pilot with self-hosted-single-tenant must fail");

    assert!(
        err.contains("ERR_LICENSE_MODE_CONFLICT"),
        "expected ERR_LICENSE_MODE_CONFLICT, got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn production_mode_fails_closed_against_local_issuer_key_across_daemon_iam_and_status() {
    let dir = temp_dir("pqvcs-prod-mode-pin-enforce");
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap local evaluation pilot");

    // Flip service-config.json and witness-1.conf to production mode while keeping the
    // self-signed local issuer key. Every enforcement point must fail closed with
    // ERR_LICENSE_ISSUER_MISMATCH.
    let service_cfg_text = fs::read_to_string(&out.service_config).expect("read service-config");
    let mut service_cfg: serde_json::Value =
        serde_json::from_str(&service_cfg_text).expect("parse service-config");
    service_cfg["deploymentMode"] = serde_json::Value::String("self-hosted-single-tenant".into());
    fs::write(
        &out.service_config,
        serde_json::to_string_pretty(&service_cfg).expect("serialize service-config"),
    )
    .expect("write updated service-config");

    let witness_conf = fs::read_to_string(&out.witness1_config).expect("read witness conf");
    let prod_witness_conf = witness_conf.replace(
        "deployment_mode = self-hosted-local-evaluation",
        "deployment_mode = self-hosted-single-tenant",
    );
    fs::write(&out.witness1_config, prod_witness_conf).expect("write prod witness conf");

    // 1. Enterprise daemon fails closed.
    let daemon_err = DaemonConfig::load(&out.witness1_config, WITNESS_DAEMON_KIND)
        .expect_err("production daemon must reject unpinned local issuer key");
    assert!(
        daemon_err.code.contains("ERR_LICENSE_ISSUER_MISMATCH")
            || daemon_err.detail.contains("ERR_LICENSE_ISSUER_MISMATCH"),
        "expected ERR_LICENSE_ISSUER_MISMATCH from daemon config, got: {daemon_err:?}"
    );

    // 2. Appliance IAM write operation fails closed.
    let now = now_ms();
    let iam_err = register_repository(
        &dir,
        &RegisterRepoOptions {
            target: "refs/heads/main".to_owned(),
            now_ms: now,
            ..RegisterRepoOptions::default()
        },
    )
    .expect_err("production IAM must reject unpinned local issuer key");
    assert!(
        iam_err.contains("ERR_LICENSE_ISSUER_MISMATCH"),
        "expected ERR_LICENSE_ISSUER_MISMATCH from IAM, got: {iam_err}"
    );

    // 3. license-status reports invalid/unpinned while preserving read-only audit/export unlock.
    let report = inspect_license_file_with_usage(
        &out.license_file,
        &out.license_issuer_public_key,
        Some(&dir),
        now,
    );
    assert!(!report.signature_valid);
    assert_eq!(report.status, "ERR_LICENSE_ISSUER_MISMATCH");
    assert!(!report.enterprise_writes_unlocked);
    assert!(!report.non_production_evaluation);
    assert_eq!(
        report.deployment_mode.as_deref(),
        Some("self-hosted-single-tenant")
    );
    assert!(
        report
            .diagnostic
            .as_deref()
            .unwrap_or("")
            .contains("ERR_LICENSE_ISSUER_MISMATCH"),
        "expected ERR_LICENSE_ISSUER_MISMATCH diagnostic, got: {:?}",
        report.diagnostic
    );
    let json = report.to_json();
    assert_eq!(json["auditAndExportPermanentlyUnlocked"], true);

    let _ = fs::remove_dir_all(&dir);
}
