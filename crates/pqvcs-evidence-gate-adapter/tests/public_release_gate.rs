#![forbid(unsafe_code)]

use pqvcs_evidence_gate_adapter::public_release::verify_public_release_packet;
use pqvcs_evidence_gate_adapter::AdapterError;
use pqvcs_server_qualification::public_release_gate::PublicReleaseError;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const TREE: &str = "89abcdef0123456789abcdef0123456789abcdef";

fn sha(byte: char) -> String {
    std::iter::repeat_n(byte, 64).collect()
}
fn key_a() -> String {
    "abcdef0123456789".repeat(4)
}
fn key_b() -> String {
    "fedcba9876543210".repeat(4)
}
fn decision_a() -> String {
    "0123".repeat(16)
}
fn decision_b() -> String {
    "4567".repeat(16)
}
fn decision_c() -> String {
    "789a".repeat(16)
}
fn freeze() -> Value {
    json!({"commit":COMMIT,"tree":TREE})
}
fn platform(
    platform: &str,
    producer: &str,
    producer_key: &str,
    artifact: &str,
    evidence_artifact: &str,
    df_report: &str,
) -> Value {
    json!({
        "schema_version":"m4-public-release-platform-provenance/v1",
        "platform":platform,
        "freeze":freeze(),
        "producer_identity":producer,
        "producer_key_id":producer_key,
        "independence_verified":true,
        "artifact_sha256":artifact,
        "source_archive_sha256":sha('a'),
        "evidence_gate":{
            "artifact_sha256":evidence_artifact,
            "report_sha256":sha('9'),
            "comparison":"exact-pass",
            "hosts":2,
            "tests":100,
            "mutations":12
        },
        "full_verifier":{
            "manifest_sha256":sha('b'),
            "report_sha256":df_report,
            "status":"verified",
            "positive_vectors":35,
            "negative_vectors":86
        }
    })
}
fn sanitization() -> Value {
    json!({
        "schema_version":"m4-public-release-source-sanitization/v1",
        "freeze":freeze(),
        "source_archive_sha256":sha('a'),
        "scanner_identity":"scanner-01",
        "scanner_key_id":sha('7'),
        "scanner_independence_verified":true,
        "rule_manifest_sha256":sha('8'),
        "report_sha256":sha('b'),
        "verdict":"clean",
        "coverage":"complete",
        "scanned_bytes":1048576,
        "skipped_bytes":0,
        "tier1_findings":0,
        "tier2_findings":0
    })
}
fn approved(signer: &str, key: &str, decision: &str) -> Value {
    json!({
        "status":"approved",
        "signer_identity":signer,
        "signer_key_id":key,
        "decision_sha256":decision,
        "human_signer_verified":true,
        "exact_scope_verified":true,
        "independent_of_release_producers":true
    })
}
fn signoff(kind: &str, decision: Value) -> Value {
    json!({
        "schema_version":"m4-public-release-signoff/v1",
        "kind":kind,
        "freeze":freeze(),
        "evidence_manifest_sha256":sha('c'),
        "artifact_sha256":sha('d'),
        "decision":decision
    })
}
fn closed_packet() -> Value {
    json!({
        "schema_version":"m4-public-release-packet/v1",
        "publication_rights":"none-implied",
        "freeze":freeze(),
        "evidence_manifest_sha256":sha('c'),
        "source_archive_sha256":sha('a'),
        "platform_provenance":[
            platform("linux","linux-runner-01",&sha('1'),&sha('2'),&sha('3'),&sha('4')),
            platform("windows","windows-runner-01",&sha('5'),&sha('6'),&sha('e'),&sha('4'))
        ],
        "source_sanitization":sanitization(),
        "signoffs":[
            signoff("legal-counsel",approved("counsel-01",&key_a(),&decision_a())),
            signoff("release-clearance",approved("clearance-01",&key_b(),&decision_b()))
        ],
        "naming_hold":{
            "schema_version":"m4-public-release-naming-hold/v1",
            "freeze":freeze(),
            "evidence_manifest_sha256":sha('c'),
            "artifact_sha256":sha('0'),
            "state":{
                "status":"lifted",
                "decision_sha256":decision_c(),
                "legal_counsel_decision_sha256":decision_a(),
                "lifted_by":"naming-authority-01",
                "human_signoff_verified":true,
                "exact_scope_verified":true
            }
        }
    })
}
fn pending_packet() -> Value {
    let mut packet = closed_packet();
    packet["signoffs"][0]["decision"] = json!({"status":"pending"});
    packet["signoffs"][1]["decision"] = json!({"status":"pending"});
    packet["naming_hold"]["state"] = json!({"status":"active"});
    packet
}
fn write_packet(name: &str, packet: &Value) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "pqvcs-public-release-{name}-{}.json",
        std::process::id()
    ));
    std::fs::write(&path, serde_json::to_vec_pretty(packet).unwrap()).unwrap();
    path
}
fn adapter_binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-evidence-gate-adapter")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-evidence-gate-adapter"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-evidence-gate-adapter")))
}
fn run_cli(path: &PathBuf, commit: &str, tree: &str) -> std::process::Output {
    Command::new(adapter_binary())
        .args(["verify-public-release", "--commit", commit, "--tree", tree])
        .arg(path)
        .output()
        .unwrap()
}

#[test]
fn closed_packet_passes_adapter_without_implying_publication_rights() {
    let path = write_packet("closed", &closed_packet());
    let verified = verify_public_release_packet(&path, COMMIT, TREE).unwrap();
    assert_eq!(verified.platforms(), 2);
    assert_eq!(verified.external_signoffs(), 2);
    assert!(!verified.implies_publication_rights());
    let _ = std::fs::remove_file(path);
}

#[test]
fn pending_packet_is_explicitly_external_pending_not_missing_or_fabricated() {
    let path = write_packet("pending", &pending_packet());
    let error = verify_public_release_packet(&path, COMMIT, TREE).unwrap_err();
    let AdapterError::PublicReleaseGate(PublicReleaseError::Incomplete(report)) = error else {
        panic!("pending packet must reach the public release gate")
    };
    assert_eq!(report.pending_signoffs.len(), 2);
    assert_eq!(report.naming_hold_pending, vec!["naming_hold.state:active"]);
    assert!(report.missing_signoffs.is_empty());
    assert!(report.invalid_signoffs.is_empty());
    assert!(report.is_only_external_pending());
    let _ = std::fs::remove_file(path);
}

#[test]
fn cli_exit_zero_is_only_automated_evidence_closure() {
    let path = write_packet("cli-closed", &closed_packet());
    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("automated public-release evidence closed"));
    assert!(stdout.contains("publication rights are not implied"));
    assert!(stdout.contains("separate explicit authority is required"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn cli_exit_seven_for_required_pending_external_signoff() {
    let path = write_packet("cli-pending", &pending_packet());
    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(7));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("pending_signoffs=2"));
    assert!(stderr.contains("naming_pending=1"));
    assert!(stderr.contains("not publication authorization"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn cli_exit_one_for_mutated_sanitization_and_wrong_freeze() {
    let mut dirty = closed_packet();
    dirty["source_sanitization"]["verdict"] = json!("unknown");
    dirty["source_sanitization"]["tier2_findings"] = json!(1);
    let path = write_packet("cli-dirty", &dirty);
    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("ERR_PUBLIC_RELEASE_GATE_INCOMPLETE"));
    let _ = std::fs::remove_file(&path);

    let path = write_packet("cli-wrong-freeze", &closed_packet());
    let output = run_cli(&path, TREE, COMMIT);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("ERR_PUBLIC_RELEASE_GATE_INCOMPLETE"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn cli_rejects_unknown_shape_before_gate_evaluation() {
    let mut malformed = closed_packet();
    malformed["signoffs"][0]["decision"]["unexpected"] = json!(true);
    let path = write_packet("cli-malformed", &malformed);
    let output = run_cli(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("unexpected field unexpected"));
    assert!(!stderr.contains("ERR_PUBLIC_RELEASE_GATE_INCOMPLETE"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_declares_pending_and_no_implied_publication_rights() {
    const SCHEMA: &str =
        include_str!("../../../artifacts/public-release-gate/public-release-packet.schema.json");
    assert!(SCHEMA.contains("m4-public-release-packet/v1"));
    assert!(SCHEMA.contains("none-implied"));
    assert!(SCHEMA.contains("\"pending\""));
    assert!(SCHEMA.contains("\"active\""));
    assert!(SCHEMA.contains("legal-counsel"));
    assert!(SCHEMA.contains("release-clearance"));
}
