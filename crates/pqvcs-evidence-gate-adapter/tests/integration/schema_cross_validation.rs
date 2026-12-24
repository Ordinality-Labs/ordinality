//! Cross-language validation between `pqvcs-evidence-gate-adapter` canonical
//! Rust JSON fixtures and all seven Draft 2020-12 JSON Schemas under `artifacts/`.

#![forbid(unsafe_code)]

use crate::common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_evidence_gate_adapter::contract_vector::verify_checkpoint_packet;
use pqvcs_evidence_gate_adapter::final_unresolved_register::verify_final_unresolved_register_packet;
use pqvcs_evidence_gate_adapter::independent_acceptance::verify_independent_acceptance_packet;
use pqvcs_evidence_gate_adapter::m5_handoff::verify_m5_handoff_packet;
use pqvcs_evidence_gate_adapter::public_release::verify_public_release_packet;
use pqvcs_evidence_gate_adapter::verifier_admission::verify_verifier_admission_packet;
use pqvcs_evidence_gate_adapter::{verify_artifact_dir, AdapterError};
use pqvcs_server_qualification::public_release_gate::PublicReleaseError;
use serde_json::{json, Value};

use common::{
    contract_vector_valid_packet, evidence_gate_platform_packet, final_unresolved_valid_packet,
    independent_acceptance_valid_packet, m5_handoff_valid_packet, public_release_closed_packet,
    public_release_pending_packet, verifier_admission_valid_packet, COMMIT, TREE,
};

const CONTRACT_VECTOR_SCHEMA: &str =
    "artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json";
const PLATFORM_ARTIFACT_SCHEMA: &str = "artifacts/evidence-gate/platform-artifact.schema.json";
const FINAL_UNRESOLVED_SCHEMA: &str =
    "artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json";
const INDEPENDENT_ACCEPTANCE_SCHEMA: &str =
    "artifacts/independent-acceptance/independent-acceptance-packet.schema.json";
const M5_HANDOFF_SCHEMA: &str = "artifacts/m5-handoff/m5-handoff-packet.schema.json";
const PUBLIC_RELEASE_SCHEMA: &str =
    "artifacts/public-release-gate/public-release-packet.schema.json";
const VERIFIER_ADMISSION_SCHEMA: &str =
    "artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn find_python3() -> String {
    for candidate in ["python3", "python"] {
        if let Ok(output) = Command::new(candidate).arg("--version").output() {
            if output.status.success() {
                let version = format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                if version.starts_with("Python 3.") {
                    return candidate.to_owned();
                }
            }
        }
    }
    panic!("Python 3 interpreter not found on PATH for offline schema cross-validation");
}

fn unique_temp_path(label: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "pqvcs-schema-xval-{label}-{}-{seq}.json",
        std::process::id()
    ))
}

fn run_schema_validator(schema_rel: &str, instance_path: &Path) -> Output {
    let root = repo_root();
    let validator = root.join("scripts/validate_artifact_schemas.py");
    let schema = root.join(schema_rel);
    let python = find_python3();
    Command::new(python)
        .arg(validator)
        .arg("--schema")
        .arg(schema)
        .arg(instance_path)
        .output()
        .expect("failed to invoke scripts/validate_artifact_schemas.py")
}

fn assert_schema_accepts(schema_rel: &str, instance_path: &Path) {
    let output = run_schema_validator(schema_rel, instance_path);
    assert!(
        output.status.success(),
        "schema {schema_rel} rejected Rust-verified payload {}:\nstdout: {}\nstderr: {}",
        instance_path.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_schema_rejects(schema_rel: &str, instance_path: &Path, expected_substring: &str) {
    let output = run_schema_validator(schema_rel, instance_path);
    assert!(
        !output.status.success(),
        "schema {schema_rel} unexpectedly accepted mutated payload {}",
        instance_path.display()
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(expected_substring),
        "schema {schema_rel} stderr did not contain {expected_substring:?}:\n{stderr}"
    );
}

fn verify_evidence_gate_single(path: &Path) -> Result<(), AdapterError> {
    static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
    let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("pqvcs-schema-xval-eg-{}-{seq}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let linux_bytes = fs::read(path).unwrap();
    fs::write(dir.join("linux.json"), linux_bytes).unwrap();
    fs::write(
        dir.join("windows.json"),
        serde_json::to_vec_pretty(&evidence_gate_platform_packet("windows")).unwrap(),
    )
    .unwrap();
    let result = verify_artifact_dir(&dir, COMMIT, TREE).map(|_| ());
    let _ = fs::remove_file(dir.join("linux.json"));
    let _ = fs::remove_file(dir.join("windows.json"));
    let _ = fs::remove_dir(&dir);
    result
}

#[test]
fn all_seven_rust_verified_fixtures_validate_against_artifact_schemas() {
    // 1. evidence-gate/platform-artifact (both linux and windows)
    for platform in ["linux", "windows"] {
        let pkt = evidence_gate_platform_packet(platform);
        let path = unique_temp_path(&format!("platform-{platform}"));
        fs::write(&path, serde_json::to_vec_pretty(&pkt).unwrap()).unwrap();
        if platform == "linux" {
            verify_evidence_gate_single(&path).expect("Rust adapter accepts evidence-gate fixture");
        }
        assert_schema_accepts(PLATFORM_ARTIFACT_SCHEMA, &path);
        let _ = fs::remove_file(&path);
    }

    // 2. contract-vector-checkpoint
    let p_cv = unique_temp_path("contract-vector");
    fs::write(
        &p_cv,
        serde_json::to_vec_pretty(&contract_vector_valid_packet()).unwrap(),
    )
    .unwrap();
    verify_checkpoint_packet(&p_cv, COMMIT, TREE)
        .expect("Rust adapter accepts contract-vector fixture");
    assert_schema_accepts(CONTRACT_VECTOR_SCHEMA, &p_cv);
    let _ = fs::remove_file(&p_cv);

    // 3. final-unresolved-items-register
    let p_fur = unique_temp_path("final-unresolved");
    fs::write(
        &p_fur,
        serde_json::to_vec_pretty(&final_unresolved_valid_packet()).unwrap(),
    )
    .unwrap();
    verify_final_unresolved_register_packet(&p_fur, COMMIT, TREE)
        .expect("Rust adapter accepts final-unresolved-register fixture");
    assert_schema_accepts(FINAL_UNRESOLVED_SCHEMA, &p_fur);
    let _ = fs::remove_file(&p_fur);

    // 4. independent-acceptance
    let p_ia = unique_temp_path("independent-acceptance");
    fs::write(
        &p_ia,
        serde_json::to_vec_pretty(&independent_acceptance_valid_packet()).unwrap(),
    )
    .unwrap();
    verify_independent_acceptance_packet(&p_ia, COMMIT, TREE)
        .expect("Rust adapter accepts independent-acceptance fixture");
    assert_schema_accepts(INDEPENDENT_ACCEPTANCE_SCHEMA, &p_ia);
    let _ = fs::remove_file(&p_ia);

    // 5. m5-handoff
    let p_m5 = unique_temp_path("m5-handoff");
    fs::write(
        &p_m5,
        serde_json::to_vec_pretty(&m5_handoff_valid_packet()).unwrap(),
    )
    .unwrap();
    verify_m5_handoff_packet(&p_m5, COMMIT, TREE).expect("Rust adapter accepts m5-handoff fixture");
    assert_schema_accepts(M5_HANDOFF_SCHEMA, &p_m5);
    let _ = fs::remove_file(&p_m5);

    // 6. public-release-gate (both closed and pending variants)
    let p_pr_closed = unique_temp_path("public-release-closed");
    fs::write(
        &p_pr_closed,
        serde_json::to_vec_pretty(&public_release_closed_packet()).unwrap(),
    )
    .unwrap();
    verify_public_release_packet(&p_pr_closed, COMMIT, TREE)
        .expect("Rust adapter accepts public-release closed fixture");
    assert_schema_accepts(PUBLIC_RELEASE_SCHEMA, &p_pr_closed);
    let _ = fs::remove_file(&p_pr_closed);

    let p_pr_pending = unique_temp_path("public-release-pending");
    fs::write(
        &p_pr_pending,
        serde_json::to_vec_pretty(&public_release_pending_packet()).unwrap(),
    )
    .unwrap();
    let pending_err = verify_public_release_packet(&p_pr_pending, COMMIT, TREE).unwrap_err();
    assert!(
        matches!(
            pending_err,
            AdapterError::PublicReleaseGate(PublicReleaseError::Incomplete(ref report))
                if report.is_only_external_pending()
        ),
        "expected external-pending public-release report, got {pending_err:?}"
    );
    assert_schema_accepts(PUBLIC_RELEASE_SCHEMA, &p_pr_pending);
    let _ = fs::remove_file(&p_pr_pending);

    // 7. verifier-admission-checkpoint
    let p_va = unique_temp_path("verifier-admission");
    fs::write(
        &p_va,
        serde_json::to_vec_pretty(&verifier_admission_valid_packet()).unwrap(),
    )
    .unwrap();
    verify_verifier_admission_packet(&p_va, COMMIT, TREE)
        .expect("Rust adapter accepts verifier-admission fixture");
    assert_schema_accepts(VERIFIER_ADMISSION_SCHEMA, &p_va);
    let _ = fs::remove_file(&p_va);
}

type PacketBuilder = fn() -> Value;
type PacketVerifier = fn(&Path) -> Result<(), AdapterError>;
type PacketMutator = fn(&mut Value);

#[test]
fn all_seven_schemas_and_rust_adapters_reject_required_field_and_enum_drift() {
    let cases: [(&str, &str, PacketBuilder, PacketVerifier, PacketMutator); 7] = [
        (
            "contract-vector",
            CONTRACT_VECTOR_SCHEMA,
            contract_vector_valid_packet,
            |p| verify_checkpoint_packet(p, COMMIT, TREE).map(|_| ()),
            |v| v["split_review"]["decision"] = json!("rubber-stamped"),
        ),
        (
            "evidence-gate",
            PLATFORM_ARTIFACT_SCHEMA,
            || evidence_gate_platform_packet("linux"),
            verify_evidence_gate_single,
            |v| v["platform"] = json!("macos"),
        ),
        (
            "final-unresolved",
            FINAL_UNRESOLVED_SCHEMA,
            final_unresolved_valid_packet,
            |p| verify_final_unresolved_register_packet(p, COMMIT, TREE).map(|_| ()),
            |v| v["register"]["items"][0]["status"] = json!("closed"),
        ),
        (
            "independent-acceptance",
            INDEPENDENT_ACCEPTANCE_SCHEMA,
            independent_acceptance_valid_packet,
            |p| verify_independent_acceptance_packet(p, COMMIT, TREE).map(|_| ()),
            |v| v["release_abstention"]["distribution"] = json!("public"),
        ),
        (
            "m5-handoff",
            M5_HANDOFF_SCHEMA,
            m5_handoff_valid_packet,
            |p| verify_m5_handoff_packet(p, COMMIT, TREE).map(|_| ()),
            |v| v["experiment1_rows"][0]["algorithm"] = json!("rsa-2048"),
        ),
        (
            "public-release",
            PUBLIC_RELEASE_SCHEMA,
            public_release_closed_packet,
            |p| verify_public_release_packet(p, COMMIT, TREE).map(|_| ()),
            |v| v["signoffs"][0]["kind"] = json!("self-approval"),
        ),
        (
            "verifier-admission",
            VERIFIER_ADMISSION_SCHEMA,
            verifier_admission_valid_packet,
            |p| verify_verifier_admission_packet(p, COMMIT, TREE).map(|_| ()),
            |v| v["cases"][0]["positive"]["platform"] = json!("solaris"),
        ),
    ];

    for (name, schema_rel, build, verify, mutate_enum) in cases {
        // Required field drift: remove `freeze`.
        let mut missing_freeze = build();
        missing_freeze.as_object_mut().unwrap().remove("freeze");
        let missing_path = unique_temp_path(&format!("{name}-missing-freeze"));
        fs::write(
            &missing_path,
            serde_json::to_vec_pretty(&missing_freeze).unwrap(),
        )
        .unwrap();
        let rust_err = verify(&missing_path).unwrap_err();
        assert!(
            matches!(rust_err, AdapterError::Shape(_)),
            "{name}: missing freeze must fail as AdapterError::Shape, got {rust_err:?}"
        );
        assert_schema_rejects(
            schema_rel,
            &missing_path,
            "missing required property 'freeze'",
        );
        let _ = fs::remove_file(&missing_path);

        // Enum/const drift.
        let mut drifted = build();
        mutate_enum(&mut drifted);
        let drift_path = unique_temp_path(&format!("{name}-enum-drift"));
        fs::write(&drift_path, serde_json::to_vec_pretty(&drifted).unwrap()).unwrap();
        assert!(
            verify(&drift_path).is_err(),
            "{name}: Rust adapter must reject enum/const drift"
        );
        assert_schema_rejects(schema_rel, &drift_path, "validation error:");
        let _ = fs::remove_file(&drift_path);
    }
}
