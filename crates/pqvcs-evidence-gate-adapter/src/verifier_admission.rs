//! JSON adapter for the task 2.100 verifier/admission checkpoint gate.
//!
//! The adapter parses one immutable packet and forwards exact facts to the
//! sans-I/O checkpoint comparator. It does not infer positive or mutant
//! evidence from process success, file presence, or a clean checkout.

use std::fs;
use std::path::Path;

use pqvcs_server_qualification::evidence_gate::FreezeTree;
use pqvcs_server_qualification::verifier_admission_checkpoint::{
    evaluate_verifier_admission_checkpoint, CheckpointCaseEvidence, CrossPlatformComparison,
    EvidencePlatform, MutantEvidence, PositiveEvidence, VerifierAdmissionPacket,
    VerifierAdmissionVerification,
};
use serde_json::Value;

use crate::{array, boolean, count, input, shape, text, AdapterError};

fn object<'a>(value: &'a Value, path: &str, key: &str) -> Result<&'a Value, AdapterError> {
    value
        .get(key)
        .filter(|value| value.is_object())
        .ok_or_else(|| shape(path, format!("missing object field {key}")))
}
fn require_keys(value: &Value, path: &str, keys: &[&str]) -> Result<(), AdapterError> {
    let object = value
        .as_object()
        .ok_or_else(|| shape(path, "expected object"))?;
    for key in object.keys() {
        if !keys.contains(&key.as_str()) {
            return Err(shape(path, format!("unexpected field {key}")));
        }
    }
    Ok(())
}
fn position(value: &Value, path: &str, key: &str) -> Result<u64, AdapterError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| shape(path, format!("missing nonnegative integer field {key}")))
}
fn parse_freeze<'a>(value: &'a Value, path: &str) -> Result<FreezeTree<'a>, AdapterError> {
    require_keys(value, path, &["commit", "tree"])?;
    Ok(FreezeTree {
        commit: text(value, path, "commit")?,
        tree: text(value, path, "tree")?,
    })
}
fn parse_platform(value: &Value, path: &str) -> Result<EvidencePlatform, AdapterError> {
    match text(value, path, "platform")? {
        "linux" => Ok(EvidencePlatform::Linux),
        "windows" => Ok(EvidencePlatform::Windows),
        other => Err(shape(path, format!("unsupported platform {other}"))),
    }
}
fn parse_positive<'a>(value: &'a Value, path: &str) -> Result<PositiveEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "selector",
            "platform",
            "comparison",
            "assertions",
            "artifact_sha256",
        ],
    )?;
    Ok(PositiveEvidence {
        selector: text(value, path, "selector")?,
        platform: parse_platform(value, path)?,
        comparison: text(value, path, "comparison")?,
        assertions: count(value, path, "assertions")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
    })
}
fn parse_mutant<'a>(value: &'a Value, path: &str) -> Result<MutantEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "mutant_id",
            "selector",
            "platform",
            "detected",
            "expected_error",
            "actual_error",
            "expected_position",
            "actual_position",
            "durable_state_before_sha256",
            "durable_state_after_sha256",
            "artifact_sha256",
        ],
    )?;
    Ok(MutantEvidence {
        mutant_id: text(value, path, "mutant_id")?,
        selector: text(value, path, "selector")?,
        platform: parse_platform(value, path)?,
        detected: boolean(value, path, "detected")?,
        expected_error: text(value, path, "expected_error")?,
        actual_error: text(value, path, "actual_error")?,
        expected_position: position(value, path, "expected_position")?,
        actual_position: position(value, path, "actual_position")?,
        durable_state_before_sha256: text(value, path, "durable_state_before_sha256")?,
        durable_state_after_sha256: text(value, path, "durable_state_after_sha256")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
    })
}
fn parse_comparison<'a>(
    value: &'a Value,
    path: &str,
) -> Result<CrossPlatformComparison<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "linux_artifact_sha256",
            "windows_artifact_sha256",
            "linux_output_sha256",
            "windows_output_sha256",
            "comparison",
        ],
    )?;
    Ok(CrossPlatformComparison {
        linux_artifact_sha256: text(value, path, "linux_artifact_sha256")?,
        windows_artifact_sha256: text(value, path, "windows_artifact_sha256")?,
        linux_output_sha256: text(value, path, "linux_output_sha256")?,
        windows_output_sha256: text(value, path, "windows_output_sha256")?,
        comparison: text(value, path, "comparison")?,
    })
}

struct CaseParts<'a> {
    case_id: &'a str,
    positive: PositiveEvidence<'a>,
    mutants: Vec<MutantEvidence<'a>>,
    cross_platform_comparison: Option<CrossPlatformComparison<'a>>,
}

impl<'a> CaseParts<'a> {
    fn evidence(&'a self) -> CheckpointCaseEvidence<'a> {
        CheckpointCaseEvidence {
            case_id: self.case_id,
            positive: self.positive,
            mutants: &self.mutants,
            cross_platform_comparison: self.cross_platform_comparison,
        }
    }
}

fn parse_case<'a>(value: &'a Value, path: &str) -> Result<CaseParts<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "case_id",
            "positive",
            "mutants",
            "cross_platform_comparison",
        ],
    )?;
    let positive = parse_positive(
        object(value, path, "positive")?,
        &format!("{path}.positive"),
    )?;
    let mut mutants = Vec::new();
    for (index, row) in array(value, path, "mutants")?.iter().enumerate() {
        let row_path = format!("{path}.mutants[{index}]");
        require_keys(
            row,
            &row_path,
            &[
                "mutant_id",
                "selector",
                "platform",
                "detected",
                "expected_error",
                "actual_error",
                "expected_position",
                "actual_position",
                "durable_state_before_sha256",
                "durable_state_after_sha256",
                "artifact_sha256",
            ],
        )?;
        mutants.push(parse_mutant(row, &row_path)?);
    }
    let cross_platform_comparison = if let Some(row) = value.get("cross_platform_comparison") {
        if !row.is_object() {
            return Err(shape(
                &format!("{path}.cross_platform_comparison"),
                "expected object",
            ));
        }
        Some(parse_comparison(
            row,
            &format!("{path}.cross_platform_comparison"),
        )?)
    } else {
        None
    };
    Ok(CaseParts {
        case_id: text(value, path, "case_id")?,
        positive,
        mutants,
        cross_platform_comparison,
    })
}

/// Parse and evaluate one immutable verifier/admission checkpoint packet.
pub fn verify_verifier_admission_packet(
    path: &Path,
    commit: &str,
    tree: &str,
) -> Result<VerifierAdmissionVerification, AdapterError> {
    let bytes = fs::read(path).map_err(|error| input(path, error))?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|error| input(path, error))?;
    require_keys(
        &value,
        "packet",
        &[
            "schema_version",
            "inventory_schema_version",
            "freeze",
            "cases",
        ],
    )?;
    let freeze = parse_freeze(object(&value, "packet", "freeze")?, "packet.freeze")?;
    let mut parts = Vec::new();
    for (index, row) in array(&value, "packet", "cases")?.iter().enumerate() {
        let row_path = format!("packet.cases[{index}]");
        parts.push(parse_case(row, &row_path)?);
    }
    let rows: Vec<_> = parts.iter().map(CaseParts::evidence).collect();
    let packet = VerifierAdmissionPacket {
        schema_version: text(&value, "packet", "schema_version")?,
        inventory_schema_version: text(&value, "packet", "inventory_schema_version")?,
        freeze,
        cases: &rows,
    };
    evaluate_verifier_admission_checkpoint(FreezeTree { commit, tree }, &packet)
        .map_err(AdapterError::VerifierAdmissionCheckpoint)
}
