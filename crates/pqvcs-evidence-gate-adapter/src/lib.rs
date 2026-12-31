//! Runner-side adapter for the M4 evidence-only gate.
//!
//! The adapter only parses immutable host artifacts and submits them to the
//! sans-I/O comparator. It does not treat command success, a clean checkout, or
//! artifact presence as evidence.

#![forbid(unsafe_code)]

use std::fmt;
use std::path::Path;

use pqvcs_server_qualification::evidence_gate::{
    evaluate_gate, EvidenceGateError, FreezeTree, FuzzFact, GateVerification, HostPlatform,
    LaneFact, LintFact, MutationArchive, MutationOutcome, NegativeCapabilityFact, PlatformEvidence,
    SelectorLane, GATE_SCHEMA_VERSION,
};
use serde_json::Value;

pub mod contract_vector;
pub mod final_unresolved_register;
pub mod hosted_policy;
pub mod independent_acceptance;
pub(crate) mod json_util;
pub mod m5_handoff;
pub mod portable;
mod portable_inventory_guard;
pub mod public_release;
mod strict_json;
#[cfg(test)]
mod strict_json_tests;
pub mod verifier_admission;

use crate::json_util::{
    array, boolean, count, object, parse_freeze, parse_host_platform, read_json_file, require_keys,
    shape, text,
};

/// Adapter failure.
#[derive(Debug)]
pub enum AdapterError {
    /// Filesystem or JSON parsing failed.
    Input(String),
    /// Artifact shape did not match the machine-readable schema.
    Shape(String),
    /// The sans-I/O evidence gate refused promotion.
    Gate(EvidenceGateError),
    /// The sans-I/O public release gate refused closure.
    PublicReleaseGate(pqvcs_server_qualification::public_release_gate::PublicReleaseError),
    /// The sans-I/O contract/vector checkpoint refused closure.
    Checkpoint(pqvcs_server_qualification::contract_vector_checkpoint::CheckpointError),
    /// The sans-I/O verifier/admission checkpoint gate refused closure.
    VerifierAdmissionCheckpoint(
        pqvcs_server_qualification::verifier_admission_checkpoint::VerifierAdmissionCheckpointError,
    ),
    /// The sans-I/O M5 handoff checker refused closure.
    M5Handoff(pqvcs_server_qualification::m5_handoff::M5HandoffError),
    /// The sans-I/O independent acceptance checker refused closure.
    IndependentAcceptance(
        pqvcs_server_qualification::independent_acceptance::IndependentAcceptanceError,
    ),
    /// The sans-I/O final unresolved-items register checker refused closure.
    FinalUnresolvedRegister(
        pqvcs_server_qualification::final_unresolved_register::FinalUnresolvedRegisterError,
    ),
    /// The sans-I/O hosted-policy boundary refused the authenticated facts.
    HostedPolicy(pqvcs_wire::hosted_policy::HostedPolicyError),
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(message) | Self::Shape(message) => write!(f, "{message}"),
            Self::Gate(error) => write!(f, "{error}"),
            Self::PublicReleaseGate(error) => write!(f, "{error}"),
            Self::Checkpoint(error) => write!(f, "{error}"),
            Self::VerifierAdmissionCheckpoint(error) => write!(f, "{error}"),
            Self::M5Handoff(error) => write!(f, "{error}"),
            Self::IndependentAcceptance(error) => write!(f, "{error}"),
            Self::FinalUnresolvedRegister(error) => write!(f, "{error}"),
            Self::HostedPolicy(error) => write!(f, "{error}"),
        }
    }
}
impl std::error::Error for AdapterError {}

fn lane(value: &Value) -> Result<SelectorLane, AdapterError> {
    match text(value, "lanes", "lane")? {
        "inventory" => Ok(SelectorLane::Inventory),
        "default" => Ok(SelectorLane::Default),
        "no-default-backend" => Ok(SelectorLane::NoDefaultBackend),
        "e5" => Ok(SelectorLane::E5),
        "fault-injection" => Ok(SelectorLane::FaultInjection),
        "production-refusals" => Ok(SelectorLane::ProductionRefusals),
        other => Err(shape(
            "lanes[].lane",
            format!("unsupported selector lane {other}"),
        )),
    }
}

struct EvidenceParts<'a> {
    schema_version: &'a str,
    platform: HostPlatform,
    freeze: FreezeTree<'a>,
    lanes: Vec<LaneFact<'a>>,
    lint: LintFact<'a>,
    negative_capability: NegativeCapabilityFact<'a>,
    fuzz: Vec<FuzzFact<'a>>,
    mutation_schema: &'a str,
    mutation_archive_sha256: &'a str,
    mutations: Vec<MutationOutcome<'a>>,
}

impl<'a> EvidenceParts<'a> {
    fn evidence(&'a self) -> PlatformEvidence<'a> {
        PlatformEvidence {
            schema_version: self.schema_version,
            platform: self.platform,
            freeze: self.freeze,
            lanes: &self.lanes,
            fault_feature_lint: self.lint,
            production_negative_capability: self.negative_capability,
            fuzz_targets: &self.fuzz,
            mutation_archive: MutationArchive {
                schema_version: self.mutation_schema,
                archive_sha256: self.mutation_archive_sha256,
                outcomes: &self.mutations,
            },
        }
    }
}

fn parse_parts(value: &Value) -> Result<EvidenceParts<'_>, AdapterError> {
    require_keys(
        value,
        "packet",
        &[
            "schema_version",
            "platform",
            "freeze",
            "lanes",
            "fault_feature_lint",
            "production_negative_capability",
            "fuzz_targets",
            "mutation_archive",
        ],
    )?;
    let freeze_value = object(value, "packet", "freeze")?;
    let freeze = parse_freeze(freeze_value, "freeze")?;
    let mut lanes_out = Vec::new();
    for row in array(value, "lanes", "lanes")? {
        require_keys(
            row,
            "lanes[]",
            &[
                "lane",
                "listed",
                "executed",
                "passed",
                "comparison",
                "artifact_sha256",
            ],
        )?;
        lanes_out.push(LaneFact {
            lane: lane(row)?,
            listed: count(row, "lanes[]", "listed")?,
            executed: count(row, "lanes[]", "executed")?,
            passed: count(row, "lanes[]", "passed")?,
            comparison: text(row, "lanes[]", "comparison")?,
            artifact_sha256: text(row, "lanes[]", "artifact_sha256")?,
        });
    }
    let lint_value = object(value, "packet", "fault_feature_lint")?;
    require_keys(
        lint_value,
        "fault_feature_lint",
        &["command", "exit_code", "artifact_sha256"],
    )?;
    let exit_code = lint_value
        .get("exit_code")
        .and_then(Value::as_i64)
        .and_then(|n| i32::try_from(n).ok())
        .ok_or_else(|| shape("fault_feature_lint", "missing integer field exit_code"))?;
    let negative_value = object(value, "packet", "production_negative_capability")?;
    require_keys(
        negative_value,
        "production_negative_capability",
        &["feature_refusals", "startup_refusals", "artifact_sha256"],
    )?;
    let negative_capability = NegativeCapabilityFact {
        feature_refusals: count(
            negative_value,
            "production_negative_capability",
            "feature_refusals",
        )?,
        startup_refusals: count(
            negative_value,
            "production_negative_capability",
            "startup_refusals",
        )?,
        artifact_sha256: text(
            negative_value,
            "production_negative_capability",
            "artifact_sha256",
        )?,
    };
    let mut fuzz_out = Vec::new();
    for row in array(value, "fuzz_targets", "fuzz_targets")? {
        require_keys(
            row,
            "fuzz_targets[]",
            &["target", "compiled", "smoke_cases", "artifact_sha256"],
        )?;
        fuzz_out.push(FuzzFact {
            fuzz_target: text(row, "fuzz_targets[]", "target")?,
            compiled: boolean(row, "fuzz_targets[]", "compiled")?,
            smoke_cases: count(row, "fuzz_targets[]", "smoke_cases")?,
            artifact_sha256: text(row, "fuzz_targets[]", "artifact_sha256")?,
        });
    }
    let archive = object(value, "packet", "mutation_archive")?;
    require_keys(
        archive,
        "mutation_archive",
        &["schema_version", "archive_sha256", "outcomes"],
    )?;
    let mut mutations_out = Vec::new();
    for row in array(archive, "mutation_archive", "outcomes")? {
        require_keys(
            row,
            "mutation_archive.outcomes[]",
            &["case_id", "detected", "artifact_sha256"],
        )?;
        mutations_out.push(MutationOutcome {
            case_id: text(row, "mutation_archive.outcomes[]", "case_id")?,
            detected: boolean(row, "mutation_archive.outcomes[]", "detected")?,
            artifact_sha256: text(row, "mutation_archive.outcomes[]", "artifact_sha256")?,
        });
    }
    Ok(EvidenceParts {
        schema_version: text(value, "schema_version", "schema_version")?,
        platform: parse_host_platform(value, "platform")?,
        freeze,
        lanes: lanes_out,
        lint: LintFact {
            command: text(lint_value, "fault_feature_lint", "command")?,
            exit_code,
            artifact_sha256: text(lint_value, "fault_feature_lint", "artifact_sha256")?,
        },
        negative_capability,
        fuzz: fuzz_out,
        mutation_schema: text(archive, "mutation_archive", "schema_version")?,
        mutation_archive_sha256: text(archive, "mutation_archive", "archive_sha256")?,
        mutations: mutations_out,
    })
}

fn read_json(dir: &Path, platform: HostPlatform) -> Result<Value, AdapterError> {
    let path = dir.join(format!("{}.json", platform.id()));
    read_json_file(&path)
}

/// Validate already-parsed Linux and Windows platform evidence values against
/// the exact externally supplied freeze object IDs.
pub fn verify_artifact_values(
    linux: &Value,
    windows: &Value,
    commit: &str,
    tree: &str,
) -> Result<GateVerification, AdapterError> {
    let linux_parts = parse_parts(linux)?;
    let windows_parts = parse_parts(windows)?;
    let linux = linux_parts.evidence();
    let windows = windows_parts.evidence();
    evaluate_gate(
        GATE_SCHEMA_VERSION,
        FreezeTree { commit, tree },
        &[linux, windows],
    )
    .map_err(AdapterError::Gate)
}

/// Validate `linux.json` and `windows.json` in an artifact directory against
/// the exact externally supplied freeze object IDs.
pub fn verify_artifact_dir(
    dir: &Path,
    commit: &str,
    tree: &str,
) -> Result<GateVerification, AdapterError> {
    let linux_json = read_json(dir, HostPlatform::Linux)?;
    let windows_json = read_json(dir, HostPlatform::Windows)?;
    verify_artifact_values(&linux_json, &windows_json, commit, tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_qualification::decoder_corpus::m4_decoder_corpus_ref;
    use pqvcs_server_qualification::e5_test_inventory::m4_e5_test_inventory_ref;
    use serde_json::json;

    const SHA40A: &str = "0123456789abcdef0123456789abcdef01234567";
    const SHA40B: &str = "89abcdef0123456789abcdef0123456789abcdef";
    const SHA64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn host_json(platform: &str) -> Value {
        let lanes = SelectorLane::all().into_iter().map(|lane| json!({"lane":lane.id(),"listed":3,"executed":3,"passed":3,"comparison":"exact-pass","artifact_sha256":SHA64})).collect::<Vec<_>>();
        let fuzz = m4_decoder_corpus_ref().unwrap().targets().map(|(_, target)| json!({"target":target.fuzz_target,"compiled":true,"smoke_cases":1,"artifact_sha256":SHA64})).collect::<Vec<_>>();
        let mut outcomes = Vec::new();
        for (_, feature) in m4_e5_test_inventory_ref().unwrap().features() {
            for case in &feature.cases {
                if case.polarity.counts_mutant() {
                    outcomes.push(json!({"case_id":format!("{}/{}",feature.feature,case.case),"detected":true,"artifact_sha256":SHA64}));
                }
            }
        }
        json!({
            "schema_version":"m4-evidence-gate-platform/v1",
            "platform":platform,
            "freeze":{"commit":SHA40A,"tree":SHA40B},
            "lanes":lanes,
            "fault_feature_lint":{"command":"cargo clippy --locked -p pqvcs-cli --all-targets --features fault-injection -- -D warnings","exit_code":0,"artifact_sha256":SHA64},
            "production_negative_capability":{"feature_refusals":1,"startup_refusals":1,"artifact_sha256":SHA64},
            "fuzz_targets":fuzz,
            "mutation_archive":{"schema_version":"m4-mutation-outcomes/v1","archive_sha256":SHA64,"outcomes":outcomes}
        })
    }

    #[test]
    fn parses_and_gate_validates_synthetic_host_pair() {
        let linux_json = host_json("linux");
        let windows_json = host_json("windows");
        let linux_parts = parse_parts(&linux_json).unwrap();
        let windows_parts = parse_parts(&windows_json).unwrap();
        let verified = evaluate_gate(
            GATE_SCHEMA_VERSION,
            FreezeTree {
                commit: SHA40A,
                tree: SHA40B,
            },
            &[linux_parts.evidence(), windows_parts.evidence()],
        )
        .unwrap();
        assert_eq!(verified.hosts, 2);
        assert_eq!(verified.lanes, 12);
    }

    #[test]
    fn artifact_directory_roundtrip_validates_linux_and_windows_files() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-evidence-gate-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("linux.json"),
            serde_json::to_vec_pretty(&host_json("linux")).unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.join("windows.json"),
            serde_json::to_vec_pretty(&host_json("windows")).unwrap(),
        )
        .unwrap();
        let verified = verify_artifact_dir(&dir, SHA40A, SHA40B).unwrap();
        assert_eq!(verified.hosts, 2);
        let _ = std::fs::remove_file(dir.join("linux.json"));
        let _ = std::fs::remove_file(dir.join("windows.json"));
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn malformed_shape_is_an_input_refusal_before_gate_evaluation() {
        let bad = json!({"schema_version":"m4-evidence-gate-platform/v1"});
        assert!(matches!(parse_parts(&bad), Err(AdapterError::Shape(_))));
    }

    #[test]
    fn parse_parts_rejects_unexpected_fields_at_all_eight_object_levels() {
        type Mutator = fn(&mut Value);
        let cases: [(&str, &str, Mutator); 8] = [
            ("root", "packet: unexpected field unexpected", |v| {
                v["unexpected"] = json!(true);
            }),
            ("freeze", "freeze: unexpected field unexpected", |v| {
                v["freeze"]["unexpected"] = json!(true);
            }),
            ("lanes[]", "lanes[]: unexpected field unexpected", |v| {
                v["lanes"][0]["unexpected"] = json!(true);
            }),
            (
                "fault_feature_lint",
                "fault_feature_lint: unexpected field unexpected",
                |v| {
                    v["fault_feature_lint"]["unexpected"] = json!(true);
                },
            ),
            (
                "production_negative_capability",
                "production_negative_capability: unexpected field unexpected",
                |v| {
                    v["production_negative_capability"]["unexpected"] = json!(true);
                },
            ),
            (
                "fuzz_targets[]",
                "fuzz_targets[]: unexpected field unexpected",
                |v| {
                    v["fuzz_targets"][0]["unexpected"] = json!(true);
                },
            ),
            (
                "mutation_archive",
                "mutation_archive: unexpected field unexpected",
                |v| {
                    v["mutation_archive"]["unexpected"] = json!(true);
                },
            ),
            (
                "mutation_archive.outcomes[]",
                "mutation_archive.outcomes[]: unexpected field unexpected",
                |v| {
                    v["mutation_archive"]["outcomes"][0]["unexpected"] = json!(true);
                },
            ),
        ];

        let base = host_json("linux");
        for (level, expected_msg, mutate) in cases {
            let mut packet = base.clone();
            mutate(&mut packet);
            let err = match parse_parts(&packet) {
                Ok(_) => panic!("level {level} should have rejected unexpected field"),
                Err(err) => err,
            };
            assert!(
                matches!(err, AdapterError::Shape(_)),
                "level {level} should return Shape error, got {err:?}"
            );
            assert_eq!(
                err.to_string(),
                expected_msg,
                "level {level} returned unexpected error message"
            );
        }
    }

    #[test]
    fn verify_artifact_dir_rejects_duplicate_json_keys() {
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-evidence-gate-dup-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let linux_raw = serde_json::to_string(&host_json("linux")).unwrap();
        let inserted = linux_raw.replacen(
            r#""platform":"linux""#,
            r#""platform":"windows","platform":"linux""#,
            1,
        );
        assert_ne!(linux_raw, inserted);
        std::fs::write(dir.join("linux.json"), inserted).unwrap();
        let win = serde_json::to_vec_pretty(&host_json("windows")).unwrap();
        std::fs::write(dir.join("windows.json"), win).unwrap();
        let err = verify_artifact_dir(&dir, SHA40A, SHA40B).unwrap_err();
        assert!(matches!(err, AdapterError::Input(_)));
        assert!(
            err.to_string().contains("duplicate object key"),
            "unexpected error: {err}"
        );
        let _ = std::fs::remove_file(dir.join("linux.json"));
        let _ = std::fs::remove_file(dir.join("windows.json"));
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn linux_check_invokes_the_nonexecutable_evidence_runner_through_bash() {
        let scripts = [
            include_str!("../../../scripts/check.sh"),
            include_str!("../../../scripts/check_sh/ci_modes.sh"),
            include_str!("../../../scripts/check_sh/local_run.sh"),
        ];
        assert!(scripts.iter().any(|s| s.contains(
            "step \"evidence-only gate artifact validation\" bash scripts/evidence-gate.sh"
        )));
        assert!(scripts.iter().all(|s| !s
            .contains("step \"evidence-only gate artifact validation\" scripts/evidence-gate.sh")));
    }
}
