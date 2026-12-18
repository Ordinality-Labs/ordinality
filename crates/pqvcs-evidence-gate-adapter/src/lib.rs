//! Runner-side adapter for the M4 evidence-only gate.
//!
//! The adapter only parses immutable host artifacts and submits them to the
//! sans-I/O comparator. It does not treat command success, a clean checkout, or
//! artifact presence as evidence.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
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
pub mod m5_handoff;
pub mod portable;
pub mod public_release;
mod strict_json;
pub mod verifier_admission;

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
    HostedPolicy(pqvcs_server_core::hosted_policy::HostedPolicyError),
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

pub(crate) fn input(path: &Path, error: impl fmt::Display) -> AdapterError {
    AdapterError::Input(format!("{}: {error}", path.display()))
}
pub(crate) fn shape(path: &str, message: impl fmt::Display) -> AdapterError {
    AdapterError::Shape(format!("{path}: {message}"))
}
fn text<'a>(value: &'a Value, path: &str, key: &str) -> Result<&'a str, AdapterError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| shape(path, format!("missing string field {key}")))
}
pub(crate) fn count(value: &Value, path: &str, key: &str) -> Result<usize, AdapterError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| shape(path, format!("missing nonnegative integer field {key}")))
}
pub(crate) fn boolean(value: &Value, path: &str, key: &str) -> Result<bool, AdapterError> {
    value
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| shape(path, format!("missing boolean field {key}")))
}
fn array<'a>(value: &'a Value, path: &str, key: &str) -> Result<&'a [Value], AdapterError> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| shape(path, format!("missing array field {key}")))
}
fn platform(value: &Value) -> Result<HostPlatform, AdapterError> {
    match text(value, "platform", "platform")? {
        "linux" => Ok(HostPlatform::Linux),
        "windows" => Ok(HostPlatform::Windows),
        other => Err(shape("platform", format!("unsupported platform {other}"))),
    }
}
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
    let freeze_value = value
        .get("freeze")
        .ok_or_else(|| shape("freeze", "missing object"))?;
    let mut lanes_out = Vec::new();
    for row in array(value, "lanes", "lanes")? {
        lanes_out.push(LaneFact {
            lane: lane(row)?,
            listed: count(row, "lanes[]", "listed")?,
            executed: count(row, "lanes[]", "executed")?,
            passed: count(row, "lanes[]", "passed")?,
            comparison: text(row, "lanes[]", "comparison")?,
            artifact_sha256: text(row, "lanes[]", "artifact_sha256")?,
        });
    }
    let lint_value = value
        .get("fault_feature_lint")
        .ok_or_else(|| shape("fault_feature_lint", "missing object"))?;
    let exit_code = lint_value
        .get("exit_code")
        .and_then(Value::as_i64)
        .and_then(|n| i32::try_from(n).ok())
        .ok_or_else(|| shape("fault_feature_lint", "missing integer field exit_code"))?;
    let negative_value = value
        .get("production_negative_capability")
        .ok_or_else(|| shape("production_negative_capability", "missing object"))?;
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
        fuzz_out.push(FuzzFact {
            fuzz_target: text(row, "fuzz_targets[]", "target")?,
            compiled: boolean(row, "fuzz_targets[]", "compiled")?,
            smoke_cases: count(row, "fuzz_targets[]", "smoke_cases")?,
            artifact_sha256: text(row, "fuzz_targets[]", "artifact_sha256")?,
        });
    }
    let archive = value
        .get("mutation_archive")
        .ok_or_else(|| shape("mutation_archive", "missing object"))?;
    let mut mutations_out = Vec::new();
    for row in array(archive, "mutation_archive", "outcomes")? {
        mutations_out.push(MutationOutcome {
            case_id: text(row, "mutation_archive.outcomes[]", "case_id")?,
            detected: boolean(row, "mutation_archive.outcomes[]", "detected")?,
            artifact_sha256: text(row, "mutation_archive.outcomes[]", "artifact_sha256")?,
        });
    }
    Ok(EvidenceParts {
        schema_version: text(value, "schema_version", "schema_version")?,
        platform: platform(value)?,
        freeze: FreezeTree {
            commit: text(freeze_value, "freeze", "commit")?,
            tree: text(freeze_value, "freeze", "tree")?,
        },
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
    let bytes = fs::read(&path).map_err(|error| input(&path, error))?;
    serde_json::from_slice(&bytes).map_err(|error| input(&path, error))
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
    let linux_parts = parse_parts(&linux_json)?;
    let windows_parts = parse_parts(&windows_json)?;
    let linux = linux_parts.evidence();
    let windows = windows_parts.evidence();
    evaluate_gate(
        GATE_SCHEMA_VERSION,
        FreezeTree { commit, tree },
        &[linux, windows],
    )
    .map_err(AdapterError::Gate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_qualification::decoder_corpus::m4_decoder_corpus;
    use pqvcs_server_qualification::e5_test_inventory::m4_e5_test_inventory;
    use serde_json::json;

    const SHA40A: &str = "0123456789abcdef0123456789abcdef01234567";
    const SHA40B: &str = "89abcdef0123456789abcdef0123456789abcdef";
    const SHA64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn host_json(platform: &str) -> Value {
        let lanes = SelectorLane::all().into_iter().map(|lane| json!({"lane":lane.id(),"listed":3,"executed":3,"passed":3,"comparison":"exact-pass","artifact_sha256":SHA64})).collect::<Vec<_>>();
        let fuzz = m4_decoder_corpus().unwrap().targets().map(|(_, target)| json!({"target":target.fuzz_target,"compiled":true,"smoke_cases":1,"artifact_sha256":SHA64})).collect::<Vec<_>>();
        let mut outcomes = Vec::new();
        for (_, feature) in m4_e5_test_inventory().unwrap().features() {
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
    fn linux_check_invokes_the_nonexecutable_evidence_runner_through_bash() {
        const CHECK_SH: &str = include_str!("../../../scripts/check.sh");
        assert!(CHECK_SH.contains(
            "step \"evidence-only gate artifact validation\" bash scripts/evidence-gate.sh"
        ));
        assert!(!CHECK_SH
            .contains("step \"evidence-only gate artifact validation\" scripts/evidence-gate.sh"));
    }
}
