//! JSON adapter for the task 8.4 public release evidence gate.
//!
//! The adapter parses one immutable packet and forwards exact facts to the
//! sans-I/O gate. It does not execute counsel review, perform trademark
//! clearance, scan source, or infer those facts from files being present.

use std::fs;
use std::path::Path;

use pqvcs_server_qualification::evidence_gate::{FreezeTree, HostPlatform};
use pqvcs_server_qualification::public_release_gate::{
    evaluate_public_release_gate, ApprovedSignoff, EvidenceGateCompletion, FullVerifierCompletion,
    NamingHoldEvidence, NamingHoldState, NamingLift, PlatformProvenance, PublicReleasePacket,
    PublicReleaseVerification, SignoffDecision, SignoffEvidence, SignoffKind, SourceSanitization,
};
use serde_json::Value;

use crate::{array, boolean, count, input, shape, text, AdapterError};

fn object<'a>(value: &'a Value, path: &str, key: &str) -> Result<&'a Value, AdapterError> {
    value
        .get(key)
        .filter(|value| value.is_object())
        .ok_or_else(|| shape(path, format!("missing object field {key}")))
}
fn count_u64(value: &Value, path: &str, key: &str) -> Result<u64, AdapterError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| shape(path, format!("missing nonnegative integer field {key}")))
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
fn parse_freeze<'a>(value: &'a Value, path: &str) -> Result<FreezeTree<'a>, AdapterError> {
    require_keys(value, path, &["commit", "tree"])?;
    Ok(FreezeTree {
        commit: text(value, path, "commit")?,
        tree: text(value, path, "tree")?,
    })
}
fn parse_platform_kind(value: &Value, path: &str) -> Result<HostPlatform, AdapterError> {
    match text(value, path, "platform")? {
        "linux" => Ok(HostPlatform::Linux),
        "windows" => Ok(HostPlatform::Windows),
        other => Err(shape(path, format!("unsupported platform {other}"))),
    }
}
fn parse_signoff_kind(value: &Value, path: &str) -> Result<SignoffKind, AdapterError> {
    match text(value, path, "kind")? {
        "legal-counsel" => Ok(SignoffKind::LegalCounsel),
        "release-clearance" => Ok(SignoffKind::ReleaseClearance),
        other => Err(shape(path, format!("unsupported signoff kind {other}"))),
    }
}

fn parse_evidence_gate<'a>(
    value: &'a Value,
    path: &str,
) -> Result<EvidenceGateCompletion<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "artifact_sha256",
            "report_sha256",
            "comparison",
            "hosts",
            "tests",
            "mutations",
        ],
    )?;
    Ok(EvidenceGateCompletion {
        artifact_sha256: text(value, path, "artifact_sha256")?,
        report_sha256: text(value, path, "report_sha256")?,
        comparison: text(value, path, "comparison")?,
        hosts: count(value, path, "hosts")?,
        tests: count(value, path, "tests")?,
        mutations: count(value, path, "mutations")?,
    })
}
fn parse_full_verifier<'a>(
    value: &'a Value,
    path: &str,
) -> Result<FullVerifierCompletion<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "manifest_sha256",
            "report_sha256",
            "status",
            "positive_vectors",
            "negative_vectors",
        ],
    )?;
    Ok(FullVerifierCompletion {
        manifest_sha256: text(value, path, "manifest_sha256")?,
        report_sha256: text(value, path, "report_sha256")?,
        status: text(value, path, "status")?,
        positive_vectors: count(value, path, "positive_vectors")?,
        negative_vectors: count(value, path, "negative_vectors")?,
    })
}
fn parse_platform_row<'a>(
    value: &'a Value,
    path: &str,
) -> Result<PlatformProvenance<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "platform",
            "freeze",
            "producer_identity",
            "producer_key_id",
            "independence_verified",
            "artifact_sha256",
            "source_archive_sha256",
            "evidence_gate",
            "full_verifier",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let evidence_gate = object(value, path, "evidence_gate")?;
    let full_verifier = object(value, path, "full_verifier")?;
    Ok(PlatformProvenance {
        schema_version: text(value, path, "schema_version")?,
        platform: parse_platform_kind(value, path)?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        producer_identity: text(value, path, "producer_identity")?,
        producer_key_id: text(value, path, "producer_key_id")?,
        independence_verified: boolean(value, path, "independence_verified")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        source_archive_sha256: text(value, path, "source_archive_sha256")?,
        evidence_gate: parse_evidence_gate(evidence_gate, &format!("{path}.evidence_gate"))?,
        full_verifier: parse_full_verifier(full_verifier, &format!("{path}.full_verifier"))?,
    })
}
fn parse_sanitization<'a>(
    value: &'a Value,
    path: &str,
) -> Result<SourceSanitization<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "source_archive_sha256",
            "scanner_identity",
            "scanner_key_id",
            "scanner_independence_verified",
            "rule_manifest_sha256",
            "report_sha256",
            "verdict",
            "coverage",
            "scanned_bytes",
            "skipped_bytes",
            "tier1_findings",
            "tier2_findings",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    Ok(SourceSanitization {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        source_archive_sha256: text(value, path, "source_archive_sha256")?,
        scanner_identity: text(value, path, "scanner_identity")?,
        scanner_key_id: text(value, path, "scanner_key_id")?,
        scanner_independence_verified: boolean(value, path, "scanner_independence_verified")?,
        rule_manifest_sha256: text(value, path, "rule_manifest_sha256")?,
        report_sha256: text(value, path, "report_sha256")?,
        verdict: text(value, path, "verdict")?,
        coverage: text(value, path, "coverage")?,
        scanned_bytes: count_u64(value, path, "scanned_bytes")?,
        skipped_bytes: count_u64(value, path, "skipped_bytes")?,
        tier1_findings: count(value, path, "tier1_findings")?,
        tier2_findings: count(value, path, "tier2_findings")?,
    })
}
fn parse_signoff_decision<'a>(
    value: &'a Value,
    path: &str,
) -> Result<SignoffDecision<'a>, AdapterError> {
    match text(value, path, "status")? {
        "pending" => {
            require_keys(value, path, &["status"])?;
            Ok(SignoffDecision::Pending)
        }
        "refused" => {
            require_keys(
                value,
                path,
                &["status", "signer_identity", "decision_sha256"],
            )?;
            Ok(SignoffDecision::Refused {
                signer_identity: text(value, path, "signer_identity")?,
                decision_sha256: text(value, path, "decision_sha256")?,
            })
        }
        "approved" => {
            require_keys(
                value,
                path,
                &[
                    "status",
                    "signer_identity",
                    "signer_key_id",
                    "decision_sha256",
                    "human_signer_verified",
                    "exact_scope_verified",
                    "independent_of_release_producers",
                ],
            )?;
            Ok(SignoffDecision::Approved(ApprovedSignoff {
                signer_identity: text(value, path, "signer_identity")?,
                signer_key_id: text(value, path, "signer_key_id")?,
                decision_sha256: text(value, path, "decision_sha256")?,
                human_signer_verified: boolean(value, path, "human_signer_verified")?,
                exact_scope_verified: boolean(value, path, "exact_scope_verified")?,
                independent_of_release_producers: boolean(
                    value,
                    path,
                    "independent_of_release_producers",
                )?,
            }))
        }
        other => Err(shape(path, format!("unsupported signoff decision {other}"))),
    }
}
fn parse_signoff_row<'a>(
    value: &'a Value,
    path: &str,
) -> Result<SignoffEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "kind",
            "freeze",
            "evidence_manifest_sha256",
            "artifact_sha256",
            "decision",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let decision = object(value, path, "decision")?;
    Ok(SignoffEvidence {
        schema_version: text(value, path, "schema_version")?,
        kind: parse_signoff_kind(value, path)?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        evidence_manifest_sha256: text(value, path, "evidence_manifest_sha256")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        decision: parse_signoff_decision(decision, &format!("{path}.decision"))?,
    })
}
fn parse_naming_state<'a>(
    value: &'a Value,
    path: &str,
) -> Result<NamingHoldState<'a>, AdapterError> {
    match text(value, path, "status")? {
        "active" => {
            require_keys(value, path, &["status"])?;
            Ok(NamingHoldState::Active)
        }
        "lifted" => {
            require_keys(
                value,
                path,
                &[
                    "status",
                    "decision_sha256",
                    "legal_counsel_decision_sha256",
                    "lifted_by",
                    "human_signoff_verified",
                    "exact_scope_verified",
                ],
            )?;
            Ok(NamingHoldState::Lifted(NamingLift {
                decision_sha256: text(value, path, "decision_sha256")?,
                legal_counsel_decision_sha256: text(value, path, "legal_counsel_decision_sha256")?,
                lifted_by: text(value, path, "lifted_by")?,
                human_signoff_verified: boolean(value, path, "human_signoff_verified")?,
                exact_scope_verified: boolean(value, path, "exact_scope_verified")?,
            }))
        }
        other => Err(shape(
            path,
            format!("unsupported naming hold state {other}"),
        )),
    }
}
fn parse_naming_hold<'a>(
    value: &'a Value,
    path: &str,
) -> Result<NamingHoldEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "evidence_manifest_sha256",
            "artifact_sha256",
            "state",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let state = object(value, path, "state")?;
    Ok(NamingHoldEvidence {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        evidence_manifest_sha256: text(value, path, "evidence_manifest_sha256")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        state: parse_naming_state(state, &format!("{path}.state"))?,
    })
}

#[derive(Debug)]
struct PacketParts<'a> {
    schema_version: &'a str,
    publication_rights: &'a str,
    freeze: FreezeTree<'a>,
    evidence_manifest_sha256: &'a str,
    source_archive_sha256: &'a str,
    platforms: Vec<PlatformProvenance<'a>>,
    sanitization: SourceSanitization<'a>,
    signoffs: Vec<SignoffEvidence<'a>>,
    naming_hold: NamingHoldEvidence<'a>,
}
impl<'a> PacketParts<'a> {
    fn packet(&'a self) -> PublicReleasePacket<'a> {
        PublicReleasePacket {
            schema_version: self.schema_version,
            publication_rights: self.publication_rights,
            freeze: self.freeze,
            evidence_manifest_sha256: self.evidence_manifest_sha256,
            source_archive_sha256: self.source_archive_sha256,
            platform_provenance: &self.platforms,
            source_sanitization: self.sanitization,
            signoffs: &self.signoffs,
            naming_hold: self.naming_hold,
        }
    }
}

fn parse_packet_parts(value: &Value) -> Result<PacketParts<'_>, AdapterError> {
    require_keys(
        value,
        "packet",
        &[
            "schema_version",
            "publication_rights",
            "freeze",
            "evidence_manifest_sha256",
            "source_archive_sha256",
            "platform_provenance",
            "source_sanitization",
            "signoffs",
            "naming_hold",
        ],
    )?;
    let freeze = object(value, "packet", "freeze")?;
    let mut platforms = Vec::new();
    for (index, row) in array(value, "packet", "platform_provenance")?
        .iter()
        .enumerate()
    {
        platforms.push(parse_platform_row(
            row,
            &format!("packet.platform_provenance[{index}]"),
        )?);
    }
    let sanitization = object(value, "packet", "source_sanitization")?;
    let mut signoffs = Vec::new();
    for (index, row) in array(value, "packet", "signoffs")?.iter().enumerate() {
        signoffs.push(parse_signoff_row(
            row,
            &format!("packet.signoffs[{index}]"),
        )?);
    }
    let naming_hold = object(value, "packet", "naming_hold")?;
    Ok(PacketParts {
        schema_version: text(value, "packet", "schema_version")?,
        publication_rights: text(value, "packet", "publication_rights")?,
        freeze: parse_freeze(freeze, "packet.freeze")?,
        evidence_manifest_sha256: text(value, "packet", "evidence_manifest_sha256")?,
        source_archive_sha256: text(value, "packet", "source_archive_sha256")?,
        platforms,
        sanitization: parse_sanitization(sanitization, "packet.source_sanitization")?,
        signoffs,
        naming_hold: parse_naming_hold(naming_hold, "packet.naming_hold")?,
    })
}

/// Parse and evaluate one immutable public-release evidence packet against
/// exact externally supplied freeze object IDs.
pub fn verify_public_release_packet(
    path: &Path,
    commit: &str,
    tree: &str,
) -> Result<PublicReleaseVerification, AdapterError> {
    let bytes = fs::read(path).map_err(|error| input(path, error))?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|error| input(path, error))?;
    let parts = parse_packet_parts(&value)?;
    evaluate_public_release_gate(FreezeTree { commit, tree }, &parts.packet())
        .map_err(AdapterError::PublicReleaseGate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const TREE: &str = "89abcdef0123456789abcdef0123456789abcdef";
    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn unknown_shape_fields_are_rejected_before_gate_evaluation() {
        let mut value = json!({
            "schema_version":"m4-public-release-packet/v1",
            "publication_rights":"none-implied",
            "freeze":{"commit":COMMIT,"tree":TREE},
            "evidence_manifest_sha256":SHA_A,
            "source_archive_sha256":SHA_B,
            "platform_provenance":[],
            "source_sanitization":{},
            "signoffs":[],
            "naming_hold":{}
        });
        value["unexpected"] = json!(true);
        let error = parse_packet_parts(&value).unwrap_err();
        assert!(error.to_string().contains("unexpected field unexpected"));
    }

    #[test]
    fn pending_signoff_shape_is_explicit_and_not_approved() {
        let decision = json!({"status":"pending"});
        assert_eq!(
            parse_signoff_decision(&decision, "decision").unwrap(),
            SignoffDecision::Pending
        );
        let with_proof = json!({"status":"pending","signer_identity":"automation"});
        assert!(parse_signoff_decision(&with_proof, "decision").is_err());
    }
}
