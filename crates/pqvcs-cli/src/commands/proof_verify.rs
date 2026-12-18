//! Offline proof verification command.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::crypto::{KeyId, PublicKey, SigAlgorithm, Signature, MLDSA87_SIGNATURE_LEN};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::identity::{delegation_covers, verify_delegation};
use pqvcs_kernel::record::{
    verify_warrant_device_signature, warrant_object_id, ActionRecord, AgentChangeWarrant,
    DelegationRecord, Payload, PublicKeyFile, SignedRecord, StoredRecord,
};
use pqvcs_server_core::capsule;
use pqvcs_server_core::change_proof::{
    evaluate_pcc, sha384, IncompleteProof, MissingDependency, PccAuthorizationFacts, PccDecision,
    PccDecisionOutcome, PccDurabilityFacts, PccDurabilityOutcome, PccEvaluation,
    PccEvaluationInput, PccEvidenceCategory, PccIntegrationEvaluation, PccPolicyEvaluation,
    PccPublicationFacts, PccPublicationOutcome, PccRefusal, PccWarrantDecision, ProofDigests,
    ProofEnvelope, ProofVerdict, RecordKind, RefusalCode, PCC_MAX_PATHS,
};
use pqvcs_server_core::hard_authorization::PolicyDecision;
use pqvcs_server_core::merge::{merge3, MergeLimits, MergeOutcome, TreeSnapshot};
use pqvcs_server_core::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};
use pqvcs_server_core::policy::Policy;
use pqvcs_server_core::proof_composition::{
    ProofCompositionObservations, ProofCompositionRequirements, ProofSection, ProofSubjectPin,
    ValidatedProofSection,
};
use pqvcs_server_core::verify::{
    AuthorizationStatus, FreshnessStatus, IntegrityStatus, StrictWitnessStatus, TimeTier,
    VerifierStatus, WitnessQuorumStatus,
};

use crate::error::CliError;
use crate::json::Json;

/// Arguments for the proof verifier.
#[derive(Debug, Args)]
pub struct ProofVerifyArgs {
    /// Canonical .ocp proof bundle.
    pub path: PathBuf,
    /// Optional read-only repository path (supplies read-only signer trust anchors).
    #[arg(long = "repo")]
    pub repo: Option<PathBuf>,
    /// Explicit read-only trust anchor public key file or directory (`pqvcs/publickey/v1`).
    #[arg(long = "trust-anchor", value_name = "PATH")]
    pub trust_anchors: Vec<PathBuf>,
    /// Explicit read-only content-addressed object root.
    #[arg(long = "object-root", value_name = "PATH")]
    pub object_roots: Vec<PathBuf>,
    /// Logical evaluation time for warrant predicates.
    #[arg(long)]
    pub evaluation_time: Option<u64>,
    /// Emit the stable JSON result projection.
    #[arg(long)]
    pub json: bool,
}

const CONTRACT: &str = "pqvcs/read-only-verifier-contract/v1";
const RESULT_SCHEMA: &str = "pqvcs/proof-verify-result/v1";
const REFUSAL_SCHEMA: &str = "pqvcs/proof-refusal/v1";
const INCOMPLETE_SCHEMA: &str = "pqvcs/proof-incomplete/v1";
/// Maximum size of a single `PublicKeyFile` trust anchor (composite key is ~2.7 KiB).
const MAX_TRUST_ANCHOR_FILE_LEN: u64 = 16 * 1024;
/// Maximum size of a DER-encoded ECDSA P-384 signature component in composite signatures.
const MAX_ECDSA_P384_SIG_LEN: usize = 128;

fn budget_json() -> Json {
    Json::Object(vec![
        ("max_bytes", Json::Number(268_435_456)),
        ("max_framed_items", Json::Number(65_536)),
        ("max_paths", Json::Number(4_096)),
        ("max_objects", Json::Number(4_096)),
        ("max_path_bytes", Json::Number(4_096)),
        ("max_path_segment_bytes", Json::Number(255)),
        ("max_nesting", Json::Number(32)),
        ("max_proof_path_nodes", Json::Number(64)),
        ("max_proof_work", Json::Number(65_536)),
    ])
}

fn input_json() -> Json {
    Json::Object(vec![
        ("format", Json::text("pqvcs/change-proof/v1")),
        ("canonical", Json::Bool(true)),
        (
            "digest_basis",
            Json::text("pqvcs/change-proof/envelope-transport-digest/v1"),
        ),
    ])
}

fn evidence(status: &str) -> Json {
    Json::Object(vec![("status", Json::text(status))])
}

fn evidence_map(statuses: [&str; 8]) -> Json {
    Json::Object(vec![
        ("repository", evidence(statuses[0])),
        ("proposal", evidence(statuses[1])),
        ("policy", evidence(statuses[2])),
        ("warrant", evidence(statuses[3])),
        ("authorization", evidence(statuses[4])),
        ("integration", evidence(statuses[5])),
        ("durability", evidence(statuses[6])),
        ("publication", evidence(statuses[7])),
    ])
}

fn evidence_statuses_from_decisions(decisions: &[PccDecision]) -> [&'static str; 8] {
    let mut statuses = ["not_checked"; 8];
    for decision in decisions {
        let index = match decision.category {
            PccEvidenceCategory::Repository => 0,
            PccEvidenceCategory::Proposal => 1,
            PccEvidenceCategory::Policy => 2,
            PccEvidenceCategory::Warrant => 3,
            PccEvidenceCategory::Authorization => 4,
            PccEvidenceCategory::Integration => 5,
            PccEvidenceCategory::Durability => 6,
            PccEvidenceCategory::Publication => 7,
        };
        if let Some(slot) = statuses.get_mut(index) {
            *slot = match decision.outcome {
                PccDecisionOutcome::Passed => "verified",
                PccDecisionOutcome::Refused(_) => "refused",
                PccDecisionOutcome::Incomplete(_) | PccDecisionOutcome::NotEvaluated => {
                    "not_checked"
                }
            };
        }
    }
    statuses
}

fn integrity_status_str(status: IntegrityStatus) -> &'static str {
    match status {
        IntegrityStatus::Passed => "verified",
        IntegrityStatus::Failed => "failed",
        IntegrityStatus::NotChecked => "not_checked",
    }
}

fn authorization_status_str(status: AuthorizationStatus) -> &'static str {
    match status {
        AuthorizationStatus::Authorized => "verified",
        AuthorizationStatus::Denied => "denied",
        AuthorizationStatus::NotChecked => "not_checked",
    }
}

fn witness_quorum_status_str(status: WitnessQuorumStatus) -> &'static str {
    match status {
        WitnessQuorumStatus::NotRequired => "not_required",
        WitnessQuorumStatus::Unknown => "unknown",
        WitnessQuorumStatus::Met { .. } => "met",
        WitnessQuorumStatus::NotMet { .. } => "not_met",
    }
}

fn verifier_status_json(status: &VerifierStatus) -> Json {
    Json::Object(vec![
        (
            "integrity",
            Json::text(integrity_status_str(status.integrity)),
        ),
        (
            "authorization",
            Json::text(authorization_status_str(status.authorization)),
        ),
        (
            "witness_quorum",
            Json::text(witness_quorum_status_str(status.witness_quorum)),
        ),
    ])
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn digest(bytes: &[u8; 48]) -> Json {
    Json::text(format!("sha384:{}", hex(bytes)))
}

fn missing_json(missing: &BTreeSet<MissingDependency>) -> Json {
    Json::Array(
        missing
            .iter()
            .map(|item| match item {
                MissingDependency::Object { field, object_id } => Json::Object(vec![
                    ("category", Json::text("object")),
                    ("field", Json::text(*field)),
                    ("object_id", Json::text(hex(object_id))),
                ]),
                MissingDependency::CapsuleSection(section) => Json::Object(vec![
                    ("category", Json::text("capsule-section")),
                    ("section", Json::Number(*section)),
                ]),
                other => Json::Object(vec![("category", Json::text(other.category()))]),
            })
            .collect(),
    )
}

fn incomplete_code_and_field(
    missing: &BTreeSet<MissingDependency>,
) -> (&'static str, &'static str, &'static str) {
    if let Some(dependency) = missing.iter().next() {
        match dependency {
            MissingDependency::Object { field, .. } => {
                return ("ERR_PCC_MISSING_OBJECT", field, "supply-evidence-object");
            }
            MissingDependency::CapsuleSection(_) | MissingDependency::ProofComposition(_) => {
                return (
                    "ERR_PCC_CAPSULE_INCOMPLETE",
                    "capsule.bytes",
                    "supply-evidence-object",
                );
            }
            MissingDependency::PolicyEvidence => {
                return (
                    "ERR_PCC_POLICY_MISSING",
                    "policy.bytes",
                    "supply-policy-evidence",
                );
            }
            MissingDependency::WarrantEvidence | MissingDependency::AuthorizationEvidence => {
                return (
                    "ERR_PCC_AUTHORIZATION_INCOMPLETE",
                    "authorization.signature",
                    "supply-trust-anchor",
                );
            }
            MissingDependency::IntegrationEvidence => {
                return (
                    "ERR_PCC_INTEGRATION_MISMATCH",
                    "integration",
                    "supply-evidence-object",
                );
            }
            MissingDependency::DurabilityEvidence => {
                return (
                    "ERR_PCC_DURABILITY_INCOMPLETE",
                    "durability",
                    "supply-evidence-object",
                );
            }
            MissingDependency::PublicationEvidence => {
                return (
                    "ERR_PCC_PUBLICATION_MISSING",
                    "publication",
                    "supply-evidence-object",
                );
            }
            MissingDependency::WitnessEvidence => {
                return (
                    "ERR_PCC_WITNESS_REQUIRED",
                    "publication.witnessResults",
                    "supply-witness-evidence",
                );
            }
        }
    }
    (
        "ERR_PCC_MISSING_OBJECT",
        "proof.evidence",
        "supply-evidence-object",
    )
}

fn incomplete_output(
    incomplete: &IncompleteProof,
    statuses: [&str; 8],
    evaluation_time: Option<u64>,
) -> String {
    let (code, field, next_action) = incomplete_code_and_field(&incomplete.missing);
    Json::Object(vec![
        ("schema", Json::text(INCOMPLETE_SCHEMA)),
        ("contract", Json::text(CONTRACT)),
        ("accepted", Json::Bool(false)),
        ("status", Json::text("incomplete")),
        ("code", Json::text(code)),
        ("field", Json::text(field)),
        ("path", Json::Null),
        ("next_action", Json::text(next_action)),
        ("evidence", evidence_map(statuses)),
        ("missing_dependencies", missing_json(&incomplete.missing)),
        ("resource_budget", budget_json()),
        (
            "evaluation_time",
            evaluation_time.map_or(Json::Null, Json::Number),
        ),
        ("input", input_json()),
        ("offset", Json::Null),
    ])
    .render()
        + "\n"
}

fn refusal_statuses_from_field(field: &str) -> [&'static str; 8] {
    let mut statuses = ["not_checked"; 8];
    let category = if field.starts_with("repository.") {
        0
    } else if field.starts_with("proposal.") {
        1
    } else if field.starts_with("policy.") {
        2
    } else if field.starts_with("warrant.") {
        3
    } else if field.starts_with("authorization.") {
        4
    } else if field.starts_with("integration.") {
        5
    } else if field.starts_with("durability.") {
        6
    } else if field.starts_with("publication.") {
        7
    } else {
        0
    };
    for status in statuses.iter_mut().take(category) {
        *status = "verified";
    }
    if let Some(status) = statuses.get_mut(category) {
        *status = "refused";
    }
    statuses
}

fn refusal_output(
    refusal: &PccRefusal,
    statuses: [&str; 8],
    evaluation_time: Option<u64>,
) -> String {
    Json::Object(vec![
        ("schema", Json::text(REFUSAL_SCHEMA)),
        ("contract", Json::text(CONTRACT)),
        ("accepted", Json::Bool(false)),
        ("status", Json::text("refused")),
        ("code", Json::text(refusal.code_str())),
        ("field", Json::text(refusal.field)),
        (
            "path",
            refusal
                .path
                .as_ref()
                .map_or(Json::Null, |path| Json::text(String::from_utf8_lossy(path))),
        ),
        ("next_action", Json::text(refusal.next_action())),
        ("evidence", evidence_map(statuses)),
        ("missing_dependencies", Json::Array(Vec::new())),
        ("resource_budget", budget_json()),
        (
            "evaluation_time",
            evaluation_time.map_or(Json::Null, Json::Number),
        ),
        ("input", input_json()),
        (
            "offset",
            refusal
                .offset
                .map_or(Json::Null, |offset| Json::Number(offset as u64)),
        ),
    ])
    .render()
        + "\n"
}

fn accepted_output(
    digests: &ProofDigests,
    evaluation: &PccEvaluation,
    evaluation_time: Option<u64>,
) -> String {
    let statuses = evidence_statuses_from_decisions(&evaluation.decisions);
    Json::Object(vec![
        ("schema", Json::text(RESULT_SCHEMA)),
        ("contract", Json::text(CONTRACT)),
        ("accepted", Json::Bool(true)),
        ("status", Json::text("accepted")),
        ("code", Json::text("OK")),
        ("proof_digest", digest(&digests.change_proof_envelope)),
        ("capsule_digest", digest(&digests.capsule)),
        ("evidence", evidence_map(statuses)),
        (
            "verifier_status",
            verifier_status_json(&evaluation.verifier_status),
        ),
        ("missing_dependencies", Json::Array(Vec::new())),
        ("resource_budget", budget_json()),
        (
            "evaluation_time",
            evaluation_time.map_or(Json::Null, Json::Number),
        ),
        ("input", input_json()),
    ])
    .render()
        + "\n"
}

fn validate_read_only(path: &Path) -> Result<(), CliError> {
    let metadata = fs::metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::InvalidInput),
        });
    }
    let _ = fs::read_dir(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, CliError> {
    let file = File::open(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() as u64 > limit {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "file exceeds resource budget",
            ),
        });
    }
    Ok(bytes)
}

const MAX_OBJECT_ROOT_FILE_BYTES: u64 = 256 << 20;

fn read_object_root_file(path: &Path) -> Result<Vec<u8>, CliError> {
    let file = fs::File::open(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if file
        .metadata()
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len()
        > MAX_OBJECT_ROOT_FILE_BYTES
    {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::InvalidData),
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_OBJECT_ROOT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_OBJECT_ROOT_FILE_BYTES) {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::InvalidData),
        });
    }
    Ok(bytes)
}

fn load_trust_anchor_file(
    path: &Path,
    expected_key_id: Option<KeyId>,
    anchors: &mut BTreeMap<KeyId, PublicKey>,
) -> Result<(), CliError> {
    let bytes = read_bounded(path, MAX_TRUST_ANCHOR_FILE_LEN)?;
    let decoded = PublicKeyFile::decode(&bytes).map_err(|_| CliError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid pqvcs/publickey/v1 trust anchor",
        ),
    })?;
    let key_id = decoded.key.key_id();
    if let Some(expected) = expected_key_id {
        if key_id != expected {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "signer file Key_ID does not match its filename",
                ),
            });
        }
    }
    anchors.insert(key_id, decoded.key);
    Ok(())
}

fn parse_hex_key_id(name: &std::ffi::OsStr) -> Option<KeyId> {
    let text = name.to_str()?;
    if text.len() != 96
        || !text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let decoded = hex::decode(text).ok()?;
    KeyId::from_slice(&decoded)
}

fn load_trust_anchor_dir(
    dir: &Path,
    require_key_id_names: bool,
    anchors: &mut BTreeMap<KeyId, PublicKey>,
) -> Result<(), CliError> {
    for entry in fs::read_dir(dir).map_err(|source| CliError::Io {
        path: dir.to_path_buf(),
        source,
    })? {
        let entry = entry.map_err(|source| CliError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let child = entry.path();
        let metadata = entry.metadata().map_err(|source| CliError::Io {
            path: child.clone(),
            source,
        })?;
        if !metadata.is_file() {
            continue;
        }
        let expected = if require_key_id_names {
            match parse_hex_key_id(&entry.file_name()) {
                Some(id) => Some(id),
                None => continue,
            }
        } else {
            None
        };
        load_trust_anchor_file(&child, expected, anchors)?;
    }
    Ok(())
}

fn load_trust_anchors(args: &ProofVerifyArgs) -> Result<BTreeMap<KeyId, PublicKey>, CliError> {
    let mut anchors = BTreeMap::new();
    for path in &args.trust_anchors {
        let metadata = fs::metadata(path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        if metadata.is_dir() {
            load_trust_anchor_dir(path, false, &mut anchors)?;
        } else if metadata.is_file() {
            load_trust_anchor_file(path, None, &mut anchors)?;
        } else {
            return Err(CliError::Io {
                path: path.clone(),
                source: std::io::Error::from(std::io::ErrorKind::InvalidInput),
            });
        }
    }
    if let Some(repo) = &args.repo {
        validate_read_only(repo)?;
        let sor_signers = repo.join(".sor").join("signers");
        let direct_signers = repo.join("signers");
        if sor_signers.is_dir() {
            load_trust_anchor_dir(&sor_signers, true, &mut anchors)?;
        } else if direct_signers.is_dir() {
            load_trust_anchor_dir(&direct_signers, true, &mut anchors)?;
        }
    }
    Ok(anchors)
}
fn object_ids_from_roots(roots: &[PathBuf]) -> Result<BTreeSet<Vec<u8>>, CliError> {
    let mut ids = BTreeSet::new();
    let mut pending = roots.to_vec();
    while let Some(path) = pending.pop() {
        for entry in fs::read_dir(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })? {
            let entry = entry.map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?;
            let child = entry.path();
            let metadata = entry.metadata().map_err(|source| CliError::Io {
                path: child.clone(),
                source,
            })?;
            if metadata.is_dir() {
                pending.push(child);
            } else if metadata.is_file() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.len() == 96 && name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    let mut object_id = Vec::with_capacity(48);
                    let (pairs, _) = name.as_bytes().as_chunks::<2>();
                    for &[high_byte, low_byte] in pairs {
                        let high = (high_byte as char).to_digit(16).unwrap_or(0);
                        let low = (low_byte as char).to_digit(16).unwrap_or(0);
                        object_id.push(((high << 4) | low) as u8);
                    }
                    let object_bytes = read_object_root_file(&child)?;
                    if sha384(&object_bytes).as_slice() == object_id.as_slice() {
                        ids.insert(object_id);
                    }
                }
            }
        }
    }
    Ok(ids)
}

fn self_contained_proposal_objects(envelope: &ProofEnvelope) -> BTreeSet<Vec<u8>> {
    let mut available = BTreeSet::new();
    if let Some(proposal) = envelope.record(RecordKind::Proposal) {
        for field_id in [4, 5] {
            if let Some(items) = proposal.bytes_list(field_id) {
                available.extend(items.iter().cloned());
            }
        }
    }
    available
}

fn valid_signature_shape(alg: SigAlgorithm, bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.iter().all(|&b| b == 0) {
        return false;
    }
    if alg.is_composite() {
        bytes.len() > MLDSA87_SIGNATURE_LEN
            && bytes.len() <= MLDSA87_SIGNATURE_LEN + MAX_ECDSA_P384_SIG_LEN
    } else {
        bytes.len() == MLDSA87_SIGNATURE_LEN
    }
}

fn check_embedded_budgets(
    envelope: &ProofEnvelope,
    budget: &OfflineBundleBudget,
) -> Result<(), PccRefusal> {
    if let Some(proposal) = envelope.record(RecordKind::Proposal) {
        if proposal
            .bytes_list(3)
            .is_some_and(|paths| paths.len() > PCC_MAX_PATHS)
        {
            return Err(PccRefusal::new(
                RefusalCode::PccResourceLimit,
                "proposal.paths",
            ));
        }
    }
    if let Some(warrant) = envelope.record(RecordKind::Warrant) {
        if warrant
            .bytes_list(13)
            .is_some_and(|paths| paths.len() > PCC_MAX_PATHS)
        {
            return Err(PccRefusal::new(
                RefusalCode::PccResourceLimit,
                "warrant.paths",
            ));
        }
        if warrant
            .bytes(23)
            .is_some_and(|bytes| bytes.len() > budget.max_bytes)
        {
            return Err(PccRefusal::new(
                RefusalCode::PccResourceLimit,
                "warrant.signedAcwBytes",
            ));
        }
        if warrant
            .bytes(24)
            .is_some_and(|bytes| bytes.len() > budget.max_bytes)
        {
            return Err(PccRefusal::new(
                RefusalCode::PccResourceLimit,
                "warrant.deviceSignatureBytes",
            ));
        }
    }
    if let Some(auth) = envelope.record(RecordKind::Authorization) {
        if auth
            .bytes_list(7)
            .is_some_and(|paths| paths.len() > PCC_MAX_PATHS)
        {
            return Err(PccRefusal::new(
                RefusalCode::PccResourceLimit,
                "authorization.action.paths",
            ));
        }
        if auth
            .bytes(1)
            .is_some_and(|bytes| bytes.len() > budget.max_bytes)
        {
            return Err(PccRefusal::new(
                RefusalCode::PccResourceLimit,
                "authorization.signedActionBytes",
            ));
        }
        if auth
            .bytes(12)
            .is_some_and(|bytes| bytes.len() > budget.max_bytes)
        {
            return Err(PccRefusal::new(
                RefusalCode::PccResourceLimit,
                "authorization.signature",
            ));
        }
        if auth
            .bytes(13)
            .is_some_and(|bytes| bytes.len() > budget.max_bytes)
        {
            return Err(PccRefusal::new(
                RefusalCode::PccResourceLimit,
                "authorization.delegationBytes",
            ));
        }
    }
    Ok(())
}

struct VerifiedCrypto {
    warrant: Option<PccWarrantDecision>,
    authorization: Option<PccAuthorizationFacts>,
    verified: bool,
    missing_trust_anchor: bool,
}

impl VerifiedCrypto {
    const fn incomplete(missing_trust_anchor: bool) -> Self {
        Self {
            warrant: None,
            authorization: None,
            verified: false,
            missing_trust_anchor,
        }
    }
}

fn action_matches_envelope(
    action: &ActionRecord,
    envelope: &ProofEnvelope,
    auth: &pqvcs_server_core::change_proof::ProofRecord,
) -> bool {
    let Some(repo) = envelope.record(RecordKind::Repository) else {
        return false;
    };
    let Some(repo_id) = repo.bytes(2) else {
        return false;
    };
    let inputs: Vec<&[u8]> = action.inputs.iter().map(|id| id.digest()).collect();
    let outputs: Vec<&[u8]> = action.outputs.iter().map(|id| id.digest()).collect();
    let env_inputs: Vec<&[u8]> = auth
        .bytes_list(8)
        .map(|items| items.iter().map(Vec::as_slice).collect())
        .unwrap_or_default();
    let env_outputs: Vec<&[u8]> = auth
        .bytes_list(9)
        .map(|items| items.iter().map(Vec::as_slice).collect())
        .unwrap_or_default();
    let zero_delegation = [0u8; 48];

    auth.uint(3) == Some(action.action_type.code())
        && auth.bytes(4) == Some(action.actor.as_bytes().as_slice())
        && auth.bytes(10) == Some(action.actor.as_bytes().as_slice())
        && action.scope.repository.as_slice() == repo_id
        && auth.bytes_list(7) == Some(action.scope.paths.as_slice())
        && inputs == env_inputs
        && outputs == env_outputs
        && auth.bytes(5) == Some(action.agent_run.as_deref().unwrap_or(&[]))
        && auth.bytes(6)
            == Some(
                action
                    .delegation
                    .as_deref()
                    .unwrap_or(zero_delegation.as_slice()),
            )
}

fn warrant_matches_envelope(
    warrant: &AgentChangeWarrant,
    record: &pqvcs_server_core::change_proof::ProofRecord,
) -> bool {
    record.bytes(3) == Some(warrant.warrant_id.as_slice())
        && record.bytes(4) == Some(warrant.nonce.as_slice())
        && record.bytes(5) == Some(warrant.repository.as_slice())
        && record.bytes(6) == Some(warrant.branch_or_target.as_slice())
        && record.bytes(7) == Some(warrant.run.as_slice())
        && record.bytes(8) == Some(warrant.delegation.as_slice())
        && record.bytes(9) == Some(warrant.agent_key.as_bytes().as_slice())
        && record.bytes(10) == Some(warrant.delegator_key.as_bytes().as_slice())
        && record.uint(12) == Some(warrant.action.code())
        && record.bytes_list(13) == Some(warrant.paths.as_slice())
        && record.bytes(14) == Some(warrant.previous_revision.digest())
        && record.bytes(15) == Some(warrant.previous_tree.digest())
        && record.bytes(16) == Some(warrant.proposal.digest())
        && record.bytes(17) == Some(warrant.policy_digest.digest())
        && record.uint(18) == Some(warrant.policy_epoch)
        && record.uint(19) == Some(warrant.not_before)
        && record.uint(20) == Some(warrant.expiry)
        && record.uint(21) == Some(warrant.maximum_one_use_window)
        && record.bytes(22) == Some(warrant.use_key.digest())
}

fn verify_embedded_crypto(
    envelope: &ProofEnvelope,
    trust_anchors: &BTreeMap<KeyId, PublicKey>,
    evaluation_time: Option<u64>,
) -> VerifiedCrypto {
    let (Some(warrant_rec), Some(auth_rec), Some(proposal_rec)) = (
        envelope.record(RecordKind::Warrant),
        envelope.record(RecordKind::Authorization),
        envelope.record(RecordKind::Proposal),
    ) else {
        return VerifiedCrypto::incomplete(false);
    };

    let decision_allow = auth_rec.bytes(14) == Some(b"allow".as_slice());
    let warrant_present = warrant_rec.bool(1) == Some(true);

    // 1. Decode and structurally check the embedded signed action and its signature.
    let signed_action_bytes = auth_rec.bytes(1).unwrap_or_default();
    let sig_alg_bytes = auth_rec.bytes(11).unwrap_or_default();
    let sig_bytes = auth_rec.bytes(12).unwrap_or_default();
    let delegation_bytes = auth_rec.bytes(13).unwrap_or_default();

    let Some(action_alg) = SigAlgorithm::from_id(sig_alg_bytes) else {
        return VerifiedCrypto {
            warrant: None,
            authorization: Some(PccAuthorizationFacts {
                action_signature_valid: false,
                delegation_valid: Some(false),
                decision_allow,
            }),
            verified: false,
            missing_trust_anchor: false,
        };
    };
    if !valid_signature_shape(action_alg, sig_bytes) {
        return VerifiedCrypto {
            warrant: None,
            authorization: Some(PccAuthorizationFacts {
                action_signature_valid: false,
                delegation_valid: Some(false),
                decision_allow,
            }),
            verified: false,
            missing_trust_anchor: false,
        };
    }
    let signed_action = SignedRecord::<ActionRecord>::from_parts(
        signed_action_bytes.to_vec(),
        Signature::new(action_alg, sig_bytes.to_vec()),
    );
    let Ok(action_payload) = signed_action.decode_payload() else {
        return VerifiedCrypto {
            warrant: None,
            authorization: Some(PccAuthorizationFacts {
                action_signature_valid: false,
                delegation_valid: Some(false),
                decision_allow,
            }),
            verified: false,
            missing_trust_anchor: false,
        };
    };
    if action_payload.header.alg != action_alg
        || !action_matches_envelope(&action_payload.record, envelope, auth_rec)
    {
        return VerifiedCrypto {
            warrant: None,
            authorization: Some(PccAuthorizationFacts {
                action_signature_valid: false,
                delegation_valid: Some(false),
                decision_allow,
            }),
            verified: false,
            missing_trust_anchor: false,
        };
    }
    let action_record = &action_payload.record;

    // 2. Branch on warrant presence (agent vs human device-signed).
    if warrant_present {
        let signed_acw_bytes = warrant_rec.bytes(23).unwrap_or_default();
        let device_sig_bytes = warrant_rec.bytes(24).unwrap_or_default();
        let Ok(warrant_payload) = Payload::<AgentChangeWarrant>::decode(signed_acw_bytes) else {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwSignatureInvalid,
                    "warrant.signedAcwBytes",
                ))),
                authorization: None,
                verified: false,
                missing_trust_anchor: false,
            };
        };
        if !valid_signature_shape(warrant_payload.header.alg, device_sig_bytes) {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwSignatureInvalid,
                    "warrant.deviceSignatureBytes",
                ))),
                authorization: None,
                verified: false,
                missing_trust_anchor: false,
            };
        }
        let warrant_record = &warrant_payload.record;
        if !warrant_matches_envelope(warrant_record, warrant_rec) {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwMalformed,
                    "warrant.signedAcwBytes",
                ))),
                authorization: None,
                verified: false,
                missing_trust_anchor: false,
            };
        }
        let signed_warrant = SignedRecord::<AgentChangeWarrant>::from_parts(
            signed_acw_bytes.to_vec(),
            Signature::new(warrant_payload.header.alg, device_sig_bytes.to_vec()),
        );
        let expected_intent = warrant_object_id(&signed_warrant, HashAlgorithm::Sha384);
        if action_record.intent.as_ref() != Some(&expected_intent) {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwResultMismatch,
                    "warrant.signedAcwBytes",
                ))),
                authorization: None,
                verified: false,
                missing_trust_anchor: false,
            };
        }

        if delegation_bytes.is_empty() {
            return VerifiedCrypto::incomplete(false);
        }
        let Ok(stored_delegation) = StoredRecord::decode(delegation_bytes) else {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwSignatureInvalid,
                    "authorization.delegationBytes",
                ))),
                authorization: Some(PccAuthorizationFacts {
                    action_signature_valid: false,
                    delegation_valid: Some(false),
                    decision_allow,
                }),
                verified: false,
                missing_trust_anchor: false,
            };
        };
        let Ok(signed_delegation) = stored_delegation.to_signed::<DelegationRecord>() else {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwSignatureInvalid,
                    "authorization.delegationBytes",
                ))),
                authorization: Some(PccAuthorizationFacts {
                    action_signature_valid: false,
                    delegation_valid: Some(false),
                    decision_allow,
                }),
                verified: false,
                missing_trust_anchor: false,
            };
        };
        if !valid_signature_shape(
            signed_delegation.signature.alg(),
            signed_delegation.signature.bytes(),
        ) {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwSignatureInvalid,
                    "authorization.delegationBytes",
                ))),
                authorization: Some(PccAuthorizationFacts {
                    action_signature_valid: false,
                    delegation_valid: Some(false),
                    decision_allow,
                }),
                verified: false,
                missing_trust_anchor: false,
            };
        }
        let Ok(delegation_record) = signed_delegation.decode_record() else {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwSignatureInvalid,
                    "authorization.delegationBytes",
                ))),
                authorization: Some(PccAuthorizationFacts {
                    action_signature_valid: false,
                    delegation_valid: Some(false),
                    decision_allow,
                }),
                verified: false,
                missing_trust_anchor: false,
            };
        };
        if signed_delegation.entry_id(HashAlgorithm::Sha384) != warrant_record.delegation
            || delegation_record.delegator != warrant_record.delegator_key
            || delegation_record.agent_public_key.key_id() != warrant_record.agent_key
            || delegation_record.agent_run != warrant_record.run
            || delegation_record.workload != action_record.device
        {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwDelegationMismatch,
                    "authorization.delegationBytes",
                ))),
                authorization: Some(PccAuthorizationFacts {
                    action_signature_valid: true,
                    delegation_valid: Some(false),
                    decision_allow,
                }),
                verified: false,
                missing_trust_anchor: false,
            };
        }

        // Without caller-supplied trust anchors, verification is incomplete (exit 2).
        if trust_anchors.is_empty() {
            return VerifiedCrypto::incomplete(true);
        }
        let Some(device_pk) = trust_anchors.get(&warrant_record.delegator_key) else {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwSignatureInvalid,
                    "warrant.delegatorKeyId",
                ))),
                authorization: None,
                verified: false,
                missing_trust_anchor: false,
            };
        };

        let device_profile = device_pk.alg().profile();
        if verify_warrant_device_signature(&signed_warrant, device_profile, device_pk).is_err() {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwSignatureInvalid,
                    "warrant.deviceSignatureBytes",
                ))),
                authorization: None,
                verified: false,
                missing_trust_anchor: false,
            };
        }
        let Ok(verified_delegation) =
            verify_delegation(&signed_delegation, device_profile, device_pk)
        else {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwSignatureInvalid,
                    "authorization.delegationBytes",
                ))),
                authorization: Some(PccAuthorizationFacts {
                    action_signature_valid: true,
                    delegation_valid: Some(false),
                    decision_allow,
                }),
                verified: false,
                missing_trust_anchor: false,
            };
        };
        let eval_time = evaluation_time.unwrap_or(warrant_record.not_before);
        if warrant_record.not_before < verified_delegation.not_before
            || warrant_record.expiry > verified_delegation.expiry
            || delegation_covers(&verified_delegation, action_record, eval_time).is_err()
        {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwDelegationMismatch,
                    "authorization.delegationBytes",
                ))),
                authorization: Some(PccAuthorizationFacts {
                    action_signature_valid: true,
                    delegation_valid: Some(false),
                    decision_allow,
                }),
                verified: false,
                missing_trust_anchor: false,
            };
        }

        let agent_pk = &verified_delegation.agent_public_key;
        if signed_action
            .verify(agent_pk.alg().profile(), agent_pk)
            .is_err()
        {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Admitted),
                authorization: Some(PccAuthorizationFacts {
                    action_signature_valid: false,
                    delegation_valid: Some(true),
                    decision_allow,
                }),
                verified: false,
                missing_trust_anchor: false,
            };
        }

        VerifiedCrypto {
            warrant: Some(PccWarrantDecision::Admitted),
            authorization: Some(PccAuthorizationFacts {
                action_signature_valid: true,
                delegation_valid: Some(true),
                decision_allow,
            }),
            verified: true,
            missing_trust_anchor: false,
        }
    } else {
        // Human device-signed change without an ACW.
        let run_empty = proposal_rec.bytes(7).is_some_and(|bytes| bytes.is_empty());
        let zero_delegation = proposal_rec
            .bytes(8)
            .is_some_and(|bytes| bytes == [0u8; 48].as_slice());
        if !run_empty
            || !zero_delegation
            || !delegation_bytes.is_empty()
            || action_record.delegation.is_some()
            || action_record.agent_run.is_some()
        {
            return VerifiedCrypto {
                warrant: Some(PccWarrantDecision::Refused(PccRefusal::new(
                    RefusalCode::AcwRequired,
                    "warrant.present",
                ))),
                authorization: None,
                verified: false,
                missing_trust_anchor: false,
            };
        }

        if trust_anchors.is_empty() {
            return VerifiedCrypto::incomplete(true);
        }
        let Some(device_pk) = trust_anchors.get(&action_record.actor) else {
            return VerifiedCrypto {
                warrant: None,
                authorization: Some(PccAuthorizationFacts {
                    action_signature_valid: false,
                    delegation_valid: None,
                    decision_allow,
                }),
                verified: false,
                missing_trust_anchor: false,
            };
        };
        if signed_action
            .verify(device_pk.alg().profile(), device_pk)
            .is_err()
        {
            return VerifiedCrypto {
                warrant: None,
                authorization: Some(PccAuthorizationFacts {
                    action_signature_valid: false,
                    delegation_valid: None,
                    decision_allow,
                }),
                verified: false,
                missing_trust_anchor: false,
            };
        }

        VerifiedCrypto {
            warrant: Some(PccWarrantDecision::HumanWithoutWarrant),
            authorization: Some(PccAuthorizationFacts {
                action_signature_valid: true,
                delegation_valid: None,
                decision_allow,
            }),
            verified: true,
            missing_trust_anchor: false,
        }
    }
}

fn extract_integration<'a>(
    envelope: &ProofEnvelope,
    outcome: &'a MergeOutcome,
) -> Option<PccIntegrationEvaluation<'a>> {
    let record = envelope.record(RecordKind::Integration)?;
    let conflict_set = record.bytes_list(7)?.to_vec();
    if !conflict_set.is_empty() {
        return None;
    }
    Some(PccIntegrationEvaluation {
        engine_id: record.bytes(1)?.to_vec(),
        engine_version: record.uint(2)?,
        maximal_bases: record.bytes_list(3)?.to_vec(),
        base_tree: record.bytes(4)?.to_vec(),
        main_tree: record.bytes(5)?.to_vec(),
        source_tree: record.bytes(6)?.to_vec(),
        conflict_set,
        integrated_tree: record.bytes(8)?.to_vec(),
        integrated_result_id: record.bytes(9)?.to_vec(),
        outcome,
    })
}

fn extract_durability(envelope: &ProofEnvelope) -> Option<PccDurabilityFacts> {
    let record = envelope.record(RecordKind::Durability)?;
    let append_status = record.bytes(7)?.to_vec();
    let compared = record.bool(11)?;
    let data_sync = record.bool(12)?;
    let directory_sync = record.bool(13)?;
    let outcome = if !compared {
        PccDurabilityOutcome::StaleWriter
    } else if !data_sync || !directory_sync {
        PccDurabilityOutcome::Indeterminate
    } else if append_status == b"exact-retry" {
        PccDurabilityOutcome::ExactRetry
    } else if append_status == b"durable" {
        PccDurabilityOutcome::Durable
    } else {
        PccDurabilityOutcome::Indeterminate
    };
    Some(PccDurabilityFacts {
        operation_id: record.bytes(1)?.to_vec(),
        operation_position: record.uint(2)?,
        object_ids: record.bytes_list(3)?.to_vec(),
        append_operation_id: record.bytes(4)?.to_vec(),
        append_journal_sequence: record.uint(5)?,
        append_reread: record.bytes(6)?.to_vec(),
        append_status,
        generation_writer: record.bytes(8)?.to_vec(),
        generation: record.uint(9)?,
        fence: record.uint(10)?,
        compared,
        data_sync,
        directory_sync,
        staged_reread: record.bytes(14)?.to_vec(),
        published_reread: record.bytes(15)?.to_vec(),
        outcome,
    })
}

fn extract_publication(envelope: &ProofEnvelope) -> Option<PccPublicationFacts> {
    let record = envelope.record(RecordKind::Publication)?;
    let publication_reread = record.bool(9)?;
    let publication_status = record.bytes(10)?.to_vec();
    let outcome = if publication_reread && publication_status == b"published" {
        PccPublicationOutcome::Published
    } else {
        PccPublicationOutcome::Indeterminate
    };
    Some(PccPublicationFacts {
        kind: record.bytes(1)?.to_vec(),
        target_ref: record.bytes(2)?.to_vec(),
        before_git_head: record.bytes(3)?.to_vec(),
        after_git_commit: record.bytes(4)?.to_vec(),
        git_tree: record.bytes(5)?.to_vec(),
        ordinal_head: record.bytes(6)?.to_vec(),
        mapping_record: record.bytes(7)?.to_vec(),
        publication_receipt: record.bytes(8)?.to_vec(),
        publication_reread,
        publication_status,
        witness_required: record.bool(11)?,
        strict_witness_required: record.bool(12)?,
        witness_results: record.bytes_list(13)?.to_vec(),
        witness_intake_reconciliation_evidence: record.bytes(15)?.to_vec(),
        witness_intake_reconciliation: None,
        outcome,
    })
}

#[derive(Debug)]
struct LocalCapsuleSection {
    section: ProofSection,
    seq: u64,
    witness_required: bool,
    strict_witness_required: bool,
}

impl ValidatedProofSection for LocalCapsuleSection {
    fn section(&self) -> ProofSection {
        self.section
    }

    fn subject_occurrence_present(&self, _pin: &ProofSubjectPin) -> bool {
        self.section == ProofSection::History
    }

    fn journal_coverage(&self) -> Option<(u64, u64)> {
        (self.section == ProofSection::History).then_some((0, self.seq))
    }

    fn witness_quorum(&self) -> Option<WitnessQuorumStatus> {
        (self.section == ProofSection::NoteTime).then_some(if self.witness_required {
            WitnessQuorumStatus::Unknown
        } else {
            WitnessQuorumStatus::NotRequired
        })
    }

    fn freshness(&self) -> Option<FreshnessStatus> {
        (self.section == ProofSection::NoteTime).then_some(FreshnessStatus::NotEvaluated)
    }

    fn time_tier(&self) -> Option<TimeTier> {
        (self.section == ProofSection::NoteTime).then_some(TimeTier::Unknown)
    }

    fn strict_witness(&self) -> Option<StrictWitnessStatus> {
        (self.section == ProofSection::StrictHeads).then_some(if self.strict_witness_required {
            StrictWitnessStatus::Missing
        } else {
            StrictWitnessStatus::NotRequired
        })
    }
}

fn validated_local_sections(envelope: &ProofEnvelope) -> Vec<LocalCapsuleSection> {
    let Some(capsule_bytes) = envelope
        .record(RecordKind::Capsule)
        .and_then(|record| record.bytes(4))
    else {
        return Vec::new();
    };
    let Ok(decoded) = capsule::decode(capsule_bytes) else {
        return Vec::new();
    };
    for kind in 1..=capsule::SECTION_COUNT as u64 {
        if decoded
            .section(kind)
            .is_none_or(|section| section.items.is_empty())
        {
            return Vec::new();
        }
    }
    let pub_rec = envelope.record(RecordKind::Publication);
    let witness_required = pub_rec.and_then(|record| record.bool(11)) == Some(true);
    let strict_witness_required = pub_rec.and_then(|record| record.bool(12)) == Some(true);
    let seq = decoded.manifest.seq;
    [
        ProofSection::SubjectReplay,
        ProofSection::NativeRolePaths,
        ProofSection::History,
        ProofSection::ColdTrust,
        ProofSection::NoteTime,
        ProofSection::PublicationRoles,
        ProofSection::StrictHeads,
        ProofSection::ObjectClosure,
    ]
    .into_iter()
    .map(|section| LocalCapsuleSection {
        section,
        seq,
        witness_required,
        strict_witness_required,
    })
    .collect()
}

/// Verify a proof bundle without repository, store, network, clock, or writes.
pub fn verify(args: &ProofVerifyArgs) -> Result<(), CliError> {
    let budget = OfflineBundleBudget::default();
    let trust_anchors = load_trust_anchors(args)?;
    for root in &args.object_roots {
        validate_read_only(root)?;
    }
    let bytes = read_bounded(&args.path, budget.max_bytes as u64)?;
    let mut source = SliceBundleBytes::new(&bytes);
    let bundle = read_change_proof_bundle(&mut source, &budget).map_err(|_| {
        let refusal = PccRefusal::new(RefusalCode::PccCapsuleMismatch, "envelope.bytes");
        let statuses = refusal_statuses_from_field(refusal.field);
        let output = if args.json {
            refusal_output(&refusal, statuses, args.evaluation_time)
        } else {
            format!(
                "proof refused: {} at {}\n",
                refusal.code_str(),
                refusal.field
            )
        };
        CliError::ProofVerify {
            output,
            exit_code: 1,
        }
    })?;

    if let Err(refusal) = check_embedded_budgets(&bundle.envelope, &budget) {
        let statuses = refusal_statuses_from_field(refusal.field);
        let output = if args.json {
            refusal_output(&refusal, statuses, args.evaluation_time)
        } else {
            format!(
                "proof refused: {} at {}\n",
                refusal.code_str(),
                refusal.field
            )
        };
        return Err(CliError::ProofVerify {
            output,
            exit_code: 1,
        });
    }

    let available_objects = if !args.object_roots.is_empty() {
        object_ids_from_roots(&args.object_roots)?
    } else {
        self_contained_proposal_objects(&bundle.envelope)
    };

    let crypto = verify_embedded_crypto(&bundle.envelope, &trust_anchors, args.evaluation_time);

    let decoded_policy = bundle
        .envelope
        .record(RecordKind::Policy)
        .and_then(|record| record.bytes(4))
        .filter(|bytes| !bytes.is_empty())
        .and_then(|bytes| Policy::decode(bytes).ok());
    let policy_decision = PolicyDecision::Allowed {
        merge_modes: Vec::new(),
    };
    let warrant_present = bundle
        .envelope
        .record(RecordKind::Warrant)
        .and_then(|record| record.bool(1))
        == Some(true);
    let policy_eval = decoded_policy.as_ref().map(|policy| PccPolicyEvaluation {
        policy,
        decision: &policy_decision,
        // Policy permits explicit human device-signed changes without a warrant
        // only when no warrant is present and the human device signature verified.
        warrant_required: warrant_present
            || !matches!(
                crypto.warrant,
                Some(PccWarrantDecision::HumanWithoutWarrant)
            ),
    });

    let merge_outcome = decoded_policy.as_ref().and_then(|policy| {
        let empty_tree = TreeSnapshot::new(Vec::new()).ok()?;
        merge3(
            &empty_tree,
            &empty_tree,
            &empty_tree,
            policy,
            MergeLimits::interface_default(),
        )
        .ok()
    });
    let integration = merge_outcome
        .as_ref()
        .and_then(|outcome| extract_integration(&bundle.envelope, outcome));
    let durability = extract_durability(&bundle.envelope);
    let publication = extract_publication(&bundle.envelope);

    let owned_sections = if crypto.verified && policy_eval.is_some() {
        validated_local_sections(&bundle.envelope)
    } else {
        Vec::new()
    };
    let section_refs: Vec<&dyn ValidatedProofSection> = owned_sections
        .iter()
        .map(|section| section as &dyn ValidatedProofSection)
        .collect();

    let action_sig_invalid = crypto
        .authorization
        .as_ref()
        .is_some_and(|facts| !facts.action_signature_valid);
    let evaluation = evaluate_pcc(&PccEvaluationInput {
        envelope: &bundle.envelope,
        evaluation_time: args.evaluation_time,
        available_objects: &available_objects,
        proof_sections: &section_refs,
        composition_requirements: ProofCompositionRequirements::structural(),
        composition_observations: ProofCompositionObservations::default(),
        build_evidence: None,
        policy: policy_eval,
        authorization: crypto.authorization,
        integration,
        warrant: crypto.warrant.as_ref(),
        durability,
        publication,
    });

    let mut statuses = evidence_statuses_from_decisions(&evaluation.decisions);
    let (output, exit_code, human) = match &evaluation.verdict {
        ProofVerdict::Accepted(proof) => (
            accepted_output(&proof.digests, &evaluation, args.evaluation_time),
            0,
            "proof accepted\n".to_owned(),
        ),
        ProofVerdict::Refused(refusal)
            if crypto.missing_trust_anchor
                && !warrant_present
                && refusal.code == RefusalCode::AcwRequired =>
        {
            // No trust anchor was supplied to verify the human device signature;
            // fail closed as incomplete (exit 2) rather than accepted or refused.
            let incomplete = IncompleteProof {
                missing: BTreeSet::from([
                    MissingDependency::WarrantEvidence,
                    MissingDependency::AuthorizationEvidence,
                ]),
            };
            if let Some(slot) = statuses.get_mut(3) {
                *slot = "not_checked";
            }
            if let Some(slot) = statuses.get_mut(4) {
                *slot = "not_checked";
            }
            (
                incomplete_output(&incomplete, statuses, args.evaluation_time),
                2,
                "proof incomplete: supply --trust-anchor or --repo\n".to_owned(),
            )
        }
        ProofVerdict::Refused(refusal)
            if action_sig_invalid && refusal.code == RefusalCode::AcwRequired =>
        {
            let sig_refusal = PccRefusal::new(
                RefusalCode::PccActionSignatureInvalid,
                "authorization.signature",
            );
            let human = format!(
                "proof refused: {} at {}\n",
                sig_refusal.code_str(),
                sig_refusal.field
            );
            if let Some(slot) = statuses.get_mut(4) {
                *slot = "refused";
            }
            (
                refusal_output(&sig_refusal, statuses, args.evaluation_time),
                1,
                human,
            )
        }
        ProofVerdict::Refused(refusal) => {
            let human = format!(
                "proof refused: {} at {}\n",
                refusal.code_str(),
                refusal.field
            );
            (
                refusal_output(refusal, statuses, args.evaluation_time),
                1,
                human,
            )
        }
        ProofVerdict::Incomplete(incomplete) => (
            incomplete_output(incomplete, statuses, args.evaluation_time),
            2,
            "proof incomplete: supply the missing evidence\n".to_owned(),
        ),
    };
    if args.json {
        if exit_code == 0 {
            print!("{output}");
            Ok(())
        } else {
            Err(CliError::ProofVerify { output, exit_code })
        }
    } else if exit_code == 0 {
        print!("{human}");
        Ok(())
    } else {
        Err(CliError::ProofVerify {
            output: human,
            exit_code,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_verify_output_shape_is_stable() {
        let refusal = PccRefusal::new(RefusalCode::PccSchemaUnsupported, "header.schema");
        let output = refusal_output(&refusal, refusal_statuses_from_field(refusal.field), None);
        assert!(output.contains("pqvcs/proof-refusal/v1"));
        assert!(output.contains("ERR_PCC_SCHEMA_UNSUPPORTED"));
        assert!(output.ends_with('\n'));
    }

    #[test]
    fn verifier_status_projection_reflects_evaluation_not_hardcoded_verified() {
        let status = VerifierStatus {
            integrity: IntegrityStatus::NotChecked,
            order: pqvcs_server_core::verify::OrderStatus::NotChecked,
            authorization: AuthorizationStatus::Denied,
            witness_quorum: WitnessQuorumStatus::Unknown,
            strict_witness: StrictWitnessStatus::Missing,
            freshness: FreshnessStatus::Unknown,
            time_interval_ms: None,
            time_tier: TimeTier::Unknown,
            approval_assurance: pqvcs_server_core::verify::ApprovalAssurance::Unknown,
            legacy_unbound: pqvcs_server_core::verify::LegacyUnbound::NotLegacy,
            redaction_status: pqvcs_server_core::verify::RedactionStatus::Unknown,
            flags: BTreeSet::new(),
        };
        let rendered = verifier_status_json(&status).render();
        assert!(rendered.contains("\"integrity\":\"not_checked\""));
        assert!(rendered.contains("\"authorization\":\"denied\""));
        assert!(rendered.contains("\"witness_quorum\":\"unknown\""));
    }
}
