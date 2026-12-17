//! Fail-closed independent acceptance checker (task 7.5).
//!
//! This sans-I/O module compares immutable evidence that a private independent
//! acceptance guide and test dossier were published for the exact freeze under
//! review. It also checks that the independent corpus, cross-platform runs,
//! prerequisite-task evidence, and design-change/reopen state are closed. It
//! never manufactures evidence and never authorizes a public release.

use std::collections::BTreeSet;
use std::fmt;

use crate::conformance_index::{
    m4_conformance_manifest, FD15_GENERATOR_IDENTITY, FD15_GENERATOR_SHA256,
    FD15_GENERATOR_VERSION, FD15_INPUTS_SHA256,
};
use crate::contract_vector_checkpoint::{
    IndependentProducer, VectorFamilyCoverage, REQUIRED_GENERATOR_SCRIPT, REQUIRED_VECTOR_FAMILIES,
    SELECTED_HEADER,
};
use crate::decoder_corpus::m4_decoder_corpus;
use crate::evidence_gate::{FreezeTree, HostPlatform};

/// Schema/version identifier for a complete independent acceptance packet.
pub const ACCEPTANCE_PACKET_SCHEMA: &str = "m4-independent-acceptance/v1";
/// Schema/version identifier for the private guide publication evidence.
pub const GUIDE_PUBLICATION_SCHEMA: &str = "m4-independent-acceptance-guide/v1";
/// Schema/version identifier for the machine-readable test dossier.
pub const TEST_DOSSIER_SCHEMA: &str = "m4-independent-acceptance-dossier/v1";
/// Schema/version identifier for independent corpus acceptance evidence.
pub const CORPUS_ACCEPTANCE_SCHEMA: &str = "m4-independent-corpus-acceptance/v1";
/// Schema/version identifier for one platform acceptance run.
pub const PLATFORM_RUN_SCHEMA: &str = "m4-independent-acceptance-run/v1";
/// Schema/version identifier for design-change impact and reopen evidence.
pub const DESIGN_CHANGE_SCHEMA: &str = "m4-design-change-reopen/v1";
/// Schema/version identifier for explicit public-release abstention evidence.
pub const RELEASE_ABSTENTION_SCHEMA: &str = "m4-independent-release-abstention/v1";
/// Canonical refusal emitted when the acceptance closure is incomplete.
pub const ERR_INDEPENDENT_ACCEPTANCE_INCOMPLETE: &str = "ERR_INDEPENDENT_ACCEPTANCE_INCOMPLETE";
/// Exact private audience admitted for the guide and dossier.
pub const REQUIRED_AUDIENCE: &str = "private-acceptance-reviewers";
/// Exact private distribution mode admitted by this task.
pub const PRIVATE_DISTRIBUTION: &str = "private";
/// Exact publication-rights token; no public right is implied.
pub const PUBLICATION_RIGHTS_NONE_IMPLIED: &str = "none-implied";
/// Exact public-release action token required by this task.
pub const PUBLIC_RELEASE_ACTION_NONE: &str = "none";

/// Requirement rows owned or directly closed by task 7.5.
pub const REQUIRED_REQUIREMENTS: [&str; 6] = ["14.5", "16.1", "16.2", "16.3", "16.4", "16.5"];
/// Prerequisite tasks whose positive and mutant evidence must be composed.
pub const REQUIRED_PREREQUISITE_TASKS: [&str; 5] = ["6.11", "7.1", "7.2", "7.3", "7.4"];
/// Required guide sections. Additional explanatory sections do not substitute.
pub const REQUIRED_GUIDE_SECTIONS: [&str; 8] = [
    "scope-and-exact-freeze",
    "private-distribution",
    "prerequisite-evidence",
    "independent-corpus",
    "platform-matrix",
    "positive-and-mutant-proof",
    "design-change-reopen",
    "public-release-abstention",
];
/// Closed set of model and review artifacts that must be impact-assessed.
pub const REQUIRED_IMPACT_ARTIFACTS: [&str; 5] =
    ["M-ID", "M-ORD", "M-LAND", "M-POL", "independent-review"];

fn lowercase_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_object_id(text: &str) -> bool {
    lowercase_hex(text, 40)
}

fn valid_sha256(text: &str) -> bool {
    lowercase_hex(text, 64)
}

fn valid_identity(text: &str) -> bool {
    (1..=160).contains(&text.len())
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'@' | b'/')
        })
}

fn freeze_ids_valid(freeze: FreezeTree<'_>) -> bool {
    valid_object_id(freeze.commit) && valid_object_id(freeze.tree)
}

fn same_freeze(actual: FreezeTree<'_>, expected: FreezeTree<'_>) -> bool {
    actual.commit == expected.commit && actual.tree == expected.tree
}

fn check_freeze(
    out: &mut IndependentAcceptanceIncomplete,
    label: &str,
    actual: FreezeTree<'_>,
    expected: FreezeTree<'_>,
) {
    if !freeze_ids_valid(actual) {
        out.invalid_freeze_ids.push(label.to_string());
    }
    if !same_freeze(actual, expected) {
        out.freeze_mismatches.push(label.to_string());
    }
}

fn check_digest(out: &mut IndependentAcceptanceIncomplete, label: &str, digest: &str) {
    if !valid_sha256(digest) {
        out.invalid_digests.push(label.to_string());
    }
}

fn check_identity(out: &mut IndependentAcceptanceIncomplete, label: &str, identity: &str) {
    if !valid_identity(identity) {
        out.invalid_identities.push(label.to_string());
    }
}

/// Native wire-header role covered by independent corpus evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NativeHeaderRole {
    /// Ballot-selected native-A header.
    NativeA,
    /// Reversal-contingency native-B header.
    NativeB,
}

impl NativeHeaderRole {
    /// Stable machine-readable identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::NativeA => "native-a",
            Self::NativeB => "native-b",
        }
    }

    /// Required roles in deterministic order.
    pub const fn all() -> [Self; 2] {
        [Self::NativeA, Self::NativeB]
    }
}

/// Disposition of one affected model or review artifact after a design change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReopenAction {
    /// Impact assessment found the artifact unaffected.
    NotAffected,
    /// The artifact was reopened for renewed review.
    Reopened,
    /// The artifact was reopened and revalidated against the changed design.
    Revalidated,
}

impl ReopenAction {
    /// Stable machine-readable identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::NotAffected => "not-affected",
            Self::Reopened => "reopened",
            Self::Revalidated => "revalidated",
        }
    }
}

/// Externally verified facts about a human independent publisher or reviewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublisherFacts<'a> {
    /// Stable human reviewer/publisher identity.
    pub identity: &'a str,
    /// SHA-256 digest or immutable pin of the reviewer key/credential record.
    pub key_id_sha256: &'a str,
    /// Externally verified human authorship fact.
    pub human_verified: bool,
    /// Externally verified independence from the implementation producer.
    pub independence_verified: bool,
}

/// Evidence that the private acceptance guide was published immutably.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuidePublication<'a> {
    /// Evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable private guide artifact.
    pub artifact_sha256: &'a str,
    /// Independent publisher facts.
    pub publisher: PublisherFacts<'a>,
    /// Exact audience; must be `private-acceptance-reviewers`.
    pub audience: &'a str,
    /// Exact distribution mode; must be `private`.
    pub distribution: &'a str,
    /// Stable section identifiers present in the immutable guide.
    pub sections: Vec<&'a str>,
    /// Externally verified immutable-artifact fact.
    pub immutable_artifact_verified: bool,
    /// Externally verified exact-freeze scope fact.
    pub exact_scope_verified: bool,
    /// Externally verified fact that publication caused no public release action.
    pub no_public_release_action_verified: bool,
}

/// Positive and intended-mutant coverage for one requirement row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequirementCoverage<'a> {
    /// Exact requirement identifier, for example `16.5`.
    pub requirement: &'a str,
    /// Positive acceptance cases.
    pub positive_cases: usize,
    /// Failing intended-predicate mutant cases.
    pub intended_mutant_cases: usize,
    /// Cases that archived exact error text and exact position.
    pub exact_error_positions: usize,
    /// Cases that verified durable state remained unchanged on refusal.
    pub unchanged_state_checks: usize,
    /// SHA-256 of the immutable requirement evidence artifact.
    pub artifact_sha256: &'a str,
}

/// Machine-readable private test dossier evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestDossier<'a> {
    /// Evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable dossier artifact.
    pub artifact_sha256: &'a str,
    /// Independent test-dossier author facts.
    pub publisher: PublisherFacts<'a>,
    /// Exact audience; must be `private-acceptance-reviewers`.
    pub audience: &'a str,
    /// Exact distribution mode; must be `private`.
    pub distribution: &'a str,
    /// Externally verified immutable-artifact fact.
    pub immutable_artifact_verified: bool,
    /// Externally verified exact-freeze scope fact.
    pub exact_scope_verified: bool,
    /// Requirement coverage rows; exact closed requirement set is required.
    pub requirements: Vec<RequirementCoverage<'a>>,
}

/// Positive/negative evidence for one native header role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderCoverage<'a> {
    /// Exact native header role.
    pub role: NativeHeaderRole,
    /// Positive correctly provisioned cases.
    pub positive_cases: usize,
    /// Negative malformed or mis-provisioned cases.
    pub negative_cases: usize,
    /// Cross-role refusal cases.
    pub cross_role_refusals: usize,
    /// CRC/truncation corruption cases.
    pub crc_cases: usize,
    /// SHA-256 of the immutable header evidence artifact.
    pub artifact_sha256: &'a str,
}

/// Independent corpus acceptance facts for Req 16.1 through Req 16.5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusAcceptance<'a> {
    /// Evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable acceptance report artifact.
    pub artifact_sha256: &'a str,
    /// SHA-256 of the conformance manifest artifact.
    pub conformance_manifest_sha256: &'a str,
    /// SHA-256 of the registry validation artifact.
    pub registry_validation_sha256: &'a str,
    /// SHA-256 of the complete independent corpus archive.
    pub corpus_sha256: &'a str,
    /// SHA-256 of the mutation manifest archive.
    pub mutation_manifest_sha256: &'a str,
    /// SHA-256 of the exact generator command transcript.
    pub exact_command_sha256: &'a str,
    /// SHA-256 of the key-reference manifest.
    pub key_references_sha256: &'a str,
    /// SHA-256 of the independent polarity-check artifact.
    pub polarity_check_sha256: &'a str,
    /// SHA-256 of the independent DF-09 full-verifier report.
    pub df09_report_sha256: &'a str,
    /// Canonical independent generator script path.
    pub generator_script: &'a str,
    /// Exact selected native header identity.
    pub selected_header: &'a str,
    /// Exact independent producer identity/version/implementation pins.
    pub producer: IndependentProducer<'a>,
    /// Aggregate positive corpus cases.
    pub positive_cases: usize,
    /// Aggregate negative corpus cases.
    pub negative_cases: usize,
    /// Aggregate mutation-manifest rows.
    pub mutation_manifest_rows: usize,
    /// Rows in the exact conformance registry.
    pub registry_rows: usize,
    /// Supported wire-record tags in the exact decoder corpus.
    pub supported_tags: usize,
    /// Deterministic family coverage rows.
    pub vector_families: Vec<VectorFamilyCoverage<'a>>,
    /// Native-A/native-B positive and cross-role refusal rows.
    pub header_rows: Vec<HeaderCoverage<'a>>,
    /// Registry and conformance-manifest validation completed.
    pub registry_manifest_validated: bool,
    /// Mutation-manifest rows were complete rather than spot checked.
    pub mutation_manifest_complete: bool,
    /// Corpus byte lengths were recorded completely.
    pub byte_lengths_complete: bool,
    /// Expected exact error positions were recorded completely.
    pub error_positions_complete: bool,
    /// Independent positive/negative polarity check passed.
    pub independent_polarity_check: bool,
    /// Externally verified DF-09 full-verifier acceptance fact.
    pub df09_verified: bool,
}

/// Positive and mutant evidence composed from one prerequisite task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrerequisiteEvidence<'a> {
    /// Exact prerequisite task identifier, for example `7.4`.
    pub task: &'a str,
    /// Exact freeze covered by this prerequisite evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable prerequisite evidence artifact.
    pub artifact_sha256: &'a str,
    /// SHA-256 of the permit, checkpoint, or report artifact produced by that task.
    pub permit_or_report_sha256: &'a str,
    /// Positive cases in the prerequisite evidence.
    pub positive_cases: usize,
    /// Failing intended-predicate mutant cases.
    pub intended_mutant_cases: usize,
    /// Cases that archived exact error text and position.
    pub exact_error_positions: usize,
    /// Externally verified unchanged-durable-state fact for refusals.
    pub unchanged_state_verified: bool,
}

/// One independently produced Linux or Windows acceptance run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformAcceptanceRun<'a> {
    /// Evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// Host platform.
    pub platform: HostPlatform,
    /// SHA-256 of the immutable platform run archive.
    pub artifact_sha256: &'a str,
    /// SHA-256 of the exact guide artifact exercised.
    pub guide_sha256: &'a str,
    /// SHA-256 of the exact dossier artifact exercised.
    pub dossier_sha256: &'a str,
    /// SHA-256 of the exact corpus artifact exercised.
    pub corpus_sha256: &'a str,
    /// Independent runner facts.
    pub runner: PublisherFacts<'a>,
    /// Positive acceptance cases.
    pub positive_cases: usize,
    /// Failing intended-predicate mutant cases.
    pub intended_mutant_cases: usize,
    /// Cases that archived exact error text and position.
    pub exact_error_positions: usize,
    /// Cases that verified unchanged durable state on refusal.
    pub unchanged_state_checks: usize,
    /// Externally verified exact list/execute comparison fact.
    pub list_execute_compare_exact: bool,
    /// Externally verified fact that no test-only adapter exists in production.
    pub production_adapter_absent_verified: bool,
}

/// Impact-assessment row for one model or review artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelReviewImpact<'a> {
    /// Exact artifact identity in the closed impact set.
    pub artifact: &'a str,
    /// Whether the exact design/spec change affects this artifact.
    pub affected: bool,
    /// Required disposition after impact assessment.
    pub action: ReopenAction,
    /// SHA-256 of the artifact version assessed.
    pub artifact_sha256: &'a str,
    /// SHA-256 of the immutable impact/reopen evidence row.
    pub evidence_sha256: &'a str,
    /// Independent human reviewer facts for this row.
    pub reviewer: PublisherFacts<'a>,
}

/// Exact design-change impact and model/review reopen evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesignChangeEvidence<'a> {
    /// Evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of approved requirements at the acceptance baseline.
    pub approved_requirements_sha256: &'a str,
    /// SHA-256 of the approved design at the acceptance baseline.
    pub approved_design_sha256: &'a str,
    /// SHA-256 of approved tasks at the acceptance baseline.
    pub approved_tasks_sha256: &'a str,
    /// SHA-256 of current requirements in the exact freeze.
    pub current_requirements_sha256: &'a str,
    /// SHA-256 of current design in the exact freeze.
    pub current_design_sha256: &'a str,
    /// SHA-256 of current tasks in the exact freeze.
    pub current_tasks_sha256: &'a str,
    /// SHA-256 of the immutable impact assessment artifact.
    pub impact_assessment_sha256: &'a str,
    /// Declared design/spec-change state; must match exact hash comparison.
    pub design_changed: bool,
    /// Closed matrix covering every model/review artifact.
    pub impact_rows: Vec<ModelReviewImpact<'a>>,
    /// Externally verified unchanged-scope fact when there is no design change.
    pub unchanged_scope_verified: bool,
    /// Externally verified stale-evidence invalidation fact when design changed.
    pub stale_evidence_invalidated: bool,
}

/// Explicit evidence that this private publication took no public release action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseAbstention<'a> {
    /// Evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable abstention audit artifact.
    pub artifact_sha256: &'a str,
    /// Exact publication-rights token; must be `none-implied`.
    pub publication_rights: &'a str,
    /// Exact distribution mode; must be `private`.
    pub distribution: &'a str,
    /// Exact public-release action token; must be `none`.
    pub public_release_action: &'a str,
    /// Number of public artifacts created; must be zero.
    pub public_artifact_count: usize,
    /// Externally verified no-public-release-action fact.
    pub no_public_release_action_verified: bool,
    /// Externally verified fact that the public release gate was not invoked.
    pub release_gate_not_invoked_verified: bool,
}

/// Complete immutable independent acceptance packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentAcceptancePacket<'a> {
    /// Packet schema version.
    pub schema_version: &'a str,
    /// Exact freeze named inside the packet.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the packet-level immutable evidence manifest.
    pub evidence_manifest_sha256: &'a str,
    /// Private guide publication evidence.
    pub guide: GuidePublication<'a>,
    /// Private machine-readable test dossier evidence.
    pub dossier: TestDossier<'a>,
    /// Independent corpus acceptance evidence.
    pub corpus: CorpusAcceptance<'a>,
    /// Closed prerequisite-task evidence rows.
    pub prerequisites: Vec<PrerequisiteEvidence<'a>>,
    /// Closed Linux/Windows acceptance-run rows.
    pub platforms: Vec<PlatformAcceptanceRun<'a>>,
    /// Exact design-change impact and reopen evidence.
    pub design_change: DesignChangeEvidence<'a>,
    /// Explicit public-release abstention evidence.
    pub release_abstention: ReleaseAbstention<'a>,
}

/// Machine-inspectable incomplete-closure report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndependentAcceptanceIncomplete {
    /// Any nested schema/version did not match its exact pinned value.
    pub wrong_schema_version: bool,
    /// Freeze object IDs were malformed.
    pub invalid_freeze_ids: Vec<String>,
    /// A nested artifact named a different exact freeze.
    pub freeze_mismatches: Vec<String>,
    /// Artifact/key digests were malformed or empty.
    pub invalid_digests: Vec<String>,
    /// Publisher or reviewer identities were malformed or empty.
    pub invalid_identities: Vec<String>,
    /// Guide publication failures.
    pub guide_failures: Vec<String>,
    /// Test dossier failures.
    pub dossier_failures: Vec<String>,
    /// Missing requirement coverage rows.
    pub missing_requirements: Vec<&'static str>,
    /// Duplicate requirement coverage rows.
    pub duplicate_requirements: Vec<String>,
    /// Orphan requirement coverage rows.
    pub orphan_requirements: Vec<String>,
    /// Corpus acceptance failures.
    pub corpus_failures: Vec<String>,
    /// Missing deterministic vector-family rows.
    pub missing_vector_families: Vec<&'static str>,
    /// Duplicate deterministic vector-family rows.
    pub duplicate_vector_families: Vec<String>,
    /// Orphan deterministic vector-family rows.
    pub orphan_vector_families: Vec<String>,
    /// Missing prerequisite-task rows.
    pub missing_prerequisites: Vec<&'static str>,
    /// Duplicate prerequisite-task rows.
    pub duplicate_prerequisites: Vec<String>,
    /// Orphan prerequisite-task rows.
    pub orphan_prerequisites: Vec<String>,
    /// Platform-run failures.
    pub platform_failures: Vec<String>,
    /// Design-change impact/reopen failures.
    pub design_change_failures: Vec<String>,
    /// Missing model/review impact rows.
    pub missing_impact_artifacts: Vec<&'static str>,
    /// Duplicate model/review impact rows.
    pub duplicate_impact_artifacts: Vec<String>,
    /// Orphan model/review impact rows.
    pub orphan_impact_artifacts: Vec<String>,
    /// Public-release abstention failures.
    pub release_abstention_failures: Vec<String>,
    /// In-repo prerequisite registries failed to compile.
    pub prerequisite_failures: Vec<String>,
}

impl IndependentAcceptanceIncomplete {
    /// Whether any fail-closed insufficiency was detected.
    pub fn any(&self) -> bool {
        self.wrong_schema_version
            || !self.invalid_freeze_ids.is_empty()
            || !self.freeze_mismatches.is_empty()
            || !self.invalid_digests.is_empty()
            || !self.invalid_identities.is_empty()
            || !self.guide_failures.is_empty()
            || !self.dossier_failures.is_empty()
            || !self.missing_requirements.is_empty()
            || !self.duplicate_requirements.is_empty()
            || !self.orphan_requirements.is_empty()
            || !self.corpus_failures.is_empty()
            || !self.missing_vector_families.is_empty()
            || !self.duplicate_vector_families.is_empty()
            || !self.orphan_vector_families.is_empty()
            || !self.missing_prerequisites.is_empty()
            || !self.duplicate_prerequisites.is_empty()
            || !self.orphan_prerequisites.is_empty()
            || !self.platform_failures.is_empty()
            || !self.design_change_failures.is_empty()
            || !self.missing_impact_artifacts.is_empty()
            || !self.duplicate_impact_artifacts.is_empty()
            || !self.orphan_impact_artifacts.is_empty()
            || !self.release_abstention_failures.is_empty()
            || !self.prerequisite_failures.is_empty()
    }
}

/// Independent acceptance checker error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndependentAcceptanceError {
    /// One or more closure facts were missing, malformed, hollow, duplicated,
    /// mismatched, or bound to the wrong freeze.
    Incomplete(Box<IndependentAcceptanceIncomplete>),
}

impl fmt::Display for IndependentAcceptanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(report) => write!(
                f,
                "{ERR_INDEPENDENT_ACCEPTANCE_INCOMPLETE} wrong_schema_version={} freeze_mismatches={} invalid_digests={} missing_requirements={} duplicate_requirements={} orphan_requirements={} missing_vector_families={} missing_prerequisites={} platform_failures={} design_change_failures={} release_abstention_failures={}",
                u8::from(report.wrong_schema_version),
                report.freeze_mismatches.len(),
                report.invalid_digests.len(),
                report.missing_requirements.len(),
                report.duplicate_requirements.len(),
                report.orphan_requirements.len(),
                report.missing_vector_families.len(),
                report.missing_prerequisites.len(),
                report.platform_failures.len(),
                report.design_change_failures.len(),
                report.release_abstention_failures.len()
            ),
        }
    }
}

impl std::error::Error for IndependentAcceptanceError {}

/// Successful acceptance summary. This is evidence for private independent
/// acceptance only and is not a public-release authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndependentAcceptanceVerification {
    /// Requirement rows closed in the dossier.
    pub requirements: usize,
    /// Prerequisite task rows composed.
    pub prerequisite_tasks: usize,
    /// Deterministic vector families closed.
    pub vector_families: usize,
    /// Positive corpus cases.
    pub positive_cases: usize,
    /// Negative corpus cases.
    pub negative_cases: usize,
    /// Intended mutant cases in the dossier.
    pub mutant_cases: usize,
    /// Platform runs closed.
    pub platform_runs: usize,
    /// Model/review rows reopened.
    pub reopened_items: usize,
    /// Model/review rows revalidated after reopening.
    pub revalidated_items: usize,
}

fn check_publisher(
    out: &mut IndependentAcceptanceIncomplete,
    label: &str,
    publisher: PublisherFacts<'_>,
    failure_bucket: fn(&mut IndependentAcceptanceIncomplete) -> &mut Vec<String>,
) {
    check_identity(out, &format!("{label}.identity"), publisher.identity);
    check_digest(
        out,
        &format!("{label}.key_id_sha256"),
        publisher.key_id_sha256,
    );
    if !publisher.human_verified {
        failure_bucket(out).push(format!("{label}: human authorship not externally verified"));
    }
    if !publisher.independence_verified {
        failure_bucket(out).push(format!("{label}: independence not externally verified"));
    }
}

fn check_producer(out: &mut IndependentAcceptanceIncomplete, producer: IndependentProducer<'_>) {
    check_identity(out, "corpus.producer.identity", producer.identity);
    check_digest(
        out,
        "corpus.producer.implementation_sha256",
        producer.implementation_sha256,
    );
    check_digest(
        out,
        "corpus.producer.input_manifest_sha256",
        producer.input_manifest_sha256,
    );
    if producer.identity != FD15_GENERATOR_IDENTITY
        || producer.version != FD15_GENERATOR_VERSION
        || producer.implementation_sha256 != FD15_GENERATOR_SHA256
        || producer.input_manifest_sha256 != FD15_INPUTS_SHA256
    {
        out.corpus_failures
            .push("producer: independent generator pin mismatch".to_string());
    }
    if !producer.independence_verified {
        out.corpus_failures
            .push("producer: independence not externally verified".to_string());
    }
    if !producer.no_production_parser_reuse_verified {
        out.corpus_failures
            .push("producer: production parser reuse not excluded".to_string());
    }
    if !producer.no_production_encoder_reuse_verified {
        out.corpus_failures
            .push("producer: production encoder reuse not excluded".to_string());
    }
}

fn check_guide(
    out: &mut IndependentAcceptanceIncomplete,
    freeze: FreezeTree<'_>,
    guide: &GuidePublication<'_>,
) {
    if guide.schema_version != GUIDE_PUBLICATION_SCHEMA {
        out.wrong_schema_version = true;
    }
    check_freeze(out, "guide", guide.freeze, freeze);
    check_digest(out, "guide.artifact_sha256", guide.artifact_sha256);
    check_publisher(out, "guide.publisher", guide.publisher, |out| {
        &mut out.guide_failures
    });
    if guide.audience != REQUIRED_AUDIENCE {
        out.guide_failures.push("audience mismatch".to_string());
    }
    if guide.distribution != PRIVATE_DISTRIBUTION {
        out.guide_failures
            .push("distribution is not private".to_string());
    }
    if !guide.immutable_artifact_verified {
        out.guide_failures
            .push("immutable artifact not externally verified".to_string());
    }
    if !guide.exact_scope_verified {
        out.guide_failures
            .push("exact freeze scope not externally verified".to_string());
    }
    if !guide.no_public_release_action_verified {
        out.guide_failures
            .push("no-public-release action not externally verified".to_string());
    }
    let mut seen = BTreeSet::new();
    for section in &guide.sections {
        if section.is_empty() || section.bytes().any(|b| b.is_ascii_control()) {
            out.guide_failures
                .push("invalid section identifier".to_string());
        }
        if !seen.insert(*section) {
            out.guide_failures
                .push(format!("duplicate guide section {section}"));
        }
    }
    for required in REQUIRED_GUIDE_SECTIONS {
        if !seen.contains(required) {
            out.guide_failures
                .push(format!("missing guide section {required}"));
        }
    }
}

fn check_dossier(
    out: &mut IndependentAcceptanceIncomplete,
    freeze: FreezeTree<'_>,
    dossier: &TestDossier<'_>,
) {
    if dossier.schema_version != TEST_DOSSIER_SCHEMA {
        out.wrong_schema_version = true;
    }
    check_freeze(out, "dossier", dossier.freeze, freeze);
    check_digest(out, "dossier.artifact_sha256", dossier.artifact_sha256);
    check_publisher(out, "dossier.publisher", dossier.publisher, |out| {
        &mut out.dossier_failures
    });
    if dossier.audience != REQUIRED_AUDIENCE {
        out.dossier_failures.push("audience mismatch".to_string());
    }
    if dossier.distribution != PRIVATE_DISTRIBUTION {
        out.dossier_failures
            .push("distribution is not private".to_string());
    }
    if !dossier.immutable_artifact_verified {
        out.dossier_failures
            .push("immutable artifact not externally verified".to_string());
    }
    if !dossier.exact_scope_verified {
        out.dossier_failures
            .push("exact freeze scope not externally verified".to_string());
    }
    let mut seen = BTreeSet::new();
    for row in &dossier.requirements {
        if !REQUIRED_REQUIREMENTS.contains(&row.requirement) {
            out.orphan_requirements.push(row.requirement.to_string());
        }
        if !seen.insert(row.requirement) {
            out.duplicate_requirements.push(row.requirement.to_string());
        }
        check_digest(
            out,
            &format!("dossier.requirements.{}.artifact_sha256", row.requirement),
            row.artifact_sha256,
        );
        if row.positive_cases == 0 {
            out.dossier_failures
                .push(format!("{}: positive cases are hollow", row.requirement));
        }
        if row.intended_mutant_cases == 0 {
            out.dossier_failures
                .push(format!("{}: intended mutants are hollow", row.requirement));
        }
        if row.exact_error_positions != row.intended_mutant_cases {
            out.dossier_failures.push(format!(
                "{}: exact error positions do not cover every mutant",
                row.requirement
            ));
        }
        if row.unchanged_state_checks != row.intended_mutant_cases {
            out.dossier_failures.push(format!(
                "{}: unchanged-state checks do not cover every mutant",
                row.requirement
            ));
        }
    }
    for required in REQUIRED_REQUIREMENTS {
        if !seen.contains(required) {
            out.missing_requirements.push(required);
        }
    }
}

fn check_corpus(
    out: &mut IndependentAcceptanceIncomplete,
    freeze: FreezeTree<'_>,
    corpus: &CorpusAcceptance<'_>,
) {
    if corpus.schema_version != CORPUS_ACCEPTANCE_SCHEMA {
        out.wrong_schema_version = true;
    }
    check_freeze(out, "corpus", corpus.freeze, freeze);
    for (label, digest) in [
        ("corpus.artifact_sha256", corpus.artifact_sha256),
        (
            "corpus.conformance_manifest_sha256",
            corpus.conformance_manifest_sha256,
        ),
        (
            "corpus.registry_validation_sha256",
            corpus.registry_validation_sha256,
        ),
        ("corpus.corpus_sha256", corpus.corpus_sha256),
        (
            "corpus.mutation_manifest_sha256",
            corpus.mutation_manifest_sha256,
        ),
        ("corpus.exact_command_sha256", corpus.exact_command_sha256),
        ("corpus.key_references_sha256", corpus.key_references_sha256),
        ("corpus.polarity_check_sha256", corpus.polarity_check_sha256),
        ("corpus.df09_report_sha256", corpus.df09_report_sha256),
    ] {
        check_digest(out, label, digest);
    }
    check_producer(out, corpus.producer);
    if corpus.generator_script != REQUIRED_GENERATOR_SCRIPT {
        out.corpus_failures
            .push("generator script path mismatch".to_string());
    }
    if corpus.selected_header != SELECTED_HEADER {
        out.corpus_failures
            .push("selected header mismatch".to_string());
    }
    for (label, verified) in [
        (
            "registry/conformance manifest validation incomplete",
            corpus.registry_manifest_validated,
        ),
        (
            "mutation manifest incomplete",
            corpus.mutation_manifest_complete,
        ),
        ("byte lengths incomplete", corpus.byte_lengths_complete),
        (
            "exact error positions incomplete",
            corpus.error_positions_complete,
        ),
        (
            "independent polarity check incomplete",
            corpus.independent_polarity_check,
        ),
    ] {
        if !verified {
            out.corpus_failures.push(label.to_string());
        }
    }
    if corpus.positive_cases == 0
        || corpus.negative_cases == 0
        || corpus.mutation_manifest_rows == 0
    {
        out.corpus_failures
            .push("aggregate corpus counts are hollow".to_string());
    }
    if !corpus.df09_verified {
        out.corpus_failures
            .push("DF-09 full verifier acceptance not externally verified".to_string());
    }

    let registry_rows = match m4_conformance_manifest() {
        Ok(manifest) => manifest.rows().count(),
        Err(_) => {
            out.prerequisite_failures
                .push("m4_conformance_manifest does not compile".to_string());
            0
        }
    };
    let supported_tags = match m4_decoder_corpus() {
        Ok(decoder) => decoder.targets().count(),
        Err(_) => {
            out.prerequisite_failures
                .push("m4_decoder_corpus does not compile".to_string());
            0
        }
    };
    if registry_rows != 0 && corpus.registry_rows != registry_rows {
        out.corpus_failures
            .push("conformance registry row count mismatch".to_string());
    }
    if supported_tags != 0 && corpus.supported_tags != supported_tags {
        out.corpus_failures
            .push("supported wire-tag count mismatch".to_string());
    }

    let mut seen = BTreeSet::new();
    let mut positive_sum = 0usize;
    let mut negative_sum = 0usize;
    let mut mutation_sum = 0usize;
    for row in &corpus.vector_families {
        if !REQUIRED_VECTOR_FAMILIES.contains(&row.family) {
            out.orphan_vector_families.push(row.family.to_string());
        }
        if !seen.insert(row.family) {
            out.duplicate_vector_families.push(row.family.to_string());
        }
        check_digest(
            out,
            &format!("corpus.vector_families.{}.artifact_sha256", row.family),
            row.artifact_sha256,
        );
        if row.positive_cases == 0
            || row.negative_cases == 0
            || row.single_field_mutations == 0
            || row.valid_prefix_truncations == 0
        {
            out.corpus_failures
                .push(format!("{}: family coverage is hollow", row.family));
        }
        positive_sum = positive_sum.saturating_add(row.positive_cases);
        negative_sum = negative_sum.saturating_add(row.negative_cases);
        mutation_sum = mutation_sum
            .saturating_add(row.single_field_mutations)
            .saturating_add(row.valid_prefix_truncations);
    }
    for required in REQUIRED_VECTOR_FAMILIES {
        if !seen.contains(required) {
            out.missing_vector_families.push(required);
        }
    }
    if seen.len() == REQUIRED_VECTOR_FAMILIES.len() {
        if positive_sum != corpus.positive_cases {
            out.corpus_failures
                .push("family positive totals do not match corpus aggregate".to_string());
        }
        if negative_sum != corpus.negative_cases {
            out.corpus_failures
                .push("family negative totals do not match corpus aggregate".to_string());
        }
        if mutation_sum != corpus.mutation_manifest_rows {
            out.corpus_failures
                .push("family mutation totals do not match mutation manifest".to_string());
        }
    }

    let mut headers = BTreeSet::new();
    for row in &corpus.header_rows {
        if !headers.insert(row.role) {
            out.corpus_failures
                .push(format!("duplicate header role {}", row.role.id()));
        }
        check_digest(
            out,
            &format!("corpus.header_rows.{}.artifact_sha256", row.role.id()),
            row.artifact_sha256,
        );
        if row.positive_cases == 0
            || row.negative_cases == 0
            || row.cross_role_refusals == 0
            || row.crc_cases == 0
        {
            out.corpus_failures
                .push(format!("{}: header coverage is hollow", row.role.id()));
        }
    }
    for role in NativeHeaderRole::all() {
        if !headers.contains(&role) {
            out.corpus_failures
                .push(format!("missing header role {}", role.id()));
        }
    }
}

fn check_prerequisites(
    out: &mut IndependentAcceptanceIncomplete,
    freeze: FreezeTree<'_>,
    prerequisites: &[PrerequisiteEvidence<'_>],
) {
    let mut seen = BTreeSet::new();
    for row in prerequisites {
        check_freeze(
            out,
            &format!("prerequisites.{}", row.task),
            row.freeze,
            freeze,
        );
        if !REQUIRED_PREREQUISITE_TASKS.contains(&row.task) {
            out.orphan_prerequisites.push(row.task.to_string());
        }
        if !seen.insert(row.task) {
            out.duplicate_prerequisites.push(row.task.to_string());
        }
        check_digest(
            out,
            &format!("prerequisites.{}.artifact_sha256", row.task),
            row.artifact_sha256,
        );
        check_digest(
            out,
            &format!("prerequisites.{}.permit_or_report_sha256", row.task),
            row.permit_or_report_sha256,
        );
        if row.positive_cases == 0 || row.intended_mutant_cases == 0 {
            out.prerequisite_failures
                .push(format!("{}: prerequisite counts are hollow", row.task));
        }
        if row.exact_error_positions != row.intended_mutant_cases {
            out.prerequisite_failures.push(format!(
                "{}: exact error positions do not cover every mutant",
                row.task
            ));
        }
        if !row.unchanged_state_verified {
            out.prerequisite_failures.push(format!(
                "{}: unchanged durable state not verified",
                row.task
            ));
        }
    }
    for required in REQUIRED_PREREQUISITE_TASKS {
        if !seen.contains(required) {
            out.missing_prerequisites.push(required);
        }
    }
}

fn check_platforms(
    out: &mut IndependentAcceptanceIncomplete,
    freeze: FreezeTree<'_>,
    packet: &IndependentAcceptancePacket<'_>,
) {
    let mut seen = BTreeSet::new();
    for row in &packet.platforms {
        if row.schema_version != PLATFORM_RUN_SCHEMA {
            out.wrong_schema_version = true;
        }
        check_freeze(
            out,
            &format!("platforms.{}", row.platform.id()),
            row.freeze,
            freeze,
        );
        if !seen.insert(row.platform) {
            out.platform_failures
                .push(format!("duplicate platform {}", row.platform.id()));
        }
        check_digest(
            out,
            &format!("platforms.{}.artifact_sha256", row.platform.id()),
            row.artifact_sha256,
        );
        check_digest(
            out,
            &format!("platforms.{}.guide_sha256", row.platform.id()),
            row.guide_sha256,
        );
        check_digest(
            out,
            &format!("platforms.{}.dossier_sha256", row.platform.id()),
            row.dossier_sha256,
        );
        check_digest(
            out,
            &format!("platforms.{}.corpus_sha256", row.platform.id()),
            row.corpus_sha256,
        );
        check_publisher(
            out,
            &format!("platforms.{}.runner", row.platform.id()),
            row.runner,
            |out| &mut out.platform_failures,
        );
        if row.guide_sha256 != packet.guide.artifact_sha256 {
            out.platform_failures
                .push(format!("{}: guide digest mismatch", row.platform.id()));
        }
        if row.dossier_sha256 != packet.dossier.artifact_sha256 {
            out.platform_failures
                .push(format!("{}: dossier digest mismatch", row.platform.id()));
        }
        if row.corpus_sha256 != packet.corpus.corpus_sha256 {
            out.platform_failures
                .push(format!("{}: corpus digest mismatch", row.platform.id()));
        }
        if row.positive_cases == 0 || row.intended_mutant_cases == 0 {
            out.platform_failures
                .push(format!("{}: platform counts are hollow", row.platform.id()));
        }
        if row.exact_error_positions != row.intended_mutant_cases {
            out.platform_failures.push(format!(
                "{}: exact error positions do not cover every mutant",
                row.platform.id()
            ));
        }
        if row.unchanged_state_checks != row.intended_mutant_cases {
            out.platform_failures.push(format!(
                "{}: unchanged-state checks do not cover every mutant",
                row.platform.id()
            ));
        }
        if !row.list_execute_compare_exact {
            out.platform_failures.push(format!(
                "{}: list/execute comparison not exact",
                row.platform.id()
            ));
        }
        if !row.production_adapter_absent_verified {
            out.platform_failures.push(format!(
                "{}: production adapter absence not verified",
                row.platform.id()
            ));
        }
    }
    for platform in HostPlatform::all() {
        if !seen.contains(&platform) {
            out.platform_failures
                .push(format!("missing platform {}", platform.id()));
        }
    }
    if let (Some(linux), Some(windows)) = (
        packet
            .platforms
            .iter()
            .find(|row| row.platform == HostPlatform::Linux),
        packet
            .platforms
            .iter()
            .find(|row| row.platform == HostPlatform::Windows),
    ) {
        if linux.positive_cases != windows.positive_cases
            || linux.intended_mutant_cases != windows.intended_mutant_cases
        {
            out.platform_failures
                .push("Linux/Windows acceptance counts diverge".to_string());
        }
    }
}

fn check_design_change(
    out: &mut IndependentAcceptanceIncomplete,
    freeze: FreezeTree<'_>,
    design: &DesignChangeEvidence<'_>,
) {
    if design.schema_version != DESIGN_CHANGE_SCHEMA {
        out.wrong_schema_version = true;
    }
    check_freeze(out, "design_change", design.freeze, freeze);
    for (label, digest) in [
        (
            "design_change.approved_requirements_sha256",
            design.approved_requirements_sha256,
        ),
        (
            "design_change.approved_design_sha256",
            design.approved_design_sha256,
        ),
        (
            "design_change.approved_tasks_sha256",
            design.approved_tasks_sha256,
        ),
        (
            "design_change.current_requirements_sha256",
            design.current_requirements_sha256,
        ),
        (
            "design_change.current_design_sha256",
            design.current_design_sha256,
        ),
        (
            "design_change.current_tasks_sha256",
            design.current_tasks_sha256,
        ),
        (
            "design_change.impact_assessment_sha256",
            design.impact_assessment_sha256,
        ),
    ] {
        check_digest(out, label, digest);
    }
    let hashes_changed = design.approved_requirements_sha256 != design.current_requirements_sha256
        || design.approved_design_sha256 != design.current_design_sha256
        || design.approved_tasks_sha256 != design.current_tasks_sha256;
    if design.design_changed != hashes_changed {
        out.design_change_failures
            .push("declared design-change state does not match exact hashes".to_string());
    }

    let mut seen = BTreeSet::new();
    let mut affected_count = 0usize;
    for row in &design.impact_rows {
        if !REQUIRED_IMPACT_ARTIFACTS.contains(&row.artifact) {
            out.orphan_impact_artifacts.push(row.artifact.to_string());
        }
        if !seen.insert(row.artifact) {
            out.duplicate_impact_artifacts
                .push(row.artifact.to_string());
        }
        check_digest(
            out,
            &format!("design_change.impact_rows.{}.artifact_sha256", row.artifact),
            row.artifact_sha256,
        );
        check_digest(
            out,
            &format!("design_change.impact_rows.{}.evidence_sha256", row.artifact),
            row.evidence_sha256,
        );
        check_publisher(
            out,
            &format!("design_change.impact_rows.{}.reviewer", row.artifact),
            row.reviewer,
            |out| &mut out.design_change_failures,
        );
        if !hashes_changed && row.affected {
            out.design_change_failures.push(format!(
                "{}: artifact is affected despite unchanged design/spec hashes",
                row.artifact
            ));
        }
        match (row.affected, row.action) {
            (false, ReopenAction::NotAffected) => {}
            (true, ReopenAction::Reopened | ReopenAction::Revalidated) => {
                affected_count = affected_count.saturating_add(1);
            }
            (false, ReopenAction::Reopened | ReopenAction::Revalidated) => {
                out.design_change_failures.push(format!(
                    "{}: action says reopened but impact says unaffected",
                    row.artifact
                ));
            }
            (true, ReopenAction::NotAffected) => {
                out.design_change_failures.push(format!(
                    "{}: affected artifact was not reopened",
                    row.artifact
                ));
            }
        }
    }
    for required in REQUIRED_IMPACT_ARTIFACTS {
        if !seen.contains(required) {
            out.missing_impact_artifacts.push(required);
        }
    }
    if hashes_changed {
        if affected_count == 0 {
            out.design_change_failures
                .push("design changed but no affected artifact was identified".to_string());
        }
        if !design.stale_evidence_invalidated {
            out.design_change_failures
                .push("stale evidence invalidation not verified".to_string());
        }
    } else if !design.unchanged_scope_verified {
        out.design_change_failures
            .push("unchanged design scope not externally verified".to_string());
    }
}

fn check_release_abstention(
    out: &mut IndependentAcceptanceIncomplete,
    freeze: FreezeTree<'_>,
    abstention: &ReleaseAbstention<'_>,
) {
    if abstention.schema_version != RELEASE_ABSTENTION_SCHEMA {
        out.wrong_schema_version = true;
    }
    check_freeze(out, "release_abstention", abstention.freeze, freeze);
    check_digest(
        out,
        "release_abstention.artifact_sha256",
        abstention.artifact_sha256,
    );
    if abstention.publication_rights != PUBLICATION_RIGHTS_NONE_IMPLIED {
        out.release_abstention_failures
            .push("publication rights are not none-implied".to_string());
    }
    if abstention.distribution != PRIVATE_DISTRIBUTION {
        out.release_abstention_failures
            .push("distribution is not private".to_string());
    }
    if abstention.public_release_action != PUBLIC_RELEASE_ACTION_NONE {
        out.release_abstention_failures
            .push("public release action is not none".to_string());
    }
    if abstention.public_artifact_count != 0 {
        out.release_abstention_failures
            .push("public artifact count is nonzero".to_string());
    }
    if !abstention.no_public_release_action_verified {
        out.release_abstention_failures
            .push("no public release action not externally verified".to_string());
    }
    if !abstention.release_gate_not_invoked_verified {
        out.release_abstention_failures
            .push("release gate non-invocation not externally verified".to_string());
    }
}

/// Evaluate a complete independent acceptance packet against an exact external freeze.
pub fn evaluate_independent_acceptance(
    freeze: FreezeTree<'_>,
    packet: &IndependentAcceptancePacket<'_>,
) -> Result<IndependentAcceptanceVerification, IndependentAcceptanceError> {
    let mut out = IndependentAcceptanceIncomplete::default();
    if !freeze_ids_valid(freeze) {
        out.invalid_freeze_ids.push("external_freeze".to_string());
    }
    if packet.schema_version != ACCEPTANCE_PACKET_SCHEMA {
        out.wrong_schema_version = true;
    }
    check_freeze(&mut out, "packet", packet.freeze, freeze);
    check_digest(
        &mut out,
        "evidence_manifest_sha256",
        packet.evidence_manifest_sha256,
    );

    check_guide(&mut out, freeze, &packet.guide);
    check_dossier(&mut out, freeze, &packet.dossier);
    check_corpus(&mut out, freeze, &packet.corpus);
    check_prerequisites(&mut out, freeze, &packet.prerequisites);
    check_platforms(&mut out, freeze, packet);
    check_design_change(&mut out, freeze, &packet.design_change);
    check_release_abstention(&mut out, freeze, &packet.release_abstention);

    if out.any() {
        return Err(IndependentAcceptanceError::Incomplete(Box::new(out)));
    }
    Ok(IndependentAcceptanceVerification {
        requirements: packet.dossier.requirements.len(),
        prerequisite_tasks: packet.prerequisites.len(),
        vector_families: packet.corpus.vector_families.len(),
        positive_cases: packet.corpus.positive_cases,
        negative_cases: packet.corpus.negative_cases,
        mutant_cases: packet
            .dossier
            .requirements
            .iter()
            .map(|row| row.intended_mutant_cases)
            .sum(),
        platform_runs: packet.platforms.len(),
        reopened_items: packet
            .design_change
            .impact_rows
            .iter()
            .filter(|row| row.action == ReopenAction::Reopened)
            .count(),
        revalidated_items: packet
            .design_change
            .impact_rows
            .iter()
            .filter(|row| row.action == ReopenAction::Revalidated)
            .count(),
    })
}
