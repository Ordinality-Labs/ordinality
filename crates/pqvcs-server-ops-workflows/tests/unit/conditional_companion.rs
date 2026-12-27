use pqvcs_server_error::error::ErrorClass;
use std::collections::BTreeSet;

use pqvcs_server_ops_workflows::conditional_companion::{
    evaluate_conditional_companion_checkpoint, ActivationFacts, CapabilityDecision,
    CapabilityEntry, CapabilityEvidence, CompanionCapability, ConditionalCompanionError,
    ConditionalCompanionIncomplete, ConditionalCompanionVerification, PositiveArtifact,
    RefusalEvidence, RefusalEvidenceKind, RefusalObservation, SignedFd00eManifest,
    CONDITIONAL_COMPANION_SCHEMA_VERSION, FD00E_MANIFEST_SCHEMA_VERSION,
};

const REVIEW_REQS: &[&str] = &["10.5"];
const CI_REQS: &[&str] = &["11.4"];
const SCAN_REQS: &[&str] = &["10.4", "10.6"];
const RELEASE_REQS: &[&str] = &["12.1", "12.2", "12.3"];
const AGENT_REQS: &[&str] = &["11.1", "11.2", "11.3", "11.5", "11.6"];
const INTENT_REQS: &[&str] = &["11.1", "11.2", "11.3", "11.5"];
const REDACTION_REQS: &[&str] = &["13.1", "13.2", "13.3", "13.4"];
const REGIONAL_REQS: &[&str] = &["13.1", "13.3"];
const EXPORT_REQS: &[&str] = &["14.3"];

fn digest(fill: u8) -> [u8; 32] {
    [fill; 32]
}

fn requirements(capability: CompanionCapability) -> &'static [&'static str] {
    match capability {
        CompanionCapability::ReviewCompanion => REVIEW_REQS,
        CompanionCapability::CiEvidence => CI_REQS,
        CompanionCapability::ScanEvidence => SCAN_REQS,
        CompanionCapability::ArtifactRelease => RELEASE_REQS,
        CompanionCapability::AgentRunExtended => AGENT_REQS,
        CompanionCapability::IntentBinding => INTENT_REQS,
        CompanionCapability::RedactionExecution => REDACTION_REQS,
        CompanionCapability::RegionalGitBody => REGIONAL_REQS,
        CompanionCapability::HttpProofExport => EXPORT_REQS,
    }
}

fn entry(capability: CompanionCapability, decision: CapabilityDecision) -> CapabilityEntry {
    CapabilityEntry {
        capability,
        decision,
        activation: ActivationFacts::signed_manifest_only(),
    }
}

fn manifest<'a>(entries: &'a [CapabilityEntry]) -> SignedFd00eManifest<'a> {
    SignedFd00eManifest {
        schema_version: FD00E_MANIFEST_SCHEMA_VERSION,
        manifest_sha256: digest(0x11),
        compensating_refusals_sha256: digest(0x12),
        signer_identity: "fd00e-signer",
        signature_sha256: digest(0x13),
        signature_verified: true,
        signature_binds_manifest: true,
        signer_authorized: true,
        entries,
    }
}

fn entries(decision: CapabilityDecision) -> Vec<CapabilityEntry> {
    CompanionCapability::all()
        .into_iter()
        .map(|capability| entry(capability, decision))
        .collect()
}

fn positive(capability: CompanionCapability) -> PositiveArtifact<'static> {
    PositiveArtifact {
        capability,
        manifest_sha256: digest(0x11),
        artifact_sha256: digest(0x21),
        producer: "checkpoint-tests",
        test_selector: "conditional_companion::tests::positive",
        passed_cases: 1,
        requirements: requirements(capability),
    }
}

fn observation(code: &'static str, fill: u8) -> RefusalObservation<'static> {
    RefusalObservation {
        code,
        position: 0,
        state_before_sha256: digest(fill),
        state_after_sha256: digest(fill),
    }
}

fn refusal_for(
    capability: CompanionCapability,
    kind: RefusalEvidenceKind,
) -> RefusalEvidence<'static> {
    let observation = observation("ERR_RECORD_NOT_ENABLED", 0x31);
    RefusalEvidence {
        kind,
        capability,
        manifest_sha256: digest(0x11),
        artifact_sha256: digest(0x32),
        producer: "checkpoint-tests",
        test_selector: kind.id(),
        first: observation,
        repeated: observation,
    }
}

fn evidence_row(
    capability: CompanionCapability,
    decision: CapabilityDecision,
) -> CapabilityEvidence<'static> {
    let mut row = CapabilityEvidence::empty(capability);
    match decision {
        CapabilityDecision::Enabled => {
            row.off_profile_refusal =
                Some(refusal_for(capability, RefusalEvidenceKind::OffProfile));
        }
        CapabilityDecision::Disabled => {
            row.install_refusal = Some(refusal_for(
                capability,
                RefusalEvidenceKind::DisabledInstall,
            ));
            row.admission_refusal = Some(refusal_for(
                capability,
                RefusalEvidenceKind::DisabledAdmission,
            ));
            row.replay_refusal = Some(refusal_for(capability, RefusalEvidenceKind::DisabledReplay));
        }
    }
    row
}

fn rows_for(decision: CapabilityDecision) -> Vec<CapabilityEvidence<'static>> {
    CompanionCapability::all()
        .into_iter()
        .map(|capability| {
            let mut row = evidence_row(capability, decision);
            if decision == CapabilityDecision::Enabled {
                row.positive = vec![positive(capability)];
            }
            row
        })
        .collect()
}

fn evaluate(
    entries: &[CapabilityEntry],
    rows: &[CapabilityEvidence<'static>],
) -> Result<ConditionalCompanionVerification, ConditionalCompanionError> {
    let manifest = manifest(entries);
    evaluate_conditional_companion_checkpoint(CONDITIONAL_COMPANION_SCHEMA_VERSION, &manifest, rows)
}

fn incomplete(
    result: Result<ConditionalCompanionVerification, ConditionalCompanionError>,
) -> ConditionalCompanionIncomplete {
    match result {
        Err(ConditionalCompanionError::Incomplete(report)) => *report,
        Ok(_) => panic!("checkpoint unexpectedly passed"),
    }
}

#[test]
fn canonical_inventory_is_closed_and_covers_the_checkpoint_families() {
    let capabilities = CompanionCapability::all();
    assert_eq!(capabilities.len(), 9);
    let mut ids = BTreeSet::new();
    let mut families = BTreeSet::new();
    for capability in capabilities {
        assert!(ids.insert(capability.id()));
        assert!(!capability.requirements().is_empty());
        families.insert(capability.family().id());
    }
    assert_eq!(
        families,
        BTreeSet::from(["review", "ci", "agent", "redaction", "export"])
    );
    assert_eq!(
        CompanionCapability::ScanEvidence.requirements(),
        &["10.4", "10.6"]
    );
    assert_eq!(
        CompanionCapability::HttpProofExport.requirements(),
        &["14.3"]
    );
    let covered = capabilities
        .iter()
        .flat_map(|capability| capability.requirements().iter().copied())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        covered,
        BTreeSet::from([
            "10.4", "10.5", "10.6", "11.1", "11.2", "11.3", "11.4", "11.5", "11.6", "12.1", "12.2",
            "12.3", "13.1", "13.2", "13.3", "13.4", "14.3",
        ])
    );
    assert_eq!(
        CompanionCapability::RegionalGitBody.companion_dependencies(),
        &[CompanionCapability::RedactionExecution]
    );
}

#[test]
fn all_disabled_manifest_passes_with_three_deterministic_lanes_each() {
    let entries = entries(CapabilityDecision::Disabled);
    let rows = rows_for(CapabilityDecision::Disabled);
    let verified = evaluate(&entries, &rows).unwrap();
    assert_eq!(verified.enabled_capabilities, 0);
    assert_eq!(verified.disabled_capabilities, 9);
    assert_eq!(verified.positive_artifacts, 0);
    assert_eq!(verified.off_profile_refusals, 0);
    assert_eq!(verified.deterministic_refusal_lanes, 27);
}

#[test]
fn all_enabled_manifest_passes_with_positive_and_off_profile_evidence() {
    let entries = entries(CapabilityDecision::Enabled);
    let rows = rows_for(CapabilityDecision::Enabled);
    let verified = evaluate(&entries, &rows).unwrap();
    assert_eq!(verified.enabled_capabilities, 9);
    assert_eq!(verified.disabled_capabilities, 0);
    assert_eq!(verified.positive_artifacts, 9);
    assert_eq!(verified.off_profile_refusals, 9);
    assert_eq!(verified.deterministic_refusal_lanes, 0);
}

#[test]
fn mixed_signed_states_require_their_own_evidence_polarities() {
    let entries = CompanionCapability::all()
        .into_iter()
        .map(|capability| {
            let decision = if matches!(
                capability,
                CompanionCapability::ReviewCompanion
                    | CompanionCapability::ScanEvidence
                    | CompanionCapability::HttpProofExport
            ) {
                CapabilityDecision::Enabled
            } else {
                CapabilityDecision::Disabled
            };
            entry(capability, decision)
        })
        .collect::<Vec<_>>();
    let rows = entries
        .iter()
        .map(|entry| {
            let mut row = evidence_row(entry.capability, entry.decision);
            if entry.decision == CapabilityDecision::Enabled {
                row.positive = vec![positive(entry.capability)];
            }
            row
        })
        .collect::<Vec<_>>();
    let verified = evaluate(&entries, &rows).unwrap();
    assert_eq!(verified.enabled_capabilities, 3);
    assert_eq!(verified.disabled_capabilities, 6);
    assert_eq!(verified.positive_artifacts, 3);
    assert_eq!(verified.off_profile_refusals, 3);
    assert_eq!(verified.deterministic_refusal_lanes, 18);
}

#[test]
fn wrong_schema_unsigned_manifest_bad_pins_and_activation_channels_fail() {
    let mut entries = entries(CapabilityDecision::Disabled);
    if let Some(first) = entries.first_mut() {
        first.activation.cli_flag_used = true;
    }
    let rows = rows_for(CapabilityDecision::Disabled);
    let mut manifest = manifest(&entries);
    manifest.schema_version = "m4-fd00e-capability-manifest/v0";
    manifest.manifest_sha256 = [0; 32];
    manifest.signature_verified = false;
    manifest.signer_identity = "not stable";
    let report = incomplete(evaluate_conditional_companion_checkpoint(
        "m4-conditional-companion/v0",
        &manifest,
        &rows,
    ));
    assert!(report.wrong_schema_version);
    assert!(report.wrong_manifest_schema_version);
    assert!(report.unsigned_or_unauthorized_manifest);
    assert!(report
        .invalid_manifest_pins
        .iter()
        .any(|pin| pin == "manifest_sha256"));
    assert!(report
        .invalid_manifest_pins
        .iter()
        .any(|pin| pin == "signer_identity"));
    assert_eq!(
        report.invalid_activation_provenance,
        vec![CompanionCapability::ReviewCompanion]
    );
}

#[test]
fn missing_and_duplicate_manifest_entries_are_not_explicit_scope_decisions() {
    let mut entries = entries(CapabilityDecision::Disabled);
    entries.push(entries[0]);
    entries.remove(1);
    let rows = rows_for(CapabilityDecision::Disabled);
    let report = incomplete(evaluate(&entries, &rows));
    assert_eq!(
        report.duplicate_capabilities,
        vec![CompanionCapability::ReviewCompanion]
    );
    assert_eq!(
        report.missing_capabilities,
        vec![CompanionCapability::CiEvidence]
    );
}

#[test]
fn enabled_capability_needs_nonempty_positive_and_off_profile_refusal() {
    let entries = entries(CapabilityDecision::Enabled);
    let rows = CompanionCapability::all()
        .into_iter()
        .map(CapabilityEvidence::empty)
        .collect::<Vec<_>>();
    let report = incomplete(evaluate(&entries, &rows));
    assert_eq!(report.missing_evidence_rows.len(), 0);
    assert_eq!(report.missing_enabled_evidence.len(), 18);
    assert!(report
        .missing_enabled_evidence
        .contains(&"review-companion:positive".to_owned()));
    assert!(report
        .missing_enabled_evidence
        .contains(&"review-companion:off-profile".to_owned()));
}

#[test]
fn enabled_positive_artifact_must_be_nonvacuous_and_owned() {
    let entries = entries(CapabilityDecision::Enabled);
    let mut rows = rows_for(CapabilityDecision::Enabled);
    let first = rows
        .first_mut()
        .and_then(|row| row.positive.first_mut())
        .unwrap();
    first.passed_cases = 0;
    first.artifact_sha256 = [0; 32];
    first.requirements = &["10.5", "not-a-requirement", "10.5"];
    let report = incomplete(evaluate(&entries, &rows));
    assert!(report
        .invalid_positive_evidence
        .iter()
        .any(|failure| failure.contains("artifact_sha256")));
    assert!(report
        .invalid_positive_evidence
        .iter()
        .any(|failure| failure.contains("passed_cases")));
    assert!(report
        .invalid_positive_evidence
        .iter()
        .any(|failure| failure.contains("requirements.duplicate")));
    assert!(report
        .unexpected_positive_requirements
        .iter()
        .any(|failure| failure.contains("not-a-requirement")));
}

#[test]
fn enabled_positive_coverage_must_include_every_owned_requirement() {
    let entries = entries(CapabilityDecision::Enabled);
    let mut rows = rows_for(CapabilityDecision::Enabled);
    rows[2].positive[0].requirements = &["10.4"];
    let report = incomplete(evaluate(&entries, &rows));
    assert_eq!(
        report.missing_positive_requirements,
        vec!["scan-evidence:10.6".to_owned()]
    );
}

#[test]
fn disabled_capability_needs_install_admission_and_replay_refusals() {
    let entries = entries(CapabilityDecision::Disabled);
    let mut rows = rows_for(CapabilityDecision::Disabled);
    rows[0].install_refusal = None;
    rows[1].admission_refusal = None;
    rows[2].replay_refusal = None;
    rows[3].positive = vec![positive(CompanionCapability::ArtifactRelease)];
    rows[4].off_profile_refusal = Some(refusal_for(
        CompanionCapability::AgentRunExtended,
        RefusalEvidenceKind::OffProfile,
    ));
    let report = incomplete(evaluate(&entries, &rows));
    assert!(report
        .missing_disabled_refusals
        .contains(&"review-companion:install".to_owned()));
    assert!(report
        .missing_disabled_refusals
        .contains(&"ci-evidence:admission".to_owned()));
    assert!(report
        .missing_disabled_refusals
        .contains(&"scan-evidence:replay".to_owned()));
    assert!(report
        .unexpected_evidence
        .contains(&"artifact-release:positive".to_owned()));
    assert!(report
        .unexpected_evidence
        .contains(&"agentrun-extended:off-profile".to_owned()));
}

#[test]
fn enabled_capability_cannot_substitute_disabled_lanes_for_off_profile_evidence() {
    let entries = entries(CapabilityDecision::Enabled);
    let mut rows = rows_for(CapabilityDecision::Enabled);
    rows[0].install_refusal = Some(refusal_for(
        CompanionCapability::ReviewCompanion,
        RefusalEvidenceKind::DisabledInstall,
    ));
    let report = incomplete(evaluate(&entries, &rows));
    assert_eq!(
        report.unexpected_evidence,
        vec!["review-companion:install".to_owned()]
    );
}

#[test]
fn refusal_metadata_and_state_digests_must_be_well_formed() {
    let entries = entries(CapabilityDecision::Disabled);
    let mut rows = rows_for(CapabilityDecision::Disabled);
    let mut bad = refusal_for(
        CompanionCapability::ReviewCompanion,
        RefusalEvidenceKind::DisabledInstall,
    );
    bad.artifact_sha256 = [0; 32];
    bad.producer = "bad producer";
    bad.test_selector = "";
    bad.first.code = "not-enabled";
    bad.first.state_before_sha256 = [0; 32];
    rows[0].install_refusal = Some(bad);
    let report = incomplete(evaluate(&entries, &rows));
    for expected in [
        "artifact_sha256",
        "producer",
        "test_selector",
        "first.code",
        "first.state_digest",
    ] {
        assert!(
            report
                .invalid_refusal_evidence
                .iter()
                .any(|failure| failure.contains(expected)),
            "missing {expected}"
        );
    }
}

#[test]
fn state_changing_refusal_is_not_unchanged_state_evidence() {
    let entries = entries(CapabilityDecision::Disabled);
    let mut rows = rows_for(CapabilityDecision::Disabled);
    let mut bad = refusal_for(
        CompanionCapability::ReviewCompanion,
        RefusalEvidenceKind::DisabledAdmission,
    );
    bad.first.state_after_sha256 = digest(0x99);
    bad.repeated = bad.first;
    rows[0].admission_refusal = Some(bad);
    let report = incomplete(evaluate(&entries, &rows));
    assert!(report
        .state_changing_refusals
        .contains(&"review-companion:admission:first".to_owned()));
    assert!(report
        .state_changing_refusals
        .contains(&"review-companion:admission:repeated".to_owned()));
}

#[test]
fn different_repeated_refusal_is_not_deterministic() {
    let entries = entries(CapabilityDecision::Disabled);
    let mut rows = rows_for(CapabilityDecision::Disabled);
    let mut bad = refusal_for(
        CompanionCapability::ReviewCompanion,
        RefusalEvidenceKind::DisabledReplay,
    );
    bad.repeated.code = "ERR_RECORD_MALFORMED";
    rows[0].replay_refusal = Some(bad);
    let report = incomplete(evaluate(&entries, &rows));
    assert_eq!(
        report.nondeterministic_refusals,
        vec!["review-companion:replay".to_owned()]
    );
}

#[test]
fn duplicate_and_missing_evidence_rows_are_reported_without_hiding_state_failures() {
    let entries = entries(CapabilityDecision::Disabled);
    let mut rows = rows_for(CapabilityDecision::Disabled);
    let duplicate = rows[0].clone();
    rows.remove(1);
    rows.push(duplicate);
    let report = incomplete(evaluate(&entries, &rows));
    assert_eq!(
        report.missing_evidence_rows,
        vec![CompanionCapability::CiEvidence]
    );
    assert_eq!(
        report.duplicate_evidence_rows,
        vec![CompanionCapability::ReviewCompanion]
    );
}

#[test]
fn enabled_regional_git_body_requires_redaction_execution() {
    let entries = CompanionCapability::all()
        .into_iter()
        .map(|capability| {
            let decision = if capability == CompanionCapability::RegionalGitBody {
                CapabilityDecision::Enabled
            } else {
                CapabilityDecision::Disabled
            };
            entry(capability, decision)
        })
        .collect::<Vec<_>>();
    let rows = entries
        .iter()
        .map(|entry| {
            let mut row = evidence_row(entry.capability, entry.decision);
            if entry.decision == CapabilityDecision::Enabled {
                row.positive = vec![positive(entry.capability)];
            }
            row
        })
        .collect::<Vec<_>>();
    let report = incomplete(evaluate(&entries, &rows));
    assert_eq!(
        report.missing_capability_dependencies,
        vec!["regional-git-body->redaction-execution".to_owned()]
    );
}

#[test]
fn evidence_must_bind_the_exact_capability_manifest_and_refusal_lane() {
    let entries = entries(CapabilityDecision::Enabled);
    let mut rows = rows_for(CapabilityDecision::Enabled);
    rows[0].positive[0].capability = CompanionCapability::CiEvidence;
    rows[0].positive[0].manifest_sha256 = digest(0x99);
    if let Some(off_profile) = &mut rows[0].off_profile_refusal {
        off_profile.kind = RefusalEvidenceKind::DisabledAdmission;
        off_profile.manifest_sha256 = digest(0x98);
    }
    let report = incomplete(evaluate(&entries, &rows));
    assert!(report
        .wrong_evidence_bindings
        .contains(&"review-companion:positive[0]:capability:ci-evidence".to_owned()));
    assert!(report
        .wrong_evidence_bindings
        .contains(&"review-companion:positive[0]:manifest_sha256".to_owned()));
    assert!(report
        .wrong_evidence_bindings
        .contains(&"review-companion:off-profile:manifest_sha256".to_owned()));
    assert_eq!(
        report.wrong_refusal_kind,
        vec!["review-companion:off-profile:attested:admission".to_owned()]
    );
}

#[test]
fn error_display_is_stable_and_success_counts_are_deterministic() {
    let entries = entries(CapabilityDecision::Disabled);
    let rows = rows_for(CapabilityDecision::Disabled);
    let verified = evaluate(&entries, &rows).unwrap();
    assert_eq!(verified.deterministic_refusal_lanes, 27);

    let report = incomplete(evaluate(&entries, &[]));
    let error = ConditionalCompanionError::Incomplete(Box::new(report));
    let text = error.to_string();
    assert!(text.starts_with("ERR_CONDITIONAL_COMPANION_INCOMPLETE"));
    assert!(text.contains("missing_rows=9"));
    assert_eq!(error.class(), ErrorClass::InvalidInput);
}
