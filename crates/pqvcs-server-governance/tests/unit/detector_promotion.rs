use pqvcs_server_foundation::seams::AdapterProfile;
use pqvcs_server_governance::detector_provider_adapter::ActualUseFact;
use pqvcs_server_governance::differential_harness::{
    BarDimension, DifferentialRunOutcome, DifferentialRunReport, PairwiseRelation,
};
use pqvcs_server_identity::hard_authorization::PolicyScope;
use pqvcs_server_ops::rule_manifest::RuleTier;
use pqvcs_wire::sha384;

// Feature: m4-server-core, Property 11/AT-C07/AT-C09: detector promotion
use pqvcs_server_foundation::rec_codec::{put_b, Ctx, HashAlg, TypedId};
use pqvcs_server_foundation::seams::{AdapterKind, SeamAdapter};
use pqvcs_server_governance::detector_promotion::{
    detector_promotion_subject_digest, evaluate_detector_promotion, exact_upper_bound_within_ppm,
    BenignDogfoodEvidence, CalibrationLineage, CalibrationPopulation, ConfidenceEvidence,
    CorpusProvenance, DependentClusterHandling, DetectorInputPolicy, DetectorPromotionBars,
    DetectorPromotionInput, DetectorPromotionReport, DetectorPromotionSubject,
    DifferentialPromotionFacts, DivergenceExplanation, EnforcementDecision, ExternalArtifactFact,
    FounderApproval, FrozenAdverseEvidence, GateEvaluation, ManifestPin,
    OperationalPrecisionEvidence, OutcomeCounts, PromotionErrorKind, PromotionGate,
    PromotionOutcome, RuleFamilyCohortCounts, CONFIDENCE_SCHEMA_VERSION,
    MAX_BENIGN_UPPER_BOUND_PPM, PROMOTION_SCHEMA_VERSION,
};
use pqvcs_server_governance::detector_provider_adapter::{
    AdapterFileInput, AdapterScanInput, DetectorAdapterLimits, DetectorProviderAdapter,
    EmbeddedDetectorProvider, ProviderSelection,
};
use pqvcs_server_governance::differential_harness::{
    canonical_case_inventory_digest, BlindCaseInput, BlindCaseInventoryEntry, BlindingDeclaration,
    ComparatorCaseReport, ComparatorFileReport, ComparatorFileStatus, ComparatorFinding,
    ComparatorIdentity, ComparatorScanRequest, DifferentialComparator, DifferentialHarness,
    DifferentialLimits, PairedCaseReport, SelectedEngineBars,
};
use pqvcs_server_governance::signed_rule_loader::{
    AuthorizedRuleSet, RuleBytes, RuleResolution, SignedRuleLoader,
};
use pqvcs_server_ops::rule_manifest::{RuleEntry, RuleManifest};
use pqvcs_wire::policy::{Policy, Rule, Voter};

const ENGINE: [u8; 48] = [0x51; 48];
const TOKEN_RULE: &[u8] = br"\btok_[A-Z0-9]{8}\b";

fn strict_pk(fill: u8) -> Vec<u8> {
    let mut out = Vec::new();
    put_b(&mut out, b"ML-DSA-87").unwrap();
    put_b(&mut out, &vec![fill; 2_592]).unwrap();
    out
}

fn scope() -> PolicyScope {
    PolicyScope {
        domain: [1; 16],
        repo: Some([2; 16]),
        epoch: 7,
    }
}

fn policy_for_scope(manifest_digest: [u8; 48], policy_scope: PolicyScope) -> Policy {
    Policy {
        domain: policy_scope.domain,
        repo: policy_scope.repo,
        epoch: policy_scope.epoch,
        previous: vec![3; 48],
        proposer_account: [4; 16],
        proposer_key: [5; 48],
        update_threshold: 1,
        voters: vec![Voter {
            account: [6; 16],
            typed_pk: strict_pk(7),
            role: 1,
        }],
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: true,
        max_requests: 1,
        request_lifetime_ms: 1,
        rules: vec![Rule::Detector {
            engine: ENGINE,
            rule_set: manifest_digest,
        }],
    }
}

fn token_ruleset() -> AuthorizedRuleSet<'static> {
    let policy_scope = scope();
    let specs = [(
        b"runtime-token".as_slice(),
        RuleTier::Quarantine,
        TOKEN_RULE,
    )];
    let manifest = RuleManifest {
        engine_id: b"embedded-test-0".to_vec(),
        engine_digest: ENGINE,
        overlap_bytes: 64,
        rules: specs
            .iter()
            .map(|(rule_id, tier, bytes)| RuleEntry {
                rule_id: rule_id.to_vec(),
                tier: *tier,
                rule_digest: sha384(bytes),
            })
            .collect(),
    };
    let manifest_bytes: &'static [u8] = Box::leak(manifest.encode().unwrap().into_boxed_slice());
    let artifacts: &'static [RuleBytes<'static>] = Box::leak(
        specs
            .iter()
            .map(|(rule_id, _, bytes)| RuleBytes { rule_id, bytes })
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
    let policy = policy_for_scope(sha384(manifest_bytes), policy_scope);
    SignedRuleLoader::new(&policy, policy_scope)
        .unwrap()
        .load(RuleResolution {
            engine_digest: ENGINE,
            manifest_bytes,
            rules: artifacts,
        })
        .unwrap()
}

fn runtime_token() -> Vec<u8> {
    let mut token = b"tok_".to_vec();
    for index in 0..8u8 {
        token.push(b'A'.saturating_add(index));
    }
    token
}

fn leaked_file(path: &'static [u8], bytes: &[u8]) -> AdapterFileInput<'static> {
    let bytes: &'static [u8] = Box::leak(bytes.to_vec().into_boxed_slice());
    let chunks: &'static [&[u8]] = Box::leak(vec![bytes].into_boxed_slice());
    AdapterFileInput { path, chunks }
}

fn scan_input(files: Vec<AdapterFileInput<'static>>) -> AdapterScanInput<'static> {
    AdapterScanInput {
        scan_context: Ctx {
            domain: scope().domain,
            journal: [9; 16],
            repo: scope().repo,
            target_log: [10; 16],
            policy_epoch: scope().epoch,
        },
        candidate: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![8; 48],
        },
        policy_scope: scope(),
        files,
    }
}

fn blind_case(files: Vec<AdapterFileInput<'static>>) -> BlindCaseInput<'static> {
    BlindCaseInput {
        case_id: b"case-0001",
        scan: scan_input(files),
    }
}

struct ExactComparator {
    identity: ComparatorIdentity,
    report_match: bool,
}

impl SeamAdapter for ExactComparator {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Production;
}

impl DifferentialComparator for ExactComparator {
    fn identity(&self) -> ComparatorIdentity {
        self.identity.clone()
    }

    fn scan_case(
        &mut self,
        request: ComparatorScanRequest<'_, '_>,
    ) -> Result<
        ComparatorCaseReport,
        pqvcs_server_governance::differential_harness::ComparatorRunFailure,
    > {
        Ok(ComparatorCaseReport {
            files: request
                .files
                .iter()
                .map(|input| {
                    let findings = if self.report_match {
                        vec![ComparatorFinding {
                            rule_id: b"runtime-token".to_vec(),
                            start_line: 1,
                            end_line: 1,
                            start_column: 1,
                            end_column: 2,
                        }]
                    } else {
                        Vec::new()
                    };
                    ComparatorFileReport {
                        file_index: input.file_index,
                        path: input.path.to_vec(),
                        input_digest: input.logical_digest,
                        status: if findings.is_empty() {
                            ComparatorFileStatus::Clean
                        } else {
                            ComparatorFileStatus::Matched
                        },
                        findings,
                    }
                })
                .collect(),
        })
    }
}

fn identity_for(rules: &AuthorizedRuleSet<'_>) -> ComparatorIdentity {
    ComparatorIdentity::gitleaks_8_30_1(
        sha384(b"test executable measurement"),
        sha384(b"test comparator configuration"),
        rules.version().manifest_digest,
        rules
            .rules()
            .iter()
            .map(|rule| rule.rule_id().to_vec())
            .collect(),
    )
}

fn production_harness() -> DifferentialHarness {
    DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Production)
}

fn run_case(
    rules: &AuthorizedRuleSet<'_>,
    comparator: &mut ExactComparator,
    files: Vec<AdapterFileInput<'static>>,
) -> PairedCaseReport {
    let mut provider = EmbeddedDetectorProvider::default();
    let adapter = DetectorProviderAdapter::new(
        DetectorAdapterLimits::interface_default(),
        AdapterProfile::Production,
    );
    production_harness()
        .run_case(
            &adapter,
            &mut provider,
            ProviderSelection {
                engine_digest: ENGINE,
                provider_has_signing_capability: false,
            },
            comparator,
            rules,
            blind_case(files),
        )
        .unwrap()
}

fn strict_bars() -> SelectedEngineBars {
    SelectedEngineBars {
        min_paired_cases: 1,
        min_comparable_cases: 1,
        max_incomparable_cases: 0,
        min_comparator_positive_observations_per_rule: 0,
        max_tier1_comparator_only: 0,
        max_tier1_selected_only: 0,
        max_advisory_comparator_only: 0,
        max_advisory_selected_only: 0,
        max_count_mismatches: 0,
    }
}

fn compile_cases(
    rules: &AuthorizedRuleSet<'_>,
    bars: SelectedEngineBars,
    cases: &[PairedCaseReport],
) -> DifferentialRunReport {
    let inventory: Vec<BlindCaseInventoryEntry<'_>> = cases
        .iter()
        .map(|case| BlindCaseInventoryEntry {
            case_id: &case.case_id,
            input_set_digest: case.input_set_digest,
        })
        .collect();
    let blinding = BlindingDeclaration {
        case_manifest_digest: canonical_case_inventory_digest(&inventory),
        label_manifest_digest: sha384(b"sealed labels"),
        generator_digest: sha384(b"case generator"),
        generated_before_run: true,
        labels_withheld_until_after_runs: true,
    };
    production_harness()
        .compile_report(
            rules,
            &identity_for(rules),
            blinding,
            bars,
            &inventory,
            cases,
        )
        .unwrap()
}

fn token_content() -> Vec<u8> {
    let mut content = b"prefix ".to_vec();
    content.extend_from_slice(&runtime_token());
    content.extend_from_slice(b" suffix");
    content
}

fn differential_report(
    report_match: bool,
    allow_selected_only: bool,
) -> (AuthorizedRuleSet<'static>, DifferentialRunReport) {
    let rules = token_ruleset();
    let mut comparator = ExactComparator {
        identity: identity_for(&rules),
        report_match,
    };
    let case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"src/generated.txt", &token_content())],
    );
    let mut bars = strict_bars();
    if report_match {
        bars.min_comparator_positive_observations_per_rule = 1;
    }
    if allow_selected_only {
        bars.max_tier1_selected_only = 1;
    }
    let report = compile_cases(&rules, bars, &[case]);
    (rules, report)
}

fn subject_for(report: &DifferentialRunReport) -> DetectorPromotionSubject {
    DetectorPromotionSubject {
        engine_id: report.ruleset_version.engine_id.clone(),
        engine_version: b"embedded-test-0".to_vec(),
        executable_digest: report.ruleset_version.engine_digest,
        source_digest: sha384(b"embedded engine source"),
        rule_manifest: ManifestPin {
            manifest_id: b"rule-manifest-test-1".to_vec(),
            digest: report.ruleset_version.manifest_digest,
        },
        allowlist_manifest: Some(ManifestPin {
            manifest_id: b"allowlist-test-1".to_vec(),
            digest: sha384(b"allowlist manifest"),
        }),
        fixture_manifest_digest: sha384(b"fixture manifest"),
        input_policy: DetectorInputPolicy {
            binary_coverage: true,
            utf16le_coverage: true,
            utf16be_coverage: true,
            window_bytes: 64 * 1_024,
            overlap_bytes: 64,
            max_file_logical_bytes: 16 * 1_024 * 1_024,
            max_total_logical_bytes: 16 * 1_024 * 1_024,
            max_scan_files: 1_024,
            max_chunks_per_file: 1_024,
            max_rule_bytes: 4_096,
            max_rule_states: 4_096,
            max_work_units: 1_000_000,
            max_output_findings: 1_024,
            provider_timeout_ms: 30_000,
        },
        threshold_profile: b"threshold-profile-stage2".to_vec(),
        policy_scope: scope(),
        policy_rule_index: 0,
    }
}

fn metric_rows(counts: OutcomeCounts) -> Vec<RuleFamilyCohortCounts> {
    vec![
        RuleFamilyCohortCounts {
            family_id: b"runtime-token".to_vec(),
            cohort_id: b"holdout-a".to_vec(),
            population: CalibrationPopulation::IndependentHoldout,
            tier: RuleTier::Quarantine,
            counts,
        },
        RuleFamilyCohortCounts {
            family_id: b"runtime-token".to_vec(),
            cohort_id: b"seeded-positive".to_vec(),
            population: CalibrationPopulation::InertSyntheticPositive,
            tier: RuleTier::Quarantine,
            counts: OutcomeCounts {
                true_positives: 300,
                false_positives: 0,
                false_negatives: 0,
                skips: 0,
                unknowns: 0,
            },
        },
    ]
}

fn confidence_for(
    subject_digest: [u8; 48],
    subject: &DetectorPromotionSubject,
    report: &DifferentialRunReport,
) -> ConfidenceEvidence {
    ConfidenceEvidence {
        schema_version: CONFIDENCE_SCHEMA_VERSION.to_string(),
        subject_digest,
        corpus: CorpusProvenance {
            corpus_manifest_digest: report.blinding.case_manifest_digest,
            fixture_manifest_digest: subject.fixture_manifest_digest,
            label_manifest_digest: report.blinding.label_manifest_digest,
            inert_synthetic_families: true,
            independently_labelled_holdout: true,
            split_boundary_oracle_verified: true,
            native_test_keys_all_detected: true,
            generic_entropy_advisory_only: true,
        },
        required_tier_a_cohorts: vec![b"holdout-a".to_vec()],
        selected_rows: metric_rows(OutcomeCounts {
            true_positives: 200,
            false_positives: 1,
            false_negatives: 0,
            skips: 2,
            unknowns: 1,
        }),
        comparator_rows: metric_rows(OutcomeCounts {
            true_positives: 190,
            false_positives: 4,
            false_negatives: 5,
            skips: 2,
            unknowns: 1,
        }),
        dogfood: BenignDogfoodEvidence {
            dogfood_weeks: 4,
            sampled_benign_lands: 600,
            unique_benign_lands: 600,
            independent_benign_lands: 600,
            unnecessary_holds: 5,
            dependent_cluster_handling: DependentClusterHandling::NoDependentClusters,
            stratified_before_collection: true,
            first_predeclared_terminal_analysis: true,
            dogfood_log_digest: sha384(b"dogfood log"),
            terminal_analysis_digest: sha384(b"terminal analysis"),
        },
        adverse: FrozenAdverseEvidence {
            adverse_manifest_digest: sha384(b"adverse manifest"),
            supported_positive_cases: 300,
            independent_hard_negative_cases: 1,
            mandatory_false_allows: 0,
            split_boundary_oracle_misses: 0,
            native_test_key_misses: 0,
        },
        operational: OperationalPrecisionEvidence {
            true_positive_holds: 10,
            unnecessary_holds: 0,
            skipped_candidates: 2,
            unknown_candidates: 1,
        },
        hard_denials_counted_in_metrics: ActualUseFact::ConfirmedAbsent,
        lineage: CalibrationLineage::Initial,
        lineage_attestation_digest: sha384(b"initial calibration history"),
    }
}

fn facts() -> DifferentialPromotionFacts {
    DifferentialPromotionFacts {
        adapter_equivalence: ExternalArtifactFact {
            artifact_digest: sha384(b"adapter equivalence"),
            established: true,
        },
        independent_truth_labels: ExternalArtifactFact {
            artifact_digest: sha384(b"truth labels"),
            established: true,
        },
        explanations: Vec::new(),
        missing_native_canaries: 0,
        boundary_regressions: 0,
        raw_match_text_present: ActualUseFact::ConfirmedAbsent,
        secret_bytes_present: ActualUseFact::ConfirmedAbsent,
        fixture_ids_secret_derived: ActualUseFact::ConfirmedAbsent,
    }
}

struct Fixture {
    differential_report: DifferentialRunReport,
    subject: DetectorPromotionSubject,
    confidence: ConfidenceEvidence,
    facts: DifferentialPromotionFacts,
    founder_approval: FounderApproval,
}

impl Fixture {
    fn input(&self) -> DetectorPromotionInput<'_> {
        DetectorPromotionInput {
            subject: &self.subject,
            differential_report: &self.differential_report,
            differential_facts: &self.facts,
            confidence: &self.confidence,
            bars: DetectorPromotionBars::spec_minimum(),
            founder_approval: self.founder_approval,
        }
    }
}

fn fixture(report_match: bool, allow_selected_only: bool) -> Fixture {
    let (_rules, differential_report) = differential_report(report_match, allow_selected_only);
    let subject = subject_for(&differential_report);
    let subject_digest = detector_promotion_subject_digest(&subject).unwrap();
    let confidence = confidence_for(subject_digest, &subject, &differential_report);
    Fixture {
        differential_report,
        subject,
        confidence,
        facts: facts(),
        founder_approval: FounderApproval {
            approved: true,
            subject_digest,
            artifact_digest: sha384(b"founder approval"),
        },
    }
}

fn positive_fixture() -> Fixture {
    fixture(true, false)
}

fn gate_row(report: &DetectorPromotionReport, gate: PromotionGate) -> GateEvaluation {
    report
        .gate_evaluations
        .iter()
        .copied()
        .find(|row| row.gate == gate)
        .unwrap()
}
#[test]
fn at_c07_positive_complete_evidence_promotes_exact_subject() {
    let fixture = positive_fixture();
    let input = fixture.input();
    let report = evaluate_detector_promotion(&input).unwrap();

    assert_eq!(report.schema_version, PROMOTION_SCHEMA_VERSION);
    assert_eq!(report.outcome, PromotionOutcome::Promoted);
    assert_eq!(report.enforcement, EnforcementDecision::MayEnforce);
    assert!(report.permits_enforcement());
    assert_eq!(report.gate_evaluations.len(), 31);
    assert!(report.gate_evaluations.iter().all(|row| row.passed));
    assert_eq!(report.differential.paired_cases, 1);
    assert_eq!(report.differential.unexplained_tier1_differences, 0);
    assert_eq!(report.confidence.operational_precision_ppm, Some(1_000_000));
}

#[test]
fn subject_input_change_resets_evidence_binding_with_exact_error() {
    let mut fixture = positive_fixture();
    fixture.subject.input_policy.window_bytes = 16_384;
    let input = fixture.input();
    let error = evaluate_detector_promotion(&input).unwrap_err();

    assert_eq!(error.kind, PromotionErrorKind::EvidenceScopeMismatch);
    assert_eq!(error.position, 0);
    assert_eq!(error.field, "confidence.subjectDigest");
}

#[test]
fn subject_digest_changes_for_every_material_identity_input() {
    let fixture = positive_fixture();
    let baseline = detector_promotion_subject_digest(&fixture.subject).unwrap();
    let mut altered = fixture.subject.clone();
    altered.engine_version = b"embedded-test-1".to_vec();
    assert_ne!(
        detector_promotion_subject_digest(&altered).unwrap(),
        baseline
    );

    let mut altered = fixture.subject.clone();
    altered.source_digest = sha384(b"other source");
    assert_ne!(
        detector_promotion_subject_digest(&altered).unwrap(),
        baseline
    );

    let mut altered = fixture.subject.clone();
    altered.threshold_profile = b"other-thresholds".to_vec();
    assert_ne!(
        detector_promotion_subject_digest(&altered).unwrap(),
        baseline
    );
}

#[test]
fn exact_confidence_bound_uses_integer_boundary() {
    assert!(exact_upper_bound_within_ppm(600, 5, MAX_BENIGN_UPPER_BOUND_PPM).unwrap());
    assert!(exact_upper_bound_within_ppm(600, 6, MAX_BENIGN_UPPER_BOUND_PPM).unwrap());
    assert!(!exact_upper_bound_within_ppm(600, 7, MAX_BENIGN_UPPER_BOUND_PPM).unwrap());
    assert!(!exact_upper_bound_within_ppm(600, 5, 10_000).unwrap());
    assert!(!exact_upper_bound_within_ppm(600, 5, 15_000).unwrap());
}

#[test]
fn missing_founder_approval_fails_closed() {
    let mut fixture = positive_fixture();
    fixture.founder_approval.approved = false;
    let input = fixture.input();
    let report = evaluate_detector_promotion(&input).unwrap();

    assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
    assert_eq!(report.enforcement, EnforcementDecision::ShadowAdvisoryOnly);
    assert!(!gate_row(&report, PromotionGate::FounderApproval).passed);
    assert!(!report.permits_enforcement());
}

#[test]
fn founder_approval_without_artifact_fails_closed() {
    let mut fixture = positive_fixture();
    fixture.founder_approval.artifact_digest = [0; 48];
    let input = fixture.input();
    let report = evaluate_detector_promotion(&input).unwrap();

    assert!(!gate_row(&report, PromotionGate::FounderApproval).passed);
}

#[test]
fn at_c09_redaction_unknown_is_never_clean() {
    let mut fixture = positive_fixture();
    fixture.facts.secret_bytes_present = ActualUseFact::Unestablished;
    let input = fixture.input();
    let report = evaluate_detector_promotion(&input).unwrap();

    assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
    assert!(!gate_row(&report, PromotionGate::ArtifactRedaction).passed);
}

#[test]
fn unexplained_tier1_divergence_blocks_even_when_harness_bars_pass() {
    let fixture = fixture(false, true);
    assert_eq!(
        fixture.differential_report.outcome,
        DifferentialRunOutcome::BarsMet
    );
    assert_eq!(fixture.differential_report.total_disagreements, 1);
    let input = fixture.input();
    let report = evaluate_detector_promotion(&input).unwrap();

    assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
    let row = gate_row(&report, PromotionGate::Tier1DifferencesExplained);
    assert!(!row.passed);
    assert_eq!(row.actual, 1);
}

#[test]
fn fully_explained_tier1_divergence_can_pass_the_explanation_gate() {
    let mut fixture = fixture(false, true);
    fixture.facts.explanations.push(DivergenceExplanation {
        rule_id: b"runtime-token".to_vec(),
        relation: PairwiseRelation::SelectedOnly,
        count: 1,
        artifact_digest: sha384(b"redacted divergence explanation"),
    });
    let input = fixture.input();
    let report = evaluate_detector_promotion(&input).unwrap();

    assert!(gate_row(&report, PromotionGate::Tier1DifferencesExplained).passed);
    assert_eq!(report.differential.unexplained_tier1_differences, 0);
    assert_eq!(report.differential.explained_tier1_differences, 1);
}

#[test]
fn observed_unnecessary_holds_at_one_percent_do_not_pass() {
    let mut fixture = positive_fixture();
    fixture.confidence.dogfood.unnecessary_holds = 6;
    let input = fixture.input();
    let report = evaluate_detector_promotion(&input).unwrap();

    assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
    assert!(!gate_row(&report, PromotionGate::ObservedUnnecessaryHolds).passed);
    assert!(gate_row(&report, PromotionGate::BenignUpperBound).passed);
}

#[test]
fn seeded_positive_and_dogfood_populations_are_not_combined() {
    let fixture = positive_fixture();
    let input = fixture.input();
    let report = evaluate_detector_promotion(&input).unwrap();
    let selected = &report.confidence.selected;

    assert!(selected.pooled.iter().any(|row| {
        row.population == CalibrationPopulation::IndependentHoldout
            && row.counts.true_positives == 200
    }));
    assert!(selected.pooled.iter().any(|row| {
        row.population == CalibrationPopulation::InertSyntheticPositive
            && row.counts.true_positives == 300
    }));
    assert!(selected
        .by_cohort
        .iter()
        .any(|row| row.id == b"holdout-a" && row.counts.skips == 2 && row.counts.unknowns == 1));
}

#[test]
fn zero_denominator_tier_a_cohort_is_underpowered() {
    let mut fixture = positive_fixture();
    fixture.confidence.selected_rows[0].counts = OutcomeCounts::default();
    let input = fixture.input();
    let report = evaluate_detector_promotion(&input).unwrap();

    assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
    assert!(!gate_row(&report, PromotionGate::CohortPower).passed);
    assert!(!gate_row(&report, PromotionGate::SelectedPrecision).passed);
    assert!(!gate_row(&report, PromotionGate::SelectedRecall).passed);
}

#[test]
fn missing_required_tier_a_cohort_blocks_promotion() {
    let mut fixture = positive_fixture();
    fixture
        .confidence
        .required_tier_a_cohorts
        .push(b"holdout-b".to_vec());
    let input = fixture.input();
    let report = evaluate_detector_promotion(&input).unwrap();

    assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
    assert!(!gate_row(&report, PromotionGate::CohortPower).passed);
}

#[test]
fn duplicate_metric_row_mutant_fails_with_exact_position() {
    let mut fixture = positive_fixture();
    let duplicate = fixture.confidence.selected_rows[0].clone();
    fixture.confidence.selected_rows.push(duplicate);
    let input = fixture.input();
    let error = evaluate_detector_promotion(&input).unwrap_err();

    assert_eq!(error.kind, PromotionErrorKind::DuplicateEntry);
    assert_eq!(error.position, 2);
    assert_eq!(error.field, "confidence.selectedRows");
}

#[test]
fn post_failure_rerun_with_unchanged_rule_manifest_is_rejected() {
    let mut fixture = positive_fixture();
    fixture.confidence.lineage = CalibrationLineage::Rerun {
        prior_evidence_digest: sha384(b"failed evidence"),
        prior_rule_manifest_digest: fixture.subject.rule_manifest.digest,
        independent_rerun_digest: sha384(b"independent rerun"),
    };
    let input = fixture.input();
    let error = evaluate_detector_promotion(&input).unwrap_err();

    assert_eq!(error.kind, PromotionErrorKind::InconsistentEvidence);
    assert_eq!(error.position, 0);
    assert_eq!(error.field, "confidence.lineage.ruleManifestUnchanged");
}

#[test]
fn hard_denial_unestablished_fails_closed() {
    let mut fixture = positive_fixture();
    fixture.confidence.hard_denials_counted_in_metrics = ActualUseFact::Unestablished;
    let input = fixture.input();
    let report = evaluate_detector_promotion(&input).unwrap();

    assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
    assert!(!gate_row(&report, PromotionGate::HardDenialsExcluded).passed);
}

#[test]
fn tampered_differential_bar_row_mutant_fails_with_exact_position() {
    let mut fixture = positive_fixture();
    let row = fixture
        .differential_report
        .bar_evaluations
        .iter_mut()
        .find(|row| row.dimension == BarDimension::Tier1SelectedOnly)
        .unwrap();
    row.actual = 1;
    let input = fixture.input();
    let error = evaluate_detector_promotion(&input).unwrap_err();

    assert_eq!(error.kind, PromotionErrorKind::InconsistentEvidence);
    assert_eq!(error.position, 5);
    assert_eq!(error.field, "differential.barEvaluations.row");
}

#[test]
fn tampered_per_rule_aggregate_mutant_fails_with_exact_position() {
    let mut fixture = positive_fixture();
    fixture.differential_report.per_rule[0].both_matched = 0;
    fixture.differential_report.per_rule[0].both_clean = 1;
    fixture.differential_report.per_rule[0].selected_positive = 0;
    fixture.differential_report.per_rule[0].comparator_positive = 0;
    let input = fixture.input();
    let error = evaluate_detector_promotion(&input).unwrap_err();

    assert_eq!(error.kind, PromotionErrorKind::InconsistentEvidence);
    assert_eq!(error.position, 0);
    assert_eq!(error.field, "differential.perRule.aggregate");
}

#[test]
fn case_inventory_mutant_cannot_reuse_the_declared_corpus_digest() {
    let mut fixture = positive_fixture();
    fixture.differential_report.cases[0].input_set_digest = sha384(b"different input set");
    let input = fixture.input();
    let error = evaluate_detector_promotion(&input).unwrap_err();

    assert_eq!(error.kind, PromotionErrorKind::EvidenceScopeMismatch);
    assert_eq!(error.field, "differential.caseManifestDigest");
}

#[test]
fn disagreement_detail_must_match_case_rule_summary() {
    let mut fixture = fixture(false, true);
    let record = &mut fixture.differential_report.cases[0].disagreement_records[0];
    record.relation = PairwiseRelation::ComparatorOnly;
    record.selected_count = 0;
    record.comparator_count = 1;
    let input = fixture.input();
    let error = evaluate_detector_promotion(&input).unwrap_err();

    assert_eq!(error.kind, PromotionErrorKind::InconsistentEvidence);
    assert_eq!(error.field, "differential.case.disagreementDistribution");
}
