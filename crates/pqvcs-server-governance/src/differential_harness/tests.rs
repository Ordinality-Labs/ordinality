// Feature: m4-server-core, Property 11/AT-C07/AT-C09: differential harness
use super::*;
use crate::detector_provider_adapter::{
    AdapterFileInput, AdapterScanInput, DetectorAdapterLimits, EmbeddedDetectorProvider,
};
use crate::signed_rule_loader::{RuleBytes, RuleResolution, SignedRuleLoader};
use pqvcs_server_foundation::rec_codec::{put_b, Ctx, HashAlg, TypedId};
use pqvcs_server_foundation::seams::AdapterKind;
use pqvcs_server_identity::hard_authorization::PolicyScope;
use pqvcs_server_ops::rule_manifest::{RuleEntry, RuleManifest};
use pqvcs_server_ops::scan_input::Coverage;
use pqvcs_wire::policy::{Policy, Rule, Voter};
use std::collections::VecDeque;

const ENGINE: [u8; 48] = [0x51; 48];
const TOKEN_RULE: &[u8] = br"\btok_[A-Z0-9]{8}\b";
const ADVISORY_RULE: &[u8] = br"\badv_[A-Z0-9]{8}\b";

fn strict_pk(fill: u8) -> Vec<u8> {
    let mut out = Vec::new();
    put_b(&mut out, b"ML-DSA-87").unwrap();
    put_b(&mut out, &vec![fill; 2_592]).unwrap();
    out
}

fn scope_with_epoch(epoch: u64) -> PolicyScope {
    PolicyScope {
        domain: [1; 16],
        repo: Some([2; 16]),
        epoch,
    }
}

fn scope() -> PolicyScope {
    scope_with_epoch(7)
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

fn ruleset_for_scope(
    specs: &[(&'static [u8], RuleTier, &'static [u8])],
    policy_scope: PolicyScope,
) -> AuthorizedRuleSet<'static> {
    let mut ordered: Vec<_> = specs.to_vec();
    ordered.sort_by(|left, right| left.0.cmp(right.0));
    let manifest = RuleManifest {
        engine_id: b"embedded-test-0".to_vec(),
        engine_digest: ENGINE,
        overlap_bytes: 64,
        rules: ordered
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
        ordered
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

fn ruleset(specs: &[(&'static [u8], RuleTier, &'static [u8])]) -> AuthorizedRuleSet<'static> {
    ruleset_for_scope(specs, scope())
}

fn token_ruleset() -> AuthorizedRuleSet<'static> {
    ruleset(&[(b"runtime-token", RuleTier::Quarantine, TOKEN_RULE)])
}

fn mixed_ruleset() -> AuthorizedRuleSet<'static> {
    ruleset(&[
        (b"advisory-rule", RuleTier::Advisory, ADVISORY_RULE),
        (b"quarantine-rule", RuleTier::Quarantine, TOKEN_RULE),
    ])
}

fn runtime_token(prefix: &[u8], first: u8) -> Vec<u8> {
    let mut token = prefix.to_vec();
    for index in 0..8u8 {
        token.push(first.saturating_add(index));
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

fn blind_case(
    case_id: &'static [u8],
    files: Vec<AdapterFileInput<'static>>,
) -> BlindCaseInput<'static> {
    BlindCaseInput {
        case_id,
        scan: scan_input(files),
    }
}

fn selection() -> ProviderSelection {
    ProviderSelection {
        engine_digest: ENGINE,
        provider_has_signing_capability: false,
    }
}

fn identity_for(rules: &AuthorizedRuleSet<'_>) -> ComparatorIdentity {
    ComparatorIdentity::gitleaks_8_30_1(
        sha384(b"test executable measurement"),
        sha384(b"test comparator configuration"),
        rules.version().manifest_digest,
        authorized_rule_ids(rules),
    )
}

fn blinding() -> BlindingDeclaration {
    BlindingDeclaration {
        case_manifest_digest: sha384(b"case manifest"),
        label_manifest_digest: sha384(b"sealed labels"),
        generator_digest: sha384(b"case generator"),
        generated_before_run: true,
        labels_withheld_until_after_runs: true,
    }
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

fn inventory_for(cases: &[PairedCaseReport]) -> Vec<BlindCaseInventoryEntry<'_>> {
    cases
        .iter()
        .map(|case| BlindCaseInventoryEntry {
            case_id: &case.case_id,
            input_set_digest: case.input_set_digest,
        })
        .collect()
}

fn blinding_for(inventory: &[BlindCaseInventoryEntry<'_>]) -> BlindingDeclaration {
    let mut declaration = blinding();
    declaration.case_manifest_digest = canonical_case_inventory_digest(inventory);
    declaration
}

fn compile_cases(
    rules: &AuthorizedRuleSet<'_>,
    bars: SelectedEngineBars,
    cases: &[PairedCaseReport],
) -> Result<DifferentialRunReport, DifferentialError> {
    compile_with_harness(&harness(), rules, bars, cases)
}

fn compile_with_harness(
    harness: &DifferentialHarness,
    rules: &AuthorizedRuleSet<'_>,
    bars: SelectedEngineBars,
    cases: &[PairedCaseReport],
) -> Result<DifferentialRunReport, DifferentialError> {
    let inventory = inventory_for(cases);
    harness.compile_report(
        rules,
        &identity_for(rules),
        blinding_for(&inventory),
        bars,
        &inventory,
        cases,
    )
}

enum ComparatorScript {
    Matches(Vec<(usize, Vec<u8>, usize)>),
    Findings(Vec<(usize, Vec<ComparatorFinding>)>),
    Clean,
    Failure(ComparatorRunErrorKind),
    EmptyReport,
}

struct ScriptComparator {
    identity: ComparatorIdentity,
    scripts: VecDeque<ComparatorScript>,
    calls: usize,
    seen_coverages: Vec<Coverage>,
    seen_digests: Vec<[u8; 48]>,
}

impl ScriptComparator {
    fn new(identity: ComparatorIdentity, scripts: Vec<ComparatorScript>) -> Self {
        Self {
            identity,
            scripts: scripts.into(),
            calls: 0,
            seen_coverages: Vec::new(),
            seen_digests: Vec::new(),
        }
    }
}

impl SeamAdapter for ScriptComparator {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl DifferentialComparator for ScriptComparator {
    fn identity(&self) -> ComparatorIdentity {
        self.identity.clone()
    }

    fn scan_case(
        &mut self,
        request: ComparatorScanRequest<'_, '_>,
    ) -> Result<ComparatorCaseReport, ComparatorRunFailure> {
        self.calls = self.calls.saturating_add(1);
        self.seen_coverages = request
            .files
            .iter()
            .map(|file| file.logical_input.coverage())
            .collect();
        self.seen_digests = request
            .files
            .iter()
            .map(|file| file.logical_digest)
            .collect();
        let script = self.scripts.pop_front().unwrap_or(ComparatorScript::Clean);
        match script {
            ComparatorScript::Failure(kind) => Err(ComparatorRunFailure { kind }),
            ComparatorScript::EmptyReport => Ok(ComparatorCaseReport { files: Vec::new() }),
            ComparatorScript::Clean => Ok(ComparatorCaseReport {
                files: request
                    .files
                    .iter()
                    .map(|input| ComparatorFileReport {
                        file_index: input.file_index,
                        path: input.path.to_vec(),
                        input_digest: input.logical_digest,
                        status: ComparatorFileStatus::Clean,
                        findings: Vec::new(),
                    })
                    .collect(),
            }),
            ComparatorScript::Matches(matches) => Ok(ComparatorCaseReport {
                files: request
                    .files
                    .iter()
                    .map(|input| {
                        let mut findings = Vec::new();
                        for (file_index, rule_id, count) in &matches {
                            if *file_index == input.file_index {
                                for repeat in 0..*count {
                                    findings.push(ComparatorFinding {
                                        rule_id: rule_id.clone(),
                                        start_line: 1,
                                        end_line: 1,
                                        start_column: 1,
                                        end_column: u64_len(repeat.saturating_add(2)),
                                    });
                                }
                            }
                        }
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
            }),
            ComparatorScript::Findings(rows) => Ok(ComparatorCaseReport {
                files: request
                    .files
                    .iter()
                    .map(|input| {
                        let findings = rows
                            .iter()
                            .find_map(|(file_index, findings)| {
                                (*file_index == input.file_index).then(|| findings.clone())
                            })
                            .unwrap_or_default();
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
            }),
        }
    }
}

struct ProductionComparator(ScriptComparator);

impl ProductionComparator {
    fn new(identity: ComparatorIdentity, scripts: Vec<ComparatorScript>) -> Self {
        Self(ScriptComparator::new(identity, scripts))
    }
}

impl SeamAdapter for ProductionComparator {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Production;
}

impl DifferentialComparator for ProductionComparator {
    fn identity(&self) -> ComparatorIdentity {
        self.0.identity()
    }

    fn scan_case(
        &mut self,
        request: ComparatorScanRequest<'_, '_>,
    ) -> Result<ComparatorCaseReport, ComparatorRunFailure> {
        self.0.scan_case(request)
    }
}

struct SimulationProvider;

impl SeamAdapter for SimulationProvider {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl DetectorProvider for SimulationProvider {
    fn scan_file(
        &mut self,
        _request: crate::detector_provider_adapter::ProviderScanRequest<'_, '_>,
    ) -> Result<
        crate::detector_provider_adapter::ProviderFileResponse,
        crate::detector_provider_adapter::ProviderRunFailure,
    > {
        Err(
            crate::detector_provider_adapter::ProviderRunFailure::unestablished(
                crate::detector_provider_adapter::ProviderRunError::Unavailable,
            ),
        )
    }
}

fn harness() -> DifferentialHarness {
    DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Simulation)
}

fn run_case(
    rules: &AuthorizedRuleSet<'_>,
    comparator: &mut ScriptComparator,
    files: Vec<AdapterFileInput<'static>>,
) -> Result<PairedCaseReport, DifferentialError> {
    let mut provider = EmbeddedDetectorProvider::default();
    let adapter = DetectorProviderAdapter::new(
        DetectorAdapterLimits::interface_default(),
        AdapterProfile::Simulation,
    );
    harness().run_case(
        &adapter,
        &mut provider,
        selection(),
        comparator,
        rules,
        blind_case(b"case-0001", files),
    )
}

fn bar(report: &DifferentialRunReport, dimension: BarDimension) -> BarEvaluation {
    report
        .bar_evaluations
        .iter()
        .copied()
        .find(|evaluation| evaluation.dimension == dimension)
        .unwrap()
}

#[test]
fn positive_blind_pair_compares_and_records_strict_bars() {
    let rules = token_ruleset();
    let token = runtime_token(b"tok_", b'A');
    let mut content = b"prefix ".to_vec();
    content.extend_from_slice(&token);
    content.extend_from_slice(b" suffix");
    let mut comparator = ScriptComparator::new(
        identity_for(&rules),
        vec![ComparatorScript::Matches(vec![(
            0,
            b"runtime-token".to_vec(),
            1,
        )])],
    );
    let case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"src/generated.txt", &content)],
    )
    .unwrap();
    assert_eq!(comparator.calls, 1);
    assert_eq!(case.comparison, CaseComparisonStatus::Compared);
    assert_eq!(case.selected_status, AdapterRunStatus::Matched);
    assert_eq!(case.comparator_status, ComparatorRunStatus::Matched);
    assert_eq!(case.observations, 1);
    assert_eq!(case.agreements, 1);
    assert_eq!(case.disagreements, 0);
    assert!(case.disagreement_records.is_empty());
    assert_eq!(case.rule_summaries[0].both_matched, 1);

    let mut bars = strict_bars();
    bars.min_comparator_positive_observations_per_rule = 1;
    let report = compile_cases(&rules, bars, &[case]).unwrap();
    assert_eq!(report.schema_version, HARNESS_SCHEMA_VERSION);
    assert_eq!(report.outcome, DifferentialRunOutcome::BarsMet);
    assert_eq!(report.paired_cases, 1);
    assert_eq!(report.comparable_cases, 1);
    assert_eq!(report.per_rule[0].comparator_positive, 1);
    assert!(report.bar_evaluations.iter().all(|row| row.passed));
}

#[test]
fn per_rule_selected_only_and_comparator_only_are_recorded_by_tier() {
    let rules = mixed_ruleset();
    let token = runtime_token(b"tok_", b'A');
    let mut content = b"token ".to_vec();
    content.extend_from_slice(&token);
    content.push(b' ');
    let files = vec![
        leaked_file(b"a.txt", &content),
        leaked_file(b"b.txt", b"benign"),
    ];
    let mut comparator = ScriptComparator::new(
        identity_for(&rules),
        vec![ComparatorScript::Matches(vec![(
            1,
            b"advisory-rule".to_vec(),
            1,
        )])],
    );
    let case = run_case(&rules, &mut comparator, files).unwrap();
    assert_eq!(case.comparison, CaseComparisonStatus::Compared);
    assert_eq!(case.observations, 4);
    assert_eq!(case.disagreements, 2);
    assert_eq!(case.disagreement_records.len(), 2);
    let tier1 = case
        .disagreement_records
        .iter()
        .find(|row| row.rule_id == b"quarantine-rule")
        .unwrap();
    assert_eq!(tier1.relation, PairwiseRelation::SelectedOnly);
    assert_eq!(tier1.tier, RuleTier::Quarantine);
    assert_eq!(tier1.file_index, 0);
    assert_eq!(tier1.selected_count, 1);
    assert_eq!(tier1.comparator_count, 0);
    let advisory = case
        .disagreement_records
        .iter()
        .find(|row| row.rule_id == b"advisory-rule")
        .unwrap();
    assert_eq!(advisory.relation, PairwiseRelation::ComparatorOnly);
    assert_eq!(advisory.tier, RuleTier::Advisory);
    assert_eq!(advisory.file_index, 1);

    let mut bars = strict_bars();
    bars.max_tier1_selected_only = 1;
    bars.max_advisory_comparator_only = 1;
    let report = compile_cases(&rules, bars, &[case]).unwrap();
    assert_eq!(report.outcome, DifferentialRunOutcome::BarsMet);
    assert_eq!(bar(&report, BarDimension::Tier1SelectedOnly).actual, 1);
    assert_eq!(bar(&report, BarDimension::AdvisoryComparatorOnly).actual, 1);
    assert_eq!(report.total_disagreements, 2);
}

#[test]
fn count_mismatch_is_not_exact_agreement() {
    let rules = token_ruleset();
    let first = runtime_token(b"tok_", b'A');
    let second = runtime_token(b"tok_", b'J');
    let mut content = Vec::new();
    content.extend_from_slice(&first);
    content.push(b' ');
    content.extend_from_slice(&second);
    let mut comparator = ScriptComparator::new(
        identity_for(&rules),
        vec![ComparatorScript::Matches(vec![(
            0,
            b"runtime-token".to_vec(),
            1,
        )])],
    );
    let case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"two.txt", &content)],
    )
    .unwrap();
    assert_eq!(case.disagreements, 1);
    assert_eq!(
        case.disagreement_records[0].relation,
        PairwiseRelation::CountMismatch
    );
    assert_eq!(case.disagreement_records[0].selected_count, 2);
    assert_eq!(case.disagreement_records[0].comparator_count, 1);
    let report = compile_cases(&rules, strict_bars(), &[case]).unwrap();
    assert_eq!(report.outcome, DifferentialRunOutcome::BarsNotMet);
    assert!(!bar(&report, BarDimension::CountMismatches).passed);
}

#[test]
fn comparator_failure_or_invalid_pairing_is_inconclusive_never_agreement() {
    let rules = token_ruleset();
    let token = runtime_token(b"tok_", b'A');
    let files = vec![leaked_file(b"input.txt", &token)];
    let mut failing = ScriptComparator::new(
        identity_for(&rules),
        vec![ComparatorScript::Failure(ComparatorRunErrorKind::TimedOut)],
    );
    let timeout_case = run_case(&rules, &mut failing, files).unwrap();
    assert_eq!(timeout_case.comparison, CaseComparisonStatus::Inconclusive);
    assert_eq!(timeout_case.comparator_status, ComparatorRunStatus::Unknown);
    assert!(timeout_case.incomparable_causes.comparator_incomplete);
    assert!(!timeout_case.incomparable_causes.comparator_pairing_invalid);
    assert_eq!(timeout_case.observations, 0);
    assert_eq!(timeout_case.agreements, 0);

    let token = runtime_token(b"tok_", b'A');
    let files = vec![leaked_file(b"input.txt", &token)];
    let mut invalid =
        ScriptComparator::new(identity_for(&rules), vec![ComparatorScript::EmptyReport]);
    let mut invalid_case = run_case(&rules, &mut invalid, files).unwrap();
    invalid_case.case_id = b"case-0002".to_vec();
    assert_eq!(invalid_case.comparison, CaseComparisonStatus::Inconclusive);
    assert!(invalid_case.incomparable_causes.comparator_pairing_invalid);
    assert_eq!(invalid_case.observations, 0);

    let mut bars = strict_bars();
    bars.max_incomparable_cases = 2;
    bars.min_comparable_cases = 0;
    let report = compile_cases(&rules, bars, &[timeout_case, invalid_case]).unwrap();
    assert_eq!(report.incomparable_cases, 2);
    assert_eq!(bar(&report, BarDimension::IncomparableCases).actual, 2);
}

#[test]
fn exact_gitleaks_identity_redaction_config_and_coverage_are_enforced_before_scan() {
    let rules = token_ruleset();
    let files = vec![leaked_file(b"input.txt", b"benign")];

    let mut wrong_version = identity_for(&rules);
    wrong_version.version = b"8.30.0".to_vec();
    let mut comparator = ScriptComparator::new(wrong_version, Vec::new());
    let error = run_case(&rules, &mut comparator, files).unwrap_err();
    assert_eq!(
        error.kind(),
        DifferentialErrorKind::ComparatorIdentityMismatch
    );
    assert_eq!(comparator.calls, 0);

    let files = vec![leaked_file(b"input.txt", b"benign")];
    let mut partial = identity_for(&rules);
    partial.redaction = ComparatorRedaction::Partial;
    let mut comparator = ScriptComparator::new(partial, Vec::new());
    let error = run_case(&rules, &mut comparator, files).unwrap_err();
    assert_eq!(
        error.kind(),
        DifferentialErrorKind::ComparatorRedactionNotFull
    );
    assert_eq!(comparator.calls, 0);

    let files = vec![leaked_file(b"input.txt", b"benign")];
    let mut wrong_config = identity_for(&rules);
    wrong_config.ruleset_digest = sha384(b"wrong ruleset");
    let mut comparator = ScriptComparator::new(wrong_config, Vec::new());
    let error = run_case(&rules, &mut comparator, files).unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::ScopeMismatch);
    assert_eq!(error.field(), "comparator.rulesetDigest");

    let files = vec![leaked_file(b"input.txt", b"benign")];
    let mut missing_rule = identity_for(&rules);
    missing_rule.covered_rules.clear();
    let mut comparator = ScriptComparator::new(missing_rule, Vec::new());
    let error = run_case(&rules, &mut comparator, files).unwrap_err();
    assert_eq!(
        error.kind(),
        DifferentialErrorKind::ComparatorCoverageMismatch
    );
    assert_eq!(comparator.calls, 0);
}

#[test]
fn compile_refuses_unblinded_duplicate_or_wrong_identity_inventories() {
    let rules = token_ruleset();
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"x.txt", b"benign")],
    )
    .unwrap();
    let cases = std::slice::from_ref(&case);
    let inventory = inventory_for(cases);
    let mut unblinded = blinding_for(&inventory);
    unblinded.labels_withheld_until_after_runs = false;
    let error = harness()
        .compile_report(
            &rules,
            &identity_for(&rules),
            unblinded,
            strict_bars(),
            &inventory,
            cases,
        )
        .unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::Incomplete);
    assert_eq!(error.field(), "blinding.labelsWithheld");

    let duplicate = case.clone();
    let cases = [case.clone(), duplicate];
    let inventory = [
        BlindCaseInventoryEntry {
            case_id: &cases[0].case_id,
            input_set_digest: cases[0].input_set_digest,
        },
        BlindCaseInventoryEntry {
            case_id: b"case-0002",
            input_set_digest: cases[0].input_set_digest,
        },
    ];
    let error = harness()
        .compile_report(
            &rules,
            &identity_for(&rules),
            blinding_for(&inventory),
            strict_bars(),
            &inventory,
            &cases,
        )
        .unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::RegistryIncomplete);
    assert_eq!(error.position(), 1);
    assert_eq!(error.field(), "case.duplicate");

    let mut wrong = case;
    wrong.comparator_identity.config_digest = sha384(b"other configuration");
    let error = compile_cases(&rules, strict_bars(), &[wrong]).unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::ScopeMismatch);
    assert_eq!(error.field(), "case.comparatorIdentity");
}

#[test]
fn utf16_input_is_paired_as_logical_bytes_and_debug_output_is_redacted() {
    let rules = token_ruleset();
    let token = runtime_token(b"tok_", b'A');
    let mut logical = b"pre ".to_vec();
    logical.extend_from_slice(&token);
    logical.extend_from_slice(b" post");
    let mut utf16 = vec![0xff, 0xfe];
    for byte in &logical {
        utf16.push(*byte);
        utf16.push(0);
    }
    let mut comparator = ScriptComparator::new(
        identity_for(&rules),
        vec![ComparatorScript::Matches(vec![(
            0,
            b"runtime-token".to_vec(),
            1,
        )])],
    );
    let case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"utf16.txt", &utf16)],
    )
    .unwrap();
    assert_eq!(case.comparison, CaseComparisonStatus::Compared);
    assert_eq!(comparator.seen_coverages, vec![Coverage::Utf16Le]);
    assert_eq!(comparator.seen_digests, vec![sha384(&logical)]);

    let identity_debug = format!("{:?}", comparator.identity);
    let debug = format!("{case:?} {identity_debug}");
    let token_text = String::from_utf8(token).unwrap();
    assert!(!debug.contains(&token_text));
    assert!(!debug.contains("tok_["));
    assert!(!debug.contains("Secret"));
}

#[test]
fn production_profile_refuses_simulation_comparator_before_scan() {
    let rules = token_ruleset();
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let mut provider = EmbeddedDetectorProvider::default();
    let adapter = DetectorProviderAdapter::new(
        DetectorAdapterLimits::interface_default(),
        AdapterProfile::Production,
    );
    let production_harness =
        DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Production);
    let error = production_harness
        .run_case(
            &adapter,
            &mut provider,
            selection(),
            &mut comparator,
            &rules,
            blind_case(b"case-0001", vec![leaked_file(b"x.txt", b"benign")]),
        )
        .unwrap_err();
    assert_eq!(
        error.kind(),
        DifferentialErrorKind::SimulationAdapterInProduction
    );
    assert_eq!(error.position(), 0);
    assert_eq!(error.field(), "comparator.profile");
    assert_eq!(comparator.calls, 0);
}

#[test]
fn compile_refuses_internally_inconsistent_case_totals() {
    let rules = token_ruleset();
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let mut case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"x.txt", b"benign")],
    )
    .unwrap();
    case.rule_summaries[0].both_clean = 0;
    let error = compile_cases(&rules, strict_bars(), &[case]).unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::RegistryIncomplete);
    assert_eq!(error.field(), "case.ruleSummaryTotals");
    assert_eq!(error.position(), 0);
}

#[test]
fn compile_refuses_disagreement_distribution_mismatch() {
    let rules = token_ruleset();
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let mut case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"x.txt", b"benign")],
    )
    .unwrap();
    case.agreements = 0;
    case.disagreements = 1;
    case.rule_summaries[0].both_clean = 0;
    case.rule_summaries[0].comparator_only = 1;
    case.rule_summaries[0].comparator_positive = 1;
    case.disagreement_records.push(RuleDisagreement {
        file_index: 0,
        rule_index: 0,
        rule_id: b"runtime-token".to_vec(),
        tier: RuleTier::Quarantine,
        relation: PairwiseRelation::SelectedOnly,
        selected_count: 1,
        comparator_count: 0,
    });
    let error = compile_cases(&rules, strict_bars(), &[case]).unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::RegistryIncomplete);
    assert_eq!(error.field(), "case.disagreementDistribution");
}

#[test]
fn production_profile_refuses_simulation_selected_provider_before_scan() {
    let rules = token_ruleset();
    let mut comparator = ProductionComparator::new(identity_for(&rules), Vec::new());
    let mut provider = SimulationProvider;
    let adapter = DetectorProviderAdapter::new(
        DetectorAdapterLimits::interface_default(),
        AdapterProfile::Simulation,
    );
    let production_harness =
        DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Production);
    let error = production_harness
        .run_case(
            &adapter,
            &mut provider,
            selection(),
            &mut comparator,
            &rules,
            blind_case(b"case-0001", vec![leaked_file(b"x.txt", b"benign")]),
        )
        .unwrap_err();
    assert_eq!(
        error.kind(),
        DifferentialErrorKind::SimulationAdapterInProduction
    );
    assert_eq!(error.field(), "selectedProvider.profile");
    assert_eq!(comparator.0.calls, 0);
}

#[test]
fn production_run_compiles_with_all_production_provenance() {
    let rules = token_ruleset();
    let mut comparator = ProductionComparator::new(identity_for(&rules), Vec::new());
    let mut provider = EmbeddedDetectorProvider::default();
    let adapter = DetectorProviderAdapter::new(
        DetectorAdapterLimits::interface_default(),
        AdapterProfile::Production,
    );
    let production_harness =
        DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Production);
    let case = production_harness
        .run_case(
            &adapter,
            &mut provider,
            selection(),
            &mut comparator,
            &rules,
            blind_case(b"case-0001", vec![leaked_file(b"x.txt", b"benign")]),
        )
        .unwrap();
    let report = compile_with_harness(&production_harness, &rules, strict_bars(), &[case]).unwrap();
    assert_eq!(report.outcome, DifferentialRunOutcome::BarsMet);
}

#[test]
fn production_compile_refuses_simulation_case_provenance() {
    let rules = token_ruleset();
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"x.txt", b"benign")],
    )
    .unwrap();
    let production_harness =
        DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Production);
    let error =
        compile_with_harness(&production_harness, &rules, strict_bars(), &[case]).unwrap_err();
    assert_eq!(
        error.kind(),
        DifferentialErrorKind::SimulationAdapterInProduction
    );
    assert_eq!(error.field(), "case.provenance");
}

#[test]
fn compile_requires_exact_case_inventory() {
    let rules = token_ruleset();
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"x.txt", b"benign")],
    )
    .unwrap();
    let cases = [case];
    let correct = inventory_for(&cases);

    let missing = [
        correct[0],
        BlindCaseInventoryEntry {
            case_id: b"case-0002",
            input_set_digest: sha384(b"other input"),
        },
    ];
    let error = harness()
        .compile_report(
            &rules,
            &identity_for(&rules),
            blinding_for(&missing),
            strict_bars(),
            &missing,
            &cases,
        )
        .unwrap_err();
    assert_eq!(error.field(), "case.inventoryLength");

    let cases_extra = [cases[0].clone(), cases[0].clone()];
    let error = harness()
        .compile_report(
            &rules,
            &identity_for(&rules),
            blinding_for(&correct),
            strict_bars(),
            &correct,
            &cases_extra,
        )
        .unwrap_err();
    assert_eq!(error.field(), "case.inventoryLength");

    let mut substituted = correct;
    substituted[0].input_set_digest = sha384(b"substituted input");
    let error = harness()
        .compile_report(
            &rules,
            &identity_for(&rules),
            blinding_for(&substituted),
            strict_bars(),
            &substituted,
            &cases,
        )
        .unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::ScopeMismatch);
    assert_eq!(error.field(), "case.inputSetDigest");
}

#[test]
fn utf16_logical_budget_ignores_larger_raw_encoding() {
    let rules = token_ruleset();
    let logical = b"12345678";
    let mut utf16 = vec![0xff, 0xfe];
    for byte in logical {
        utf16.push(*byte);
        utf16.push(0);
    }
    assert!(utf16.len() > logical.len());
    let limits = DifferentialLimits::new(1, 1, 1, 16, 16, logical.len()).unwrap();
    let small_harness = DifferentialHarness::new(limits, AdapterProfile::Simulation);
    let mut provider = EmbeddedDetectorProvider::default();
    let adapter = DetectorProviderAdapter::new(
        DetectorAdapterLimits::interface_default(),
        AdapterProfile::Simulation,
    );
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let case = small_harness
        .run_case(
            &adapter,
            &mut provider,
            selection(),
            &mut comparator,
            &rules,
            blind_case(b"case-0001", vec![leaked_file(b"utf16.txt", &utf16)]),
        )
        .unwrap();
    assert_eq!(case.comparison, CaseComparisonStatus::Compared);
    assert_eq!(comparator.seen_digests, vec![sha384(logical)]);
}

#[test]
fn compile_refuses_same_manifest_from_different_policy_epoch() {
    let rules = token_ruleset();
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"x.txt", b"benign")],
    )
    .unwrap();
    let other_epoch = ruleset_for_scope(
        &[(b"runtime-token", RuleTier::Quarantine, TOKEN_RULE)],
        scope_with_epoch(8),
    );
    assert_eq!(
        rules.version().manifest_digest,
        other_epoch.version().manifest_digest
    );
    assert_ne!(
        rules.version().policy_epoch,
        other_epoch.version().policy_epoch
    );
    let error = compile_cases(&other_epoch, strict_bars(), &[case]).unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::ScopeMismatch);
    assert_eq!(error.field(), "case.rulesetVersion");
}

#[test]
fn compile_refuses_shifted_rule_observations() {
    let rules = mixed_ruleset();
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let mut case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"x.txt", b"benign")],
    )
    .unwrap();
    assert_eq!(case.observations, 2);
    case.rule_summaries[0].observations = 2;
    case.rule_summaries[0].both_clean = 2;
    case.rule_summaries[1].observations = 0;
    case.rule_summaries[1].both_clean = 0;
    let error = compile_cases(&rules, strict_bars(), &[case]).unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::RegistryIncomplete);
    assert_eq!(error.field(), "case.ruleSummaryObservations");
}

#[test]
fn compile_reapplies_limits_to_supplied_case_reports() {
    let rules = token_ruleset();
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"x.txt", b"benign")],
    )
    .unwrap();
    let tight = DifferentialHarness::new(
        DifferentialLimits::new(1, 1, 1, 16, 16, 1024).unwrap(),
        AdapterProfile::Simulation,
    );
    let mut oversized = case.clone();
    oversized.file_count = 2;
    let error = compile_with_harness(&tight, &rules, strict_bars(), &[oversized]).unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::BoundExceeded);
    assert_eq!(error.field(), "case.fileCount");

    let mut too_many_rows = case.clone();
    too_many_rows.disagreement_records = vec![
        RuleDisagreement {
            file_index: 0,
            rule_index: 0,
            rule_id: b"runtime-token".to_vec(),
            tier: RuleTier::Quarantine,
            relation: PairwiseRelation::SelectedOnly,
            selected_count: 1,
            comparator_count: 0,
        },
        RuleDisagreement {
            file_index: 0,
            rule_index: 0,
            rule_id: b"runtime-token".to_vec(),
            tier: RuleTier::Quarantine,
            relation: PairwiseRelation::ComparatorOnly,
            selected_count: 0,
            comparator_count: 1,
        },
    ];
    let tight_records = DifferentialHarness::new(
        DifferentialLimits::new(1, 1, 1, 16, 1, 1024).unwrap(),
        AdapterProfile::Simulation,
    );
    let error =
        compile_with_harness(&tight_records, &rules, strict_bars(), &[too_many_rows]).unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::BoundExceeded);
    assert_eq!(error.field(), "case.disagreementRecords");

    let mut excessive_occurrences = case;
    excessive_occurrences.agreements = 0;
    excessive_occurrences.disagreements = 1;
    excessive_occurrences.rule_summaries[0].both_clean = 0;
    excessive_occurrences.rule_summaries[0].comparator_only = 1;
    excessive_occurrences.rule_summaries[0].comparator_positive = 1;
    excessive_occurrences.disagreement_records = vec![RuleDisagreement {
        file_index: 0,
        rule_index: 0,
        rule_id: b"runtime-token".to_vec(),
        tier: RuleTier::Quarantine,
        relation: PairwiseRelation::ComparatorOnly,
        selected_count: 0,
        comparator_count: 17,
    }];
    let error =
        compile_with_harness(&tight, &rules, strict_bars(), &[excessive_occurrences]).unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::RegistryIncomplete);
    assert_eq!(error.field(), "case.disagreementRow");
}

#[test]
fn zero_file_case_is_refused_before_either_scan() {
    let rules = token_ruleset();
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let mut provider = EmbeddedDetectorProvider::default();
    let adapter = DetectorProviderAdapter::new(
        DetectorAdapterLimits::interface_default(),
        AdapterProfile::Simulation,
    );
    let error = harness()
        .run_case(
            &adapter,
            &mut provider,
            selection(),
            &mut comparator,
            &rules,
            blind_case(b"case-0001", Vec::new()),
        )
        .unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::Incomplete);
    assert_eq!(error.field(), "case.files");
    assert_eq!(comparator.calls, 0);
}

#[test]
fn comparator_coordinates_outside_logical_input_are_invalid() {
    let rules = token_ruleset();
    let finding = ComparatorFinding {
        rule_id: b"runtime-token".to_vec(),
        start_line: 2,
        end_line: 2,
        start_column: 1,
        end_column: 1,
    };
    let mut comparator = ScriptComparator::new(
        identity_for(&rules),
        vec![ComparatorScript::Findings(vec![(0, vec![finding])])],
    );
    let case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"x.txt", b"one line")],
    )
    .unwrap();
    assert_eq!(case.comparison, CaseComparisonStatus::Inconclusive);
    assert_eq!(case.comparator_status, ComparatorRunStatus::Unknown);
    assert!(case.incomparable_causes.comparator_incomplete);
}

#[test]
fn oversized_path_is_refused_in_preflight_before_scan() {
    let rules = token_ruleset();
    let long_path: &'static [u8] = Box::leak(
        vec![b'a'; pqvcs_server_ops::scan_evidence::MAX_PATH_BYTES + 1].into_boxed_slice(),
    );
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let mut provider = EmbeddedDetectorProvider::default();
    let adapter = DetectorProviderAdapter::new(
        DetectorAdapterLimits::interface_default(),
        AdapterProfile::Simulation,
    );
    let error = harness()
        .run_case(
            &adapter,
            &mut provider,
            selection(),
            &mut comparator,
            &rules,
            blind_case(b"case-0001", vec![leaked_file(long_path, b"benign")]),
        )
        .unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::AdapterRefused);
    assert_eq!(comparator.calls, 0);
}

#[test]
fn comparator_positions_are_grouped_without_duplicate_coordinate_inflation() {
    let rules = mixed_ruleset();
    let token = runtime_token(b"tok_", b'A');
    let mut content = b"token ".to_vec();
    content.extend_from_slice(&token);
    content.extend_from_slice(b" trailing text");
    let coordinate = ComparatorFinding {
        rule_id: b"quarantine-rule".to_vec(),
        start_line: 1,
        end_line: 1,
        start_column: 7,
        end_column: 8,
    };
    let mut findings = vec![coordinate.clone(), coordinate];
    findings.push(ComparatorFinding {
        rule_id: b"advisory-rule".to_vec(),
        start_line: 1,
        end_line: 1,
        start_column: 1,
        end_column: 2,
    });
    let mut comparator = ScriptComparator::new(
        identity_for(&rules),
        vec![ComparatorScript::Findings(vec![(0, findings)])],
    );
    let case = run_case(
        &rules,
        &mut comparator,
        vec![leaked_file(b"x.txt", &content)],
    )
    .unwrap();
    let quarantine = case
        .disagreement_records
        .iter()
        .find(|row| row.rule_id == b"quarantine-rule");
    assert!(quarantine.is_none());
    let advisory = case
        .disagreement_records
        .iter()
        .find(|row| row.rule_id == b"advisory-rule")
        .unwrap();
    assert_eq!(advisory.relation, PairwiseRelation::ComparatorOnly);
    assert_eq!(advisory.comparator_count, 1);
}

#[test]
fn malformed_case_id_and_input_are_exact_refusals() {
    let rules = token_ruleset();
    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let mut provider = EmbeddedDetectorProvider::default();
    let adapter = DetectorProviderAdapter::new(
        DetectorAdapterLimits::interface_default(),
        AdapterProfile::Simulation,
    );
    let error = harness()
        .run_case(
            &adapter,
            &mut provider,
            selection(),
            &mut comparator,
            &rules,
            blind_case(b"bad case id", vec![leaked_file(b"x.txt", b"benign")]),
        )
        .unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::Malformed);
    assert_eq!(error.field(), "case.id");

    let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
    let mut provider = EmbeddedDetectorProvider::default();
    let error = harness()
        .run_case(
            &adapter,
            &mut provider,
            selection(),
            &mut comparator,
            &rules,
            blind_case(
                b"case-0001",
                vec![leaked_file(b"x.txt", &[0xff, 0xfe, 0x41])],
            ),
        )
        .unwrap_err();
    assert_eq!(error.kind(), DifferentialErrorKind::Malformed);
    assert_eq!(error.position(), 0);
    assert_eq!(error.field(), "input.utf16OddLength");
}
