use pqvcs_server_foundation::seams::{AdapterProfile, SeamAdapter};
use pqvcs_server_governance::detector_provider_adapter::{
    AdapterRunStatus, DetectorProvider, DetectorProviderAdapter, ProviderSelection,
};
use pqvcs_server_governance::signed_rule_loader::AuthorizedRuleSet;
use pqvcs_server_ops::rule_manifest::RuleTier;
use pqvcs_wire::sha384;

// Feature: m4-server-core, Property 11/AT-C07/AT-C09: differential harness
use pqvcs_server_foundation::rec_codec::{put_b, Ctx, HashAlg, TypedId};
use pqvcs_server_foundation::seams::AdapterKind;
use pqvcs_server_governance::detector_provider_adapter::{
    AdapterFileInput, AdapterScanInput, DetectorAdapterLimits, EmbeddedDetectorProvider,
};
use pqvcs_server_governance::differential_harness::{
    authorized_rule_ids, canonical_case_inventory_digest, u64_len, BarDimension, BarEvaluation,
    BlindCaseInput, BlindCaseInventoryEntry, BlindingDeclaration, CaseComparisonStatus,
    ComparatorCaseReport, ComparatorFileReport, ComparatorFileStatus, ComparatorFinding,
    ComparatorIdentity, ComparatorRedaction, ComparatorRunErrorKind, ComparatorRunFailure,
    ComparatorRunStatus, ComparatorScanRequest, DifferentialComparator, DifferentialError,
    DifferentialErrorKind, DifferentialHarness, DifferentialLimits, DifferentialRunOutcome,
    DifferentialRunReport, PairedCaseReport, PairwiseRelation, RuleDisagreement,
    SelectedEngineBars, HARNESS_SCHEMA_VERSION,
};
use pqvcs_server_governance::signed_rule_loader::{RuleBytes, RuleResolution, SignedRuleLoader};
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
        _request: pqvcs_server_governance::detector_provider_adapter::ProviderScanRequest<'_, '_>,
    ) -> Result<
        pqvcs_server_governance::detector_provider_adapter::ProviderFileResponse,
        pqvcs_server_governance::detector_provider_adapter::ProviderRunFailure,
    > {
        Err(
            pqvcs_server_governance::detector_provider_adapter::ProviderRunFailure::unestablished(
                pqvcs_server_governance::detector_provider_adapter::ProviderRunError::Unavailable,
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

mod part_1;
