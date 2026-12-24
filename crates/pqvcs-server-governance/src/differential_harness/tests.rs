//! Pinned production-refusal tests for `differential_harness` (referenced by
//! `pqvcs_server_qualification::feature_qualification::PRODUCTION_REFUSAL_TESTS`).

use super::*;
use crate::detector_provider_adapter::{
    AdapterFileInput, AdapterScanInput, DetectorAdapterLimits, DetectorProvider,
    DetectorProviderAdapter, EmbeddedDetectorProvider, ProviderFileResponse, ProviderRunError,
    ProviderRunFailure, ProviderScanRequest, ProviderSelection,
};
use crate::signed_rule_loader::{AuthorizedRuleSet, RuleBytes, RuleResolution, SignedRuleLoader};
use pqvcs_server_foundation::rec_codec::{put_b, Ctx, HashAlg, TypedId};
use pqvcs_server_foundation::seams::{AdapterKind, AdapterProfile, SeamAdapter};
use pqvcs_server_identity::hard_authorization::PolicyScope;
use pqvcs_server_ops::rule_manifest::{RuleEntry, RuleManifest, RuleTier};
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
    let manifest = RuleManifest {
        engine_id: b"embedded-test-0".to_vec(),
        engine_digest: ENGINE,
        overlap_bytes: 64,
        rules: vec![RuleEntry {
            rule_id: b"runtime-token".to_vec(),
            tier: RuleTier::Quarantine,
            rule_digest: sha384(TOKEN_RULE),
        }],
    };
    let manifest_bytes: &'static [u8] = Box::leak(manifest.encode().unwrap().into_boxed_slice());
    let artifacts: &'static [RuleBytes<'static>] = Box::leak(
        vec![RuleBytes {
            rule_id: b"runtime-token",
            bytes: TOKEN_RULE,
        }]
        .into_boxed_slice(),
    );
    let policy_scope = scope();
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

fn leaked_file(path: &'static [u8], bytes: &[u8]) -> AdapterFileInput<'static> {
    let bytes: &'static [u8] = Box::leak(bytes.to_vec().into_boxed_slice());
    let chunks: &'static [&[u8]] = Box::leak(vec![bytes].into_boxed_slice());
    AdapterFileInput { path, chunks }
}

fn blind_case(
    case_id: &'static [u8],
    files: Vec<AdapterFileInput<'static>>,
) -> BlindCaseInput<'static> {
    let policy_scope = scope();
    BlindCaseInput {
        case_id,
        scan: AdapterScanInput {
            scan_context: Ctx {
                domain: policy_scope.domain,
                journal: [9; 16],
                repo: policy_scope.repo,
                target_log: [10; 16],
                policy_epoch: policy_scope.epoch,
            },
            candidate: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![8; 48],
            },
            policy_scope,
            files,
        },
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
        rules
            .rules()
            .iter()
            .map(|rule| rule.rule_id().to_vec())
            .collect(),
    )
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

fn clean_report(request: ComparatorScanRequest<'_, '_>) -> ComparatorCaseReport {
    ComparatorCaseReport {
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
    }
}

struct SimulationComparator {
    identity: ComparatorIdentity,
    calls: usize,
}

impl SeamAdapter for SimulationComparator {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl DifferentialComparator for SimulationComparator {
    fn identity(&self) -> ComparatorIdentity {
        self.identity.clone()
    }

    fn scan_case(
        &mut self,
        request: ComparatorScanRequest<'_, '_>,
    ) -> Result<ComparatorCaseReport, ComparatorRunFailure> {
        self.calls = self.calls.saturating_add(1);
        Ok(clean_report(request))
    }
}

struct ProductionComparator {
    identity: ComparatorIdentity,
    calls: usize,
}

impl SeamAdapter for ProductionComparator {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Production;
}

impl DifferentialComparator for ProductionComparator {
    fn identity(&self) -> ComparatorIdentity {
        self.identity.clone()
    }

    fn scan_case(
        &mut self,
        request: ComparatorScanRequest<'_, '_>,
    ) -> Result<ComparatorCaseReport, ComparatorRunFailure> {
        self.calls = self.calls.saturating_add(1);
        Ok(clean_report(request))
    }
}

struct SimulationProvider;

impl SeamAdapter for SimulationProvider {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl DetectorProvider for SimulationProvider {
    fn scan_file(
        &mut self,
        _request: ProviderScanRequest<'_, '_>,
    ) -> Result<ProviderFileResponse, ProviderRunFailure> {
        Err(ProviderRunFailure::unestablished(
            ProviderRunError::Unavailable,
        ))
    }
}

#[test]
fn production_profile_refuses_simulation_comparator_before_scan() {
    let rules = token_ruleset();
    let mut comparator = SimulationComparator {
        identity: identity_for(&rules),
        calls: 0,
    };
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
fn production_profile_refuses_simulation_selected_provider_before_scan() {
    let rules = token_ruleset();
    let mut comparator = ProductionComparator {
        identity: identity_for(&rules),
        calls: 0,
    };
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
    assert_eq!(comparator.calls, 0);
}

#[test]
fn production_compile_refuses_simulation_case_provenance() {
    let rules = token_ruleset();
    let mut comparator = SimulationComparator {
        identity: identity_for(&rules),
        calls: 0,
    };
    let mut provider = EmbeddedDetectorProvider::default();
    let adapter = DetectorProviderAdapter::new(
        DetectorAdapterLimits::interface_default(),
        AdapterProfile::Simulation,
    );
    let sim_harness =
        DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Simulation);
    let case = sim_harness
        .run_case(
            &adapter,
            &mut provider,
            selection(),
            &mut comparator,
            &rules,
            blind_case(b"case-0001", vec![leaked_file(b"x.txt", b"benign")]),
        )
        .unwrap();
    let cases = [case];
    let inventory: Vec<_> = cases
        .iter()
        .map(|entry| BlindCaseInventoryEntry {
            case_id: &entry.case_id,
            input_set_digest: entry.input_set_digest,
        })
        .collect();
    let blinding = BlindingDeclaration {
        case_manifest_digest: canonical_case_inventory_digest(&inventory),
        label_manifest_digest: sha384(b"sealed labels"),
        generator_digest: sha384(b"case generator"),
        generated_before_run: true,
        labels_withheld_until_after_runs: true,
    };
    let production_harness =
        DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Production);
    let error = production_harness
        .compile_report(
            &rules,
            &identity_for(&rules),
            blinding,
            strict_bars(),
            &inventory,
            &cases,
        )
        .unwrap_err();
    assert_eq!(
        error.kind(),
        DifferentialErrorKind::SimulationAdapterInProduction
    );
    assert_eq!(error.field(), "case.provenance");
}
