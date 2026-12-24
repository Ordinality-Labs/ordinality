// Feature: m4-server-core, Property 11/AT-C07/AT-C09: detector provider adapter
use super::*;
use crate::signed_rule_loader::{RuleBytes, RuleResolution, SignedRuleLoader};
use aws_lc_rs::digest;
use pqvcs_server_foundation::rec_codec::{put_b, HashAlg};
use pqvcs_server_foundation::seams::AdapterKind;
use pqvcs_server_ops::rule_manifest::{RuleEntry, RuleManifest};
use pqvcs_server_ops::scan_input::logical_input;
use pqvcs_wire::policy::{Policy, Rule, Voter};
use std::collections::VecDeque;

const ENGINE: [u8; 48] = [0x51; 48];
const TOKEN_RULE: &[u8] = br"\btok_[A-Z0-9]{8}\b";
const UNSUPPORTED_RULE: &[u8] = br"abc*";

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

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

fn policy(manifest_digest: [u8; 48]) -> Policy {
    Policy {
        domain: scope().domain,
        repo: scope().repo,
        epoch: scope().epoch,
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

fn ruleset(
    specs: &[(&'static [u8], RuleTier, &'static [u8])],
    overlap: u64,
) -> AuthorizedRuleSet<'static> {
    let mut ordered: Vec<_> = specs.to_vec();
    ordered.sort_by(|left, right| left.0.cmp(right.0));
    let manifest = RuleManifest {
        engine_id: b"embedded-test-0".to_vec(),
        engine_digest: ENGINE,
        overlap_bytes: overlap,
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
    let policy = policy(sha384(manifest_bytes));
    SignedRuleLoader::new(&policy, scope())
        .unwrap()
        .load(RuleResolution {
            engine_digest: ENGINE,
            manifest_bytes,
            rules: artifacts,
        })
        .unwrap()
}

fn token_ruleset() -> AuthorizedRuleSet<'static> {
    ruleset(&[(b"runtime-token", RuleTier::Quarantine, TOKEN_RULE)], 64)
}

fn advisory_token_ruleset() -> AuthorizedRuleSet<'static> {
    ruleset(&[(b"runtime-token", RuleTier::Advisory, TOKEN_RULE)], 64)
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

fn selection() -> ProviderSelection {
    ProviderSelection {
        engine_digest: ENGINE,
        provider_has_signing_capability: false,
    }
}

fn sim_adapter(limits: DetectorAdapterLimits) -> DetectorProviderAdapter {
    DetectorProviderAdapter::new(limits, AdapterProfile::Simulation)
}

fn embedded_scan(
    rules: &AuthorizedRuleSet<'_>,
    files: Vec<AdapterFileInput<'static>>,
) -> AdapterRunReport {
    let mut provider = EmbeddedDetectorProvider::default();
    DetectorProviderAdapter::default()
        .scan(&mut provider, selection(), rules, scan_input(files))
        .unwrap()
}

enum Step {
    Response(ProviderFileResponse),
    Failure(ProviderRunError),
    FailureWithFacts(ProviderRunFailure),
}

struct ScriptProvider {
    steps: VecDeque<Step>,
    calls: usize,
}

impl ScriptProvider {
    fn new(steps: Vec<Step>) -> Self {
        Self {
            steps: steps.into(),
            calls: 0,
        }
    }
}

impl SeamAdapter for ScriptProvider {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl DetectorProvider for ScriptProvider {
    fn scan_file(
        &mut self,
        _request: ProviderScanRequest<'_, '_>,
    ) -> Result<ProviderFileResponse, ProviderRunFailure> {
        self.calls = self.calls.saturating_add(1);
        match self.steps.pop_front().unwrap() {
            Step::Response(response) => Ok(response),
            Step::Failure(error) => Err(ProviderRunFailure::unestablished(error)),
            Step::FailureWithFacts(failure) => Err(failure),
        }
    }
}

fn unknown_report(logical_len: usize) -> EngineReport {
    EngineReport {
        status: EngineStatus::Unknown,
        matches: Vec::new(),
        unknowns: vec![EngineUnknown {
            kind: EngineUnknownKind::Timeout,
            rule_index: Some(0),
            position: 0,
        }],
        logical_bytes: logical_len,
        windows_planned: 1,
        work_units: 1,
    }
}

fn completed_report(
    logical_len: usize,
    matches: Vec<EngineMatch>,
    windows_planned: usize,
) -> EngineReport {
    EngineReport {
        status: if matches.is_empty() {
            EngineStatus::Clean
        } else {
            EngineStatus::Matched
        },
        matches,
        unknowns: Vec::new(),
        logical_bytes: logical_len,
        windows_planned,
        work_units: 1,
    }
}

fn engine_match(
    rules: &AuthorizedRuleSet<'_>,
    rule_index: usize,
    start: usize,
    end: usize,
) -> EngineMatch {
    let rule = &rules.rules()[rule_index];
    EngineMatch {
        rule_index,
        rule_id: rule.rule_id().to_vec(),
        tier: rule.tier(),
        start,
        end,
    }
}

fn mixed_ruleset() -> AuthorizedRuleSet<'static> {
    ruleset(
        &[
            (b"advisory-rule", RuleTier::Advisory, br"adv"),
            (b"quarantine-rule", RuleTier::Quarantine, br"tok"),
        ],
        64,
    )
}

#[test]
fn matched_and_clean_are_distinct_and_canonical() {
    let token = runtime_token();
    let matched = embedded_scan(
        &token_ruleset(),
        vec![leaked_file(
            b"src/config.txt",
            &[b"prefix ".as_slice(), &token].concat(),
        )],
    );
    assert_eq!(matched.status, AdapterRunStatus::Matched);
    assert_eq!(matched.evidence.verdict, Verdict::HitTier1);
    assert!(!matched.causes.any());
    assert_eq!(matched.evidence.findings.len(), 1);
    let finding = &matched.evidence.findings[0];
    assert_eq!(finding.rule_id, b"runtime-token");
    assert_eq!(finding.path, b"src/config.txt");
    assert_eq!(finding.start_offset, 7);
    assert_eq!(
        finding.end_offset,
        finding.start_offset + u64::try_from(token.len()).unwrap()
    );
    assert_eq!(
        matched.evidence.scanned_bytes,
        matched.accounted_input_bytes
    );
    assert_eq!(matched.evidence.skipped_bytes, 0);
    let encoded = matched.evidence.encode().unwrap();
    assert_eq!(ScanEvidence::decode(&encoded).unwrap(), matched.evidence);

    let clean = embedded_scan(
        &token_ruleset(),
        vec![leaked_file(b"src/config.txt", b"clean")],
    );
    assert_eq!(clean.status, AdapterRunStatus::Clean);
    assert_eq!(clean.evidence.verdict, Verdict::Clean);
    assert!(clean.evidence.findings.is_empty());
    assert!(clean.evidence.is_clean());
}

#[test]
fn engine_unknown_and_provider_skip_are_distinct_and_never_clean() {
    let unsupported = ruleset(
        &[(b"unsupported", RuleTier::Quarantine, UNSUPPORTED_RULE)],
        64,
    );
    let engine_report = embedded_scan(&unsupported, vec![leaked_file(b"src/lib.rs", b"abc")]);
    assert_eq!(engine_report.status, AdapterRunStatus::Unknown);
    assert_eq!(engine_report.evidence.verdict, Verdict::Unknown);
    assert!(engine_report.causes.engine_unknown);
    assert!(!engine_report.causes.provider_skipped);
    assert!(!engine_report.evidence.is_clean());
    assert_eq!(
        engine_report.files[0].outcome,
        FileScanOutcome::EngineUnknown
    );

    let mut provider = ScriptProvider::new(vec![Step::Response(ProviderFileResponse::skipped(
        ProviderSkipReason::UnsupportedInput,
    ))]);
    let report = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut provider,
            selection(),
            &token_ruleset(),
            scan_input(vec![leaked_file(b"src/lib.rs", b"abc")]),
        )
        .unwrap();
    assert_eq!(report.status, AdapterRunStatus::Unknown);
    assert!(report.causes.provider_skipped);
    assert!(!report.causes.engine_unknown);
    assert_eq!(
        report.files[0].outcome,
        FileScanOutcome::ProviderSkipped(ProviderSkipReason::UnsupportedInput)
    );
    assert_eq!(report.evidence.scanned_bytes, 0);
    assert_eq!(report.evidence.skipped_bytes, report.accounted_input_bytes);
}

#[test]
fn provider_crash_stops_invocations_and_never_falls_back() {
    let mut primary = ScriptProvider::new(vec![Step::Failure(ProviderRunError::Crashed)]);
    let fallback = ScriptProvider::new(vec![]);
    let files = vec![
        leaked_file(b"a.txt", b"aaaa"),
        leaked_file(b"b.txt", b"bbbb"),
        leaked_file(b"c.txt", b"cccc"),
    ];
    let report = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut primary,
            selection(),
            &token_ruleset(),
            scan_input(files),
        )
        .unwrap();

    assert_eq!(primary.calls, 1);
    assert_eq!(fallback.calls, 0);
    assert_eq!(report.provider_invocations, 1);
    assert_eq!(report.status, AdapterRunStatus::Unknown);
    assert_eq!(
        report.causes.provider_failure,
        Some(ProviderRunError::Crashed)
    );
    assert_eq!(
        report.files[0].outcome,
        FileScanOutcome::ProviderFailed(ProviderRunError::Crashed)
    );
    assert_eq!(
        report.files[1].outcome,
        FileScanOutcome::NotScannedAfterProviderFailure
    );
    assert_eq!(
        report.files[2].outcome,
        FileScanOutcome::NotScannedAfterProviderFailure
    );
    assert_eq!(report.evidence.scanned_bytes, 0);
    assert_eq!(report.evidence.skipped_bytes, 12);
}

#[test]
fn timeout_with_unestablished_use_facts_does_not_confirm_nonuse_or_invoke_later_files() {
    let mut provider = ScriptProvider::new(vec![Step::FailureWithFacts(
        ProviderRunFailure::unestablished(ProviderRunError::TimedOut),
    )]);
    let report = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut provider,
            selection(),
            &token_ruleset(),
            scan_input(vec![
                leaked_file(b"a.txt", b"aaaa"),
                leaked_file(b"b.txt", b"bbbb"),
            ]),
        )
        .unwrap();

    assert_eq!(provider.calls, 1);
    assert_eq!(report.provider_invocations, 1);
    assert_eq!(
        report.causes.provider_failure,
        Some(ProviderRunError::TimedOut)
    );
    assert_eq!(
        report.provider_facts.live_verification_used,
        ActualUseFact::Unestablished
    );
    assert_eq!(
        report.provider_facts.inline_suppression_applied,
        ActualUseFact::Unestablished
    );
    assert_eq!(
        report.files[1].outcome,
        FileScanOutcome::NotScannedAfterProviderFailure
    );
}

#[test]
fn failure_preserves_independently_established_actual_use_facts() {
    let mut provider = ScriptProvider::new(vec![Step::FailureWithFacts(ProviderRunFailure::new(
        ProviderRunError::Crashed,
        ActualUseFact::ConfirmedPresent,
        ActualUseFact::ConfirmedAbsent,
    ))]);
    let report = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut provider,
            selection(),
            &token_ruleset(),
            scan_input(vec![leaked_file(b"a.txt", b"aaaa")]),
        )
        .unwrap();

    assert_eq!(
        report.provider_facts.live_verification_used,
        ActualUseFact::ConfirmedPresent
    );
    assert_eq!(
        report.provider_facts.inline_suppression_applied,
        ActualUseFact::ConfirmedAbsent
    );
}

#[test]
fn selection_mismatch_wrong_context_and_simulation_policy_do_not_invoke() {
    let mut wrong = selection();
    wrong.engine_digest = [0x52; 48];
    let mut provider = ScriptProvider::new(vec![]);
    let error = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut provider,
            wrong,
            &token_ruleset(),
            scan_input(vec![leaked_file(b"a.txt", b"aaaa")]),
        )
        .unwrap_err();
    assert_eq!(error.kind(), AdapterErrorKind::ProviderSelectionMismatch);
    assert_eq!(provider.calls, 0);

    let mut input = scan_input(vec![leaked_file(b"a.txt", b"aaaa")]);
    input.scan_context.policy_epoch = input.scan_context.policy_epoch.saturating_add(1);
    let error = sim_adapter(DetectorAdapterLimits::default())
        .scan(&mut provider, selection(), &token_ruleset(), input)
        .unwrap_err();
    assert_eq!(error.kind(), AdapterErrorKind::ScanContextMismatch);
    assert_eq!(provider.calls, 0);

    let error = DetectorProviderAdapter::default()
        .scan(
            &mut provider,
            selection(),
            &token_ruleset(),
            scan_input(vec![leaked_file(b"a.txt", b"aaaa")]),
        )
        .unwrap_err();
    assert_eq!(
        error.kind(),
        AdapterErrorKind::SimulationProviderInProduction
    );
    assert_eq!(provider.calls, 0);
}

#[test]
fn same_epoch_ruleset_from_another_scope_is_rejected_before_invocation() {
    for mutate in 0..2u8 {
        let mut input = scan_input(vec![leaked_file(b"a.txt", b"aaaa")]);
        if mutate == 0 {
            input.policy_scope.repo = Some([3; 16]);
        } else {
            input.policy_scope.domain = [4; 16];
        }
        input.scan_context.domain = input.policy_scope.domain;
        input.scan_context.repo = input.policy_scope.repo;
        input.scan_context.policy_epoch = input.policy_scope.epoch;
        assert_eq!(input.policy_scope.epoch, scope().epoch);

        let mut provider = ScriptProvider::new(vec![]);
        let error = sim_adapter(DetectorAdapterLimits::default())
            .scan(&mut provider, selection(), &token_ruleset(), input)
            .unwrap_err();
        assert_eq!(error.kind(), AdapterErrorKind::ScanContextMismatch);
        assert_eq!(provider.calls, 0);
    }
}

#[test]
fn input_size_and_total_bounds_are_skips_not_clean() {
    let limits = DetectorAdapterLimits::new(16, 4, 5, 9, 16, 8, MAX_RECORD_BYTES).unwrap();
    let mut provider = EmbeddedDetectorProvider::default();
    let report = DetectorProviderAdapter::new(limits, AdapterProfile::Production)
        .scan(
            &mut provider,
            selection(),
            &token_ruleset(),
            scan_input(vec![
                leaked_file(b"a.txt", b"123456"),
                leaked_file(b"b.txt", b"1234"),
            ]),
        )
        .unwrap();
    assert_eq!(report.status, AdapterRunStatus::Unknown);
    assert!(report.causes.input_skipped);
    assert_eq!(
        report.files[0].outcome,
        FileScanOutcome::InputSkipped(InputSkipReason::InputTooLarge)
    );
    assert_eq!(
        report.files[1].outcome,
        FileScanOutcome::InputSkipped(InputSkipReason::TotalInputBudget)
    );
    assert_eq!(report.evidence.verdict, Verdict::Unknown);
    assert!(!report.evidence.is_clean());
    assert!(!report.bounded_input_validated);
}

#[test]
fn malformed_utf16_is_input_skip_not_clean() {
    let report = embedded_scan(
        &token_ruleset(),
        vec![leaked_file(b"utf16.txt", &[0xff, 0xfe, b'a'])],
    );
    assert_eq!(report.status, AdapterRunStatus::Unknown);
    assert!(report.causes.input_skipped);
    assert_eq!(
        report.files[0].outcome,
        FileScanOutcome::InputSkipped(InputSkipReason::MalformedUtf16)
    );
    assert!(!report.exact_logical_input);
    assert!(!report.evidence.is_clean());
}

#[test]
fn output_bound_preserves_bounded_prefix_and_makes_unknown() {
    let token_one = runtime_token();
    let mut token_two = runtime_token();
    token_two[4] = b'Z';
    let limits = DetectorAdapterLimits::new(16, 4, 1024, 2048, 1, 8, MAX_RECORD_BYTES).unwrap();
    let mut provider = EmbeddedDetectorProvider::default();
    let report = DetectorProviderAdapter::new(limits, AdapterProfile::Production)
        .scan(
            &mut provider,
            selection(),
            &advisory_token_ruleset(),
            scan_input(vec![
                leaked_file(b"a.txt", &token_one),
                leaked_file(b"b.txt", &token_two),
            ]),
        )
        .unwrap();
    assert_eq!(report.status, AdapterRunStatus::Unknown);
    assert_eq!(report.evidence.verdict, Verdict::Unknown);
    assert!(report.causes.output_limit);
    assert!(!report.causes.engine_unknown);
    assert_eq!(report.evidence.findings.len(), 1);
    assert_eq!(report.files.len(), 2);
    assert!(report
        .files
        .iter()
        .all(|file| file.outcome == FileScanOutcome::Matched));
}

#[test]
fn count_cap_preserves_one_tier1_finding_per_path_over_advisory() {
    let rules = mixed_ruleset();
    let advisory = engine_match(&rules, 0, 0, 3);
    let tier1 = engine_match(&rules, 1, 0, 3);
    let mut provider = ScriptProvider::new(vec![
        Step::Response(ProviderFileResponse::completed(completed_report(
            3,
            vec![advisory],
            1,
        ))),
        Step::Response(ProviderFileResponse::completed(completed_report(
            3,
            vec![tier1],
            1,
        ))),
    ]);
    let limits = DetectorAdapterLimits::new(16, 4, 1024, 2048, 1, 8, MAX_RECORD_BYTES).unwrap();
    let report = sim_adapter(limits)
        .scan(
            &mut provider,
            selection(),
            &rules,
            scan_input(vec![
                leaked_file(b"a.txt", b"abc"),
                leaked_file(b"z.txt", b"abc"),
            ]),
        )
        .unwrap();

    assert_eq!(report.status, AdapterRunStatus::Unknown);
    assert!(report.causes.output_limit);
    assert_eq!(report.evidence.findings.len(), 1);
    assert_eq!(report.evidence.findings[0].tier, FindingTier::Tier1);
    assert_eq!(report.evidence.findings[0].path, b"z.txt");
}

#[test]
fn byte_cap_preserves_one_tier1_finding_per_path_over_advisory() {
    let rules = mixed_ruleset();
    let input = scan_input(vec![
        leaked_file(b"a.txt", b"abc"),
        leaked_file(b"z.txt", b"abc"),
    ]);
    let base = ScanEvidence {
        ctx: input.scan_context.clone(),
        candidate: input.candidate.clone(),
        rule_manifest: TypedId {
            alg: HashAlg::Sha384,
            digest: rules.version().manifest_digest.to_vec(),
        },
        verdict: Verdict::Unknown,
        scanned_bytes: 0,
        skipped_bytes: 0,
        findings: Vec::new(),
    };
    let base_len = encoded_canonical_evidence_len(&base).unwrap();
    let tier1 = engine_match(&rules, 1, 0, 3);
    let tier1_finding = finding_from_match(b"z.txt", &tier1);
    let tier1_len = encoded_finding(&tier1_finding).unwrap().len();
    let byte_cap = base_len.saturating_add(tier1_len);

    let advisory = engine_match(&rules, 0, 0, 3);
    let mut provider = ScriptProvider::new(vec![
        Step::Response(ProviderFileResponse::completed(completed_report(
            3,
            vec![advisory],
            1,
        ))),
        Step::Response(ProviderFileResponse::completed(completed_report(
            3,
            vec![tier1],
            1,
        ))),
    ]);
    let limits = DetectorAdapterLimits::new(16, 4, 1024, 2048, 8, 8, byte_cap).unwrap();
    let report = sim_adapter(limits)
        .scan(&mut provider, selection(), &rules, input)
        .unwrap();

    assert_eq!(report.status, AdapterRunStatus::Unknown);
    assert!(report.causes.output_limit);
    assert_eq!(report.evidence.findings.len(), 1);
    assert_eq!(report.evidence.findings[0].tier, FindingTier::Tier1);
    assert_eq!(report.evidence.findings[0].path, b"z.txt");
    assert_eq!(report.evidence.encode().unwrap().len(), byte_cap);
}

#[test]
fn unrepresentable_tier1_paths_fail_closed_under_count_cap() {
    let rules = mixed_ruleset();
    let first = engine_match(&rules, 1, 0, 3);
    let second = engine_match(&rules, 1, 0, 3);
    let mut provider = ScriptProvider::new(vec![
        Step::Response(ProviderFileResponse::completed(completed_report(
            3,
            vec![first],
            1,
        ))),
        Step::Response(ProviderFileResponse::completed(completed_report(
            3,
            vec![second],
            1,
        ))),
    ]);
    let limits = DetectorAdapterLimits::new(16, 4, 1024, 2048, 1, 8, MAX_RECORD_BYTES).unwrap();
    let error = sim_adapter(limits)
        .scan(
            &mut provider,
            selection(),
            &rules,
            scan_input(vec![
                leaked_file(b"a.txt", b"abc"),
                leaked_file(b"z.txt", b"abc"),
            ]),
        )
        .unwrap_err();

    assert_eq!(error.kind(), AdapterErrorKind::Tier1OutputUnrepresentable);
    assert_eq!(error.class(), ErrorClass::ResourceExhausted);
}

#[test]
fn inconsistent_or_overbudget_provider_output_is_unknown() {
    let token = runtime_token();
    let input_len = token.len();
    let logical = logical_input(&token).unwrap();
    let good_report = EmbeddedDetectorProvider::default()
        .scan_file(ProviderScanRequest {
            rules: &token_ruleset(),
            input: &logical,
            file_index: 0,
            output_bounds: ProviderOutputBounds {
                max_matches: 10,
                max_unknowns: 10,
            },
        })
        .unwrap();
    let ProviderFileOutcome::Completed(mut bad_report) = good_report.outcome else {
        panic!("embedded provider must complete");
    };
    bad_report.status = EngineStatus::Clean;
    let mut provider = ScriptProvider::new(vec![Step::Response(ProviderFileResponse::completed(
        bad_report,
    ))]);
    let report = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut provider,
            selection(),
            &token_ruleset(),
            scan_input(vec![leaked_file(b"a.txt", &token)]),
        )
        .unwrap();
    assert_eq!(
        input_len,
        usize::try_from(report.accounted_input_bytes).unwrap()
    );
    assert_eq!(report.status, AdapterRunStatus::Unknown);
    assert!(report.causes.invalid_provider_output);
    assert_eq!(
        report.files[0].outcome,
        FileScanOutcome::InvalidProviderOutput
    );
    assert!(report.evidence.findings.is_empty());
}

#[test]
fn zero_window_completion_is_invalid_for_nonempty_input_but_valid_when_empty() {
    let mut provider = ScriptProvider::new(vec![Step::Response(ProviderFileResponse::completed(
        completed_report(4, Vec::new(), 0),
    ))]);
    let report = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut provider,
            selection(),
            &token_ruleset(),
            scan_input(vec![leaked_file(b"a.txt", b"abcd")]),
        )
        .unwrap();
    assert_eq!(report.status, AdapterRunStatus::Unknown);
    assert!(report.causes.invalid_provider_output);
    assert_eq!(
        report.files[0].outcome,
        FileScanOutcome::InvalidProviderOutput
    );
    assert_eq!(report.evidence.scanned_bytes, 0);

    let mut provider = ScriptProvider::new(vec![Step::Response(ProviderFileResponse::completed(
        completed_report(0, Vec::new(), 0),
    ))]);
    let report = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut provider,
            selection(),
            &token_ruleset(),
            scan_input(vec![leaked_file(b"empty.txt", b"")]),
        )
        .unwrap();
    assert_eq!(report.status, AdapterRunStatus::Clean);
    assert_eq!(report.evidence.verdict, Verdict::Clean);
    assert!(!report.causes.any());
    assert_eq!(report.provider_invocations, 1);
}

#[test]
fn invalid_input_shape_is_refused_before_invocation() {
    let limits = DetectorAdapterLimits::new(1, 1, 1024, 2048, 16, 8, MAX_RECORD_BYTES).unwrap();
    let mut provider = ScriptProvider::new(vec![]);
    let files = vec![leaked_file(b"a.txt", b"a"), leaked_file(b"b.txt", b"b")];
    let error = sim_adapter(limits)
        .scan(
            &mut provider,
            selection(),
            &token_ruleset(),
            scan_input(files),
        )
        .unwrap_err();
    assert_eq!(error.kind(), AdapterErrorKind::TooManyFiles);
    assert_eq!(provider.calls, 0);

    let error = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut provider,
            selection(),
            &token_ruleset(),
            scan_input(vec![leaked_file(b"../escape", b"a")]),
        )
        .unwrap_err();
    assert_eq!(error.kind(), AdapterErrorKind::InvalidInputPath);
    assert_eq!(error.position(), 0);
    assert_eq!(provider.calls, 0);

    let error = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut provider,
            selection(),
            &token_ruleset(),
            scan_input(vec![
                leaked_file(b"same.txt", b"a"),
                leaked_file(b"same.txt", b"b"),
            ]),
        )
        .unwrap_err();
    assert_eq!(error.kind(), AdapterErrorKind::DuplicateInputPath);
    assert_eq!(error.position(), 1);
}

#[test]
fn negative_provider_facts_are_carried_without_changing_scan_verdict() {
    let token = runtime_token();
    let logical = logical_input(&token).unwrap();
    let report = EmbeddedDetectorProvider::default()
        .scan_file(ProviderScanRequest {
            rules: &token_ruleset(),
            input: &logical,
            file_index: 0,
            output_bounds: ProviderOutputBounds {
                max_matches: 10,
                max_unknowns: 10,
            },
        })
        .unwrap();
    let mut response = report;
    response.live_verification_used = ActualUseFact::ConfirmedPresent;
    response.inline_suppression_applied = ActualUseFact::ConfirmedPresent;
    let mut provider = ScriptProvider::new(vec![Step::Response(response)]);
    let mut selected = selection();
    selected.provider_has_signing_capability = true;
    let report = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut provider,
            selected,
            &token_ruleset(),
            scan_input(vec![leaked_file(b"a.txt", &token)]),
        )
        .unwrap();
    assert_eq!(report.evidence.verdict, Verdict::HitTier1);
    assert!(report.provider_facts.provider_has_signing_capability);
    assert_eq!(
        report.provider_facts.live_verification_used,
        ActualUseFact::ConfirmedPresent
    );
    assert_eq!(
        report.provider_facts.inline_suppression_applied,
        ActualUseFact::ConfirmedPresent
    );
}

#[test]
fn report_and_error_debug_output_never_contains_input_or_rule_bytes() {
    let token = runtime_token();
    let report = embedded_scan(
        &token_ruleset(),
        vec![leaked_file(
            b"src/config.txt",
            &[b"value=".as_slice(), &token].concat(),
        )],
    );
    let rendered = format!("{report:?}");
    let token_text = std::str::from_utf8(&token).unwrap();
    assert!(!rendered.contains(token_text));
    assert!(!rendered.contains("tok_[A-Z0-9]"));

    let mut wrong = selection();
    wrong.engine_digest = [0x53; 48];
    let error = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut EmbeddedDetectorProvider::default(),
            wrong,
            &token_ruleset(),
            scan_input(vec![leaked_file(b"src/config.txt", &token)]),
        )
        .unwrap_err();
    let error_text = format!("{error}");
    assert!(!error_text.contains(token_text));
    assert!(!error_text.contains("src/config.txt"));
}

#[test]
fn manual_engine_unknown_response_is_reported_as_engine_error() {
    let len = 4usize;
    let mut provider = ScriptProvider::new(vec![Step::Response(ProviderFileResponse::completed(
        unknown_report(len),
    ))]);
    let report = sim_adapter(DetectorAdapterLimits::default())
        .scan(
            &mut provider,
            selection(),
            &token_ruleset(),
            scan_input(vec![leaked_file(b"a.txt", b"abcd")]),
        )
        .unwrap();
    assert_eq!(report.status, AdapterRunStatus::Unknown);
    assert!(report.causes.engine_unknown);
    assert!(!report.causes.provider_skipped);
    assert_eq!(report.files[0].unknowns[0].kind, EngineUnknownKind::Timeout);
    assert_eq!(report.evidence.verdict, Verdict::Unknown);
}

mod cache_tests;
