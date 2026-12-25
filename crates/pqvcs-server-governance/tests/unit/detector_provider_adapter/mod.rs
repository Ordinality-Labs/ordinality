use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::rec_codec::{Ctx, TypedId, MAX_RECORD_BYTES};
use pqvcs_server_foundation::seams::{AdapterProfile, SeamAdapter};
use pqvcs_server_governance::detector_engine::{
    EngineMatch, EngineReport, EngineStatus, EngineUnknown, EngineUnknownKind,
};
use pqvcs_server_governance::signed_rule_loader::AuthorizedRuleSet;
use pqvcs_server_identity::hard_authorization::PolicyScope;
use pqvcs_server_ops::rule_manifest::RuleTier;
use pqvcs_server_ops::scan_evidence::{FindingTier, ScanEvidence, Verdict};

// Feature: m4-server-core, Property 11/AT-C07/AT-C09: detector provider adapter
use aws_lc_rs::digest;
use pqvcs_server_foundation::rec_codec::{put_b, HashAlg};
use pqvcs_server_foundation::seams::AdapterKind;
use pqvcs_server_governance::detector_provider_adapter::{
    encoded_canonical_evidence_len, encoded_finding, finding_from_match, ActualUseFact,
    AdapterErrorKind, AdapterFileInput, AdapterRunReport, AdapterRunStatus, AdapterScanInput,
    DetectorAdapterLimits, DetectorProvider, DetectorProviderAdapter, EmbeddedDetectorProvider,
    FileScanOutcome, InputSkipReason, ProviderFileOutcome, ProviderFileResponse,
    ProviderOutputBounds, ProviderRunError, ProviderRunFailure, ProviderScanRequest,
    ProviderSelection, ProviderSkipReason,
};
use pqvcs_server_governance::signed_rule_loader::{RuleBytes, RuleResolution, SignedRuleLoader};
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

mod cache_tests;
mod part_1;
