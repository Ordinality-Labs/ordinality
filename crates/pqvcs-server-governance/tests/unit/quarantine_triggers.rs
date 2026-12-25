use pqvcs_server_foundation::rec_codec::{Ctx, TypedId};
use pqvcs_server_governance::detector_provider_adapter::ActualUseFact;
use pqvcs_server_identity::hard_authorization::{HoldTrigger, PolicyDecision};
use pqvcs_server_ops::rule_manifest::{RuleManifest, RuleTier};
use pqvcs_server_ops::scan_evidence::{FindingTier, ScanEvidence, Verdict};
use pqvcs_server_ops::scan_input::MAX_LOGICAL_BYTES;

use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_governance::quarantine_triggers::{
    evaluate_quarantine_triggers, DetectorEvidence, InlineBypassKind, QuarantineError,
    QuarantineInput, QuarantineReport, ScanStatus, TriggerErrorKind,
};
use pqvcs_server_identity::governance_test_fixtures as auth;
use pqvcs_server_identity::hard_authorization::{
    AssuranceLevel, DeltaChange, HoldRequirement, TreeDeltaEntry, TreeObjectKind,
};
use pqvcs_server_ops::rule_manifest::RuleEntry;
use pqvcs_server_ops::scan_evidence::Finding;
use pqvcs_wire::policy::Rule;

// Feature: m4-server-core, Property AT-C03/AT-C09: quarantine triggers and no bypass

const PROPOSER: u8 = 0xac;
const ENGINE: [u8; 48] = [0x41; 48];
const MANIFEST_DIGEST: [u8; 48] = [0x52; 48];

fn typed(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn scan_ctx() -> Ctx {
    Ctx {
        domain: [0xd0; 16],
        journal: [0x10; 16],
        repo: Some([0x20; 16]),
        target_log: [0x20; 16],
        policy_epoch: 3,
    }
}

fn detector() -> Rule {
    Rule::Detector {
        engine: ENGINE,
        rule_set: MANIFEST_DIGEST,
    }
}

fn manifest() -> RuleManifest {
    RuleManifest {
        engine_id: b"engine-1".to_vec(),
        engine_digest: ENGINE,
        overlap_bytes: 4_096,
        rules: vec![
            RuleEntry {
                rule_id: b"rule-a".to_vec(),
                tier: RuleTier::Quarantine,
                rule_digest: [0x61; 48],
            },
            RuleEntry {
                rule_id: b"rule-b".to_vec(),
                tier: RuleTier::Advisory,
                rule_digest: [0x62; 48],
            },
        ],
    }
}

fn finding(tier: FindingTier, path: &[u8]) -> Finding {
    let rule_id = if tier == FindingTier::Tier1 {
        b"rule-a".to_vec()
    } else {
        b"rule-b".to_vec()
    };
    Finding {
        rule_id,
        tier,
        path: path.to_vec(),
        start_offset: 10,
        end_offset: 20,
    }
}

fn scan(verdict: Verdict, findings: Vec<Finding>, scanned: u64, skipped: u64) -> ScanEvidence {
    ScanEvidence {
        ctx: scan_ctx(),
        candidate: typed(9),
        rule_manifest: TypedId {
            alg: HashAlg::Sha384,
            digest: MANIFEST_DIGEST.to_vec(),
        },
        verdict,
        scanned_bytes: scanned,
        skipped_bytes: skipped,
        findings,
    }
}

fn evidence<'a>(scan: &'a ScanEvidence, manifest: &'a RuleManifest) -> DetectorEvidence<'a> {
    DetectorEvidence {
        scan,
        manifest,
        manifest_digest: MANIFEST_DIGEST,
        capability_enabled: true,
        calibrated: true,
        provider_has_signing_capability: false,
        live_verification_used: ActualUseFact::ConfirmedAbsent,
        inline_suppression_applied: ActualUseFact::ConfirmedAbsent,
        bounded_input_validated: true,
        expected_logical_bytes: 100,
    }
}

fn policy(rules: Vec<Rule>) -> pqvcs_wire::policy::Policy {
    auth::policy_with_rules(3, rules)
}

fn base_rules() -> Vec<Rule> {
    vec![auth::grant(PROPOSER, b"**", 1), auth::merge(b"**", 1)]
}

fn evaluate<'a>(
    policy: &'a pqvcs_wire::policy::Policy,
    delta: &'a pqvcs_server_identity::hard_authorization::TreeDelta,
    evidence_items: &'a [DetectorEvidence<'a>],
) -> Result<QuarantineReport, QuarantineError> {
    let prestate = auth::prestate();
    let input = QuarantineInput {
        land: auth::land_input(&prestate, policy, delta),
        candidate: typed(9),
        scan_context: scan_ctx(),
        inline_items: &[],
        detector_evidence: evidence_items,
    };
    evaluate_quarantine_triggers(input)
}

fn good_delta() -> pqvcs_server_identity::hard_authorization::TreeDelta {
    auth::delta(vec![auth::entry(b"src/lib.rs")])
}

fn ev<'a>(scan: &'a ScanEvidence, manifest: &'a RuleManifest) -> DetectorEvidence<'a> {
    evidence(scan, manifest)
}

fn trigger_error(result: Result<QuarantineReport, QuarantineError>) -> (TriggerErrorKind, usize) {
    match result {
        Err(QuarantineError::Trigger(error)) => (error.kind(), error.position()),
        other => panic!("expected trigger error, got {other:?}"),
    }
}

#[test]
fn positive_clean_scan_and_no_trigger_allows() {
    let manifest = manifest();
    let scan = scan(Verdict::Clean, Vec::new(), 100, 0);
    let evidence_items = [ev(&scan, &manifest)];
    let mut rules = base_rules();
    rules.push(detector());
    let policy = policy(rules);
    let delta = good_delta();
    let report = evaluate(&policy, &delta, &evidence_items).expect("clean scan passes");
    assert_eq!(report.scan.status, ScanStatus::Clean);
    assert!(!report.scan.missing_evidence);
    assert!(matches!(report.decision, PolicyDecision::Allowed { .. }));
}

#[test]
fn positive_advisory_scan_is_not_quarantine() {
    let manifest = manifest();
    let scan = scan(
        Verdict::HitTier2Only,
        vec![finding(FindingTier::Tier2, b"src/lib.rs")],
        100,
        0,
    );
    let evidence_items = [ev(&scan, &manifest)];
    let mut rules = base_rules();
    rules.push(detector());
    let policy = policy(rules);
    let delta = good_delta();
    let report = evaluate(&policy, &delta, &evidence_items).expect("advisory evidence");
    assert_eq!(report.scan.status, ScanStatus::AdvisoryOnly);
    assert_eq!(report.scan.detectors[0].advisory_findings, 1);
    assert!(matches!(report.decision, PolicyDecision::Allowed { .. }));
}

#[test]
fn positive_mass_delete_protected_ci_and_rewrite_triggers_hold() {
    for (trigger, paths, mutate) in [
        (1u64, vec![b"src/a".as_slice(), b"src/b".as_slice()], 0u8),
        (2, vec![b"src/lib.rs".as_slice()], 1),
        (3, vec![b"src/lib.rs".as_slice()], 1),
        (4, vec![b"src/lib.rs".as_slice()], 2),
    ] {
        let parameter = if trigger == 1 { 2 } else { 0 };
        let mut rules = base_rules();
        rules.push(auth::hold(trigger, b"src/**", parameter));
        let policy = policy(rules);
        let entries: Vec<TreeDeltaEntry> = if trigger == 1 {
            paths.iter().map(|path| auth::delete_entry(path)).collect()
        } else {
            let mut entry = auth::entry(paths[0]);
            entry.rewrite = mutate == 2;
            vec![entry]
        };
        let delta = auth::delta(entries);
        let report = evaluate(&policy, &delta, &[]).expect("trigger evaluates");
        let PolicyDecision::Held {
            reason,
            requirements,
            ..
        } = report.decision
        else {
            panic!("expected hold for trigger {trigger}");
        };
        assert_eq!(reason, HoldTrigger::from_u64(trigger).unwrap());
        assert_eq!(requirements.len(), 1);
    }
}

#[test]
fn positive_tier1_hit_is_held_by_secret_rule() {
    let manifest = manifest();
    let scan = scan(
        Verdict::HitTier1,
        vec![finding(FindingTier::Tier1, b"src/lib.rs")],
        100,
        0,
    );
    let evidence_items = [ev(&scan, &manifest)];
    let mut rules = base_rules();
    rules.push(auth::hold(5, b"src/**", 0));
    rules.push(detector());
    let policy = policy(rules);
    let delta = good_delta();
    let report = evaluate(&policy, &delta, &evidence_items).expect("secret is held");
    assert_eq!(report.scan.status, ScanStatus::Tier1Secret);
    let PolicyDecision::Held { requirements, .. } = report.decision else {
        panic!("expected secret hold");
    };
    assert!(requirements.iter().any(|requirement: &HoldRequirement| {
        requirement.trigger == HoldTrigger::Secret
            && requirement.matched_paths == vec![b"src/lib.rs".to_vec()]
    }));
}

#[test]
fn conjunctive_detector_bindings_each_require_matching_evidence() {
    const ENGINE2: [u8; 48] = [0x42; 48];
    const MANIFEST2_DIGEST: [u8; 48] = [0x53; 48];
    let manifest1 = manifest();
    let mut manifest2 = manifest();
    manifest2.engine_digest = ENGINE2;
    let scan1 = scan(Verdict::Clean, Vec::new(), 100, 0);
    let mut scan2 = scan(Verdict::Clean, Vec::new(), 100, 0);
    scan2.rule_manifest.digest = MANIFEST2_DIGEST.to_vec();
    let mut item2 = ev(&scan2, &manifest2);
    item2.manifest_digest = MANIFEST2_DIGEST;
    let evidence_items = [ev(&scan1, &manifest1), item2];
    let mut rules = base_rules();
    rules.push(detector());
    rules.push(Rule::Detector {
        engine: ENGINE2,
        rule_set: MANIFEST2_DIGEST,
    });
    let policy = policy(rules);
    let delta = good_delta();
    let report = evaluate(&policy, &delta, &evidence_items).expect("both detectors pass");
    assert_eq!(report.scan.status, ScanStatus::Clean);
    assert_eq!(report.scan.detectors.len(), 2);
    assert!(matches!(report.decision, PolicyDecision::Allowed { .. }));

    let missing_one = [ev(&scan1, &manifest1)];
    assert_eq!(
        trigger_error(evaluate(&policy, &delta, &missing_one)),
        (TriggerErrorKind::MissingRequiredEvidence, 0)
    );
}

#[test]
fn scan_context_must_match_the_signed_land_policy_scope() {
    let policy = policy(base_rules());
    let delta = good_delta();
    let prestate = auth::prestate();
    let mut context = scan_ctx();
    context.policy_epoch = 4;
    let input = QuarantineInput {
        land: auth::land_input(&prestate, &policy, &delta),
        candidate: typed(9),
        scan_context: context,
        inline_items: &[],
        detector_evidence: &[],
    };
    assert_eq!(
        trigger_error(evaluate_quarantine_triggers(input)),
        (TriggerErrorKind::ScanScopeMismatch, 0)
    );
}

#[test]
fn multiple_detectors_cannot_claim_different_logical_input_sizes() {
    const ENGINE2: [u8; 48] = [0x42; 48];
    const MANIFEST2_DIGEST: [u8; 48] = [0x53; 48];
    let manifest1 = manifest();
    let mut manifest2 = manifest();
    manifest2.engine_digest = ENGINE2;
    let scan1 = scan(Verdict::Clean, Vec::new(), 100, 0);
    let mut scan2 = scan(Verdict::Clean, Vec::new(), 99, 0);
    scan2.rule_manifest.digest = MANIFEST2_DIGEST.to_vec();
    let mut item2 = ev(&scan2, &manifest2);
    item2.manifest_digest = MANIFEST2_DIGEST;
    item2.expected_logical_bytes = 99;
    let evidence_items = [ev(&scan1, &manifest1), item2];
    let mut rules = base_rules();
    rules.push(detector());
    rules.push(Rule::Detector {
        engine: ENGINE2,
        rule_set: MANIFEST2_DIGEST,
    });
    let policy = policy(rules);
    let delta = good_delta();
    assert_eq!(
        trigger_error(evaluate(&policy, &delta, &evidence_items)),
        (TriggerErrorKind::ScanScopeMismatch, 1)
    );
}

#[test]
fn empty_rule_manifest_is_never_vacuously_clean() {
    let mut empty = manifest();
    empty.rules.clear();
    let scan = scan(Verdict::Clean, Vec::new(), 100, 0);
    let evidence_items = [ev(&scan, &empty)];
    let mut rules = base_rules();
    rules.push(detector());
    let policy = policy(rules);
    let delta = good_delta();
    assert_eq!(
        trigger_error(evaluate(&policy, &delta, &evidence_items)),
        (TriggerErrorKind::InvalidScanEvidence, 0)
    );
}

#[test]
fn every_candidate_inline_bypass_item_is_refused_before_evaluation() {
    let policy = policy(base_rules());
    let delta = good_delta();
    let prestate = auth::prestate();
    for (index, kind) in [
        InlineBypassKind::PolicyReceipt,
        InlineBypassKind::HoldSubject,
        InlineBypassKind::HoldApproval,
        InlineBypassKind::ScanEvidence,
        InlineBypassKind::ScanCleanClaim,
        InlineBypassKind::ScannerControl,
    ]
    .into_iter()
    .enumerate()
    {
        let mut items = vec![InlineBypassKind::ScanCleanClaim];
        items[0] = kind;
        let input = QuarantineInput {
            land: auth::land_input(&prestate, &policy, &delta),
            candidate: typed(9),
            scan_context: scan_ctx(),
            inline_items: &items,
            detector_evidence: &[],
        };
        let result = evaluate_quarantine_triggers(input);
        assert_eq!(
            trigger_error(result),
            (TriggerErrorKind::InlineBypass, 0),
            "kind {kind:?} fixture index {index}"
        );
    }
}

#[test]
fn missing_detector_evidence_opens_missing_evidence_hold_when_policy_has_one() {
    let mut rules = base_rules();
    rules.push(auth::hold(6, b"src/**", 0));
    rules.push(detector());
    let policy = policy(rules);
    let delta = good_delta();
    let report = evaluate(&policy, &delta, &[]).expect("missing evidence holds");
    assert_eq!(report.scan.status, ScanStatus::MissingEvidence);
    assert!(report.scan.missing_evidence);
    let PolicyDecision::Held { requirements, .. } = report.decision else {
        panic!("expected missing-evidence hold");
    };
    assert!(requirements
        .iter()
        .any(|r| r.trigger == HoldTrigger::MissingEvidence));
}

#[test]
fn missing_detector_evidence_is_refused_without_a_missing_evidence_hold() {
    let mut rules = base_rules();
    rules.push(detector());
    let policy = policy(rules);
    let delta = good_delta();
    assert_eq!(
        trigger_error(evaluate(&policy, &delta, &[])),
        (TriggerErrorKind::MissingRequiredEvidence, 0)
    );
}

#[test]
fn missing_evidence_hold_must_cover_every_actual_touched_path() {
    let mut rules = base_rules();
    rules.push(auth::hold(6, b"docs/**", 0));
    rules.push(detector());
    let policy = policy(rules);
    let delta = auth::delta(vec![
        auth::entry(b"src/lib.rs"),
        auth::entry(b"docs/readme.md"),
    ]);
    assert_eq!(
        trigger_error(evaluate(&policy, &delta, &[])),
        (TriggerErrorKind::MissingRequiredEvidence, 0)
    );
}

#[test]
fn missing_evidence_covering_both_rename_endpoints_can_hold() {
    let mut rules = base_rules();
    rules.push(auth::hold(6, b"**", 0));
    rules.push(detector());
    let policy = policy(rules);
    let mut rename = auth::entry(b"src/new.rs");
    rename.change = DeltaChange::Rename;
    rename.rename_source = Some(b"docs/old.rs".to_vec());
    let delta = auth::delta(vec![rename]);
    let report = evaluate(&policy, &delta, &[]).expect("both endpoints covered");
    assert!(report.scan.missing_evidence);
    assert!(matches!(report.decision, PolicyDecision::Held { .. }));
}

#[test]
fn preexisting_missing_evidence_fact_is_held_or_refused_without_scan_policy() {
    let mut missing_entry = auth::entry(b"src/lib.rs");
    missing_entry.required_evidence_missing = true;
    let delta = auth::delta(vec![missing_entry]);

    let mut held_rules = base_rules();
    held_rules.push(auth::hold(6, b"src/**", 0));
    let held_policy = policy(held_rules);
    let report = evaluate(&held_policy, &delta, &[]).expect("preexisting fact holds");
    assert!(matches!(report.decision, PolicyDecision::Held { .. }));

    let unheld_policy = policy(base_rules());
    assert_eq!(
        trigger_error(evaluate(&unheld_policy, &delta, &[])),
        (TriggerErrorKind::MissingRequiredEvidence, 0)
    );
}

#[test]
fn preexisting_tier1_fact_is_held_or_refused_without_scan_policy() {
    let mut secret_entry = auth::entry(b"src/lib.rs");
    secret_entry.tier_a_secret = true;
    let delta = auth::delta(vec![secret_entry]);

    let mut held_rules = base_rules();
    held_rules.push(auth::hold(5, b"src/**", 0));
    let held_policy = policy(held_rules);
    let report = evaluate(&held_policy, &delta, &[]).expect("preexisting secret holds");
    assert!(matches!(report.decision, PolicyDecision::Held { .. }));

    let unheld_policy = policy(base_rules());
    assert_eq!(
        trigger_error(evaluate(&unheld_policy, &delta, &[])),
        (TriggerErrorKind::SecretNotHeld, 0)
    );
}

#[test]
fn unknown_incomplete_uncalibrated_or_disabled_scan_is_missing_evidence() {
    for mutate in 0..8 {
        let mut manifest = manifest();
        let mut scan = scan(Verdict::Clean, Vec::new(), 100, 0);
        let mut calibrated = true;
        let mut capability_enabled = true;
        let mut bounded_input_validated = true;
        let mut item_expected_logical_bytes = 100;
        match mutate {
            0 => scan.verdict = Verdict::Unknown,
            1 => {
                scan.verdict = Verdict::HitTier2Only;
                scan.findings = vec![finding(FindingTier::Tier2, b"src/lib.rs")];
                scan.skipped_bytes = 1;
            }
            2 => scan.scanned_bytes = 99,
            3 => calibrated = false,
            4 => capability_enabled = false,
            5 => manifest.overlap_bytes = 0,
            6 => bounded_input_validated = false,
            _ => {
                let oversized = u64::try_from(MAX_LOGICAL_BYTES)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1);
                item_expected_logical_bytes = oversized;
                scan.scanned_bytes = oversized;
            }
        }
        let mut item = evidence(&scan, &manifest);
        item.calibrated = calibrated;
        item.capability_enabled = capability_enabled;
        item.bounded_input_validated = bounded_input_validated;
        item.expected_logical_bytes = item_expected_logical_bytes;
        let evidence_items = [item];
        let mut rules = base_rules();
        rules.push(auth::hold(6, b"src/**", 0));
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        let report = evaluate(&policy, &delta, &evidence_items).expect("incomplete evidence holds");
        assert!(report.scan.missing_evidence, "mutate {mutate}");
        assert!(matches!(report.decision, PolicyDecision::Held { .. }));
    }
}

#[test]
fn wrong_candidate_context_manifest_or_surplus_evidence_is_scope_mismatch() {
    for mutate in 0..4 {
        let manifest = manifest();
        let mut scan = scan(Verdict::Clean, Vec::new(), 100, 0);
        let mut manifest_digest = MANIFEST_DIGEST;
        match mutate {
            0 => scan.candidate = typed(8),
            1 => scan.ctx.policy_epoch = 4,
            2 => scan.rule_manifest.digest = vec![0x99; 48],
            _ => manifest_digest = [0x99; 48],
        }
        let mut item = evidence(&scan, &manifest);
        item.manifest_digest = manifest_digest;
        let evidence_items = [item];
        let mut rules = base_rules();
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        assert_eq!(
            trigger_error(evaluate(&policy, &delta, &evidence_items)),
            (TriggerErrorKind::ScanScopeMismatch, 0),
            "mutate {mutate}"
        );
    }
}

#[test]
fn signing_live_verification_or_applied_inline_suppression_never_passes() {
    for (mutate, kind) in [
        (0u8, TriggerErrorKind::DetectorProviderHadSigningCapability),
        (1, TriggerErrorKind::LiveVerificationUsed),
        (2, TriggerErrorKind::InlineSuppressionApplied),
    ] {
        let manifest = manifest();
        let scan = scan(Verdict::Clean, Vec::new(), 100, 0);
        let mut item = evidence(&scan, &manifest);
        match mutate {
            0 => item.provider_has_signing_capability = true,
            1 => item.live_verification_used = ActualUseFact::ConfirmedPresent,
            _ => item.inline_suppression_applied = ActualUseFact::ConfirmedPresent,
        }
        let evidence_items = [item];
        let mut rules = base_rules();
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        assert_eq!(
            trigger_error(evaluate(&policy, &delta, &evidence_items)),
            (kind, 0)
        );
    }
}

#[test]
fn unestablished_actual_use_facts_are_invalid_not_missing_evidence() {
    for (mutate, kind) in [
        (0u8, TriggerErrorKind::LiveVerificationNotEstablished),
        (1, TriggerErrorKind::InlineSuppressionNotEstablished),
    ] {
        let manifest = manifest();
        let scan = scan(Verdict::Unknown, Vec::new(), 0, 100);
        let mut item = evidence(&scan, &manifest);
        if mutate == 0 {
            item.live_verification_used = ActualUseFact::Unestablished;
        } else {
            item.inline_suppression_applied = ActualUseFact::Unestablished;
        }
        let evidence_items = [item];
        let mut rules = base_rules();
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        assert_eq!(
            trigger_error(evaluate(&policy, &delta, &evidence_items)),
            (kind, 0)
        );
    }
}

#[test]
fn tier1_hit_without_covering_secret_hold_is_refused() {
    let manifest = manifest();
    let scan = scan(
        Verdict::HitTier1,
        vec![finding(FindingTier::Tier1, b"src/lib.rs")],
        100,
        0,
    );
    let evidence_items = [ev(&scan, &manifest)];
    let mut rules = base_rules();
    rules.push(detector());
    let policy = policy(rules);
    let delta = good_delta();
    assert_eq!(
        trigger_error(evaluate(&policy, &delta, &evidence_items)),
        (TriggerErrorKind::SecretNotHeld, 0)
    );
}

#[test]
fn duplicate_evidence_for_one_detector_is_refused() {
    let manifest = manifest();
    let scan = scan(Verdict::Clean, Vec::new(), 100, 0);
    let evidence_items = [ev(&scan, &manifest), ev(&scan, &manifest)];
    let mut rules = base_rules();
    rules.push(detector());
    let policy = policy(rules);
    let delta = good_delta();
    assert_eq!(
        trigger_error(evaluate(&policy, &delta, &evidence_items)),
        (TriggerErrorKind::DuplicateDetectorEvidence, 1)
    );
}

#[test]
fn finding_rule_path_and_span_are_validated_against_manifest_and_actual_delta() {
    for (mutate, kind) in [
        (0u8, TriggerErrorKind::InvalidScanEvidence),
        (1, TriggerErrorKind::InvalidScanEvidence),
        (2, TriggerErrorKind::ScanScopeMismatch),
        (3, TriggerErrorKind::InvalidScanEvidence),
    ] {
        let manifest = manifest();
        let mut hit = finding(FindingTier::Tier1, b"src/lib.rs");
        match mutate {
            0 => hit.rule_id = b"unknown-rule".to_vec(),
            1 => hit.tier = FindingTier::Tier2,
            2 => hit.path = b"src/other.rs".to_vec(),
            _ => hit.end_offset = 10 + 4_097,
        }
        let verdict = if hit.tier == FindingTier::Tier1 {
            Verdict::HitTier1
        } else {
            Verdict::HitTier2Only
        };
        let scan = scan(verdict, vec![hit], 100, 0);
        let evidence_items = [ev(&scan, &manifest)];
        let mut rules = base_rules();
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        assert_eq!(
            trigger_error(evaluate(&policy, &delta, &evidence_items)),
            (kind, 0),
            "mutate {mutate}"
        );
    }
}

#[test]
fn noncanonical_scan_or_manifest_is_not_trusted() {
    let manifest = manifest();
    let mut scan = scan(Verdict::Clean, Vec::new(), 100, 0);
    scan.skipped_bytes = 1;
    let evidence_items = [ev(&scan, &manifest)];
    let mut rules = base_rules();
    rules.push(detector());
    let policy = policy(rules);
    let delta = good_delta();
    assert_eq!(
        trigger_error(evaluate(&policy, &delta, &evidence_items)),
        (TriggerErrorKind::InvalidScanEvidence, 0)
    );
}

#[test]
fn protected_ci_rename_endpoint_and_gitlink_facts_still_reach_hard_authorization() {
    let mut rules = base_rules();
    rules.push(auth::hold(3, b".github/**", 0));
    let policy = policy(rules);
    let mut rename = auth::entry(b"src/workflow.yml");
    rename.change = DeltaChange::Rename;
    rename.rename_source = Some(b".github/workflows/ci.yml".to_vec());
    rename.before_kind = TreeObjectKind::Symlink;
    rename.after_kind = TreeObjectKind::Symlink;
    let delta = auth::delta(vec![rename]);
    let report = evaluate(&policy, &delta, &[]).expect("rename endpoints evaluated");
    let PolicyDecision::Held { requirements, .. } = report.decision else {
        panic!("expected CI-path hold");
    };
    assert_eq!(requirements[0].trigger, HoldTrigger::CiPath);
    assert!(requirements[0]
        .matched_paths
        .contains(&b".github/workflows/ci.yml".to_vec()));
}

#[test]
fn strongest_assurance_and_earliest_ttl_survive_scan_fact_derivation() {
    let manifest = manifest();
    let scan = scan(
        Verdict::HitTier1,
        vec![finding(FindingTier::Tier1, b"src/lib.rs")],
        100,
        1,
    );
    let evidence_items = [ev(&scan, &manifest)];
    let mut secret = auth::hold(5, b"src/**", 0);
    let Rule::Hold {
        assurance: secret_assurance,
        ttl_ms: secret_ttl,
        ..
    } = &mut secret
    else {
        panic!("hold")
    };
    *secret_assurance = 2;
    *secret_ttl = 900;
    let mut missing = auth::hold(6, b"src/**", 0);
    let Rule::Hold { ttl_ms, .. } = &mut missing else {
        panic!("hold")
    };
    *ttl_ms = 400;
    let mut rules = base_rules();
    rules.push(secret);
    rules.push(missing);
    rules.push(detector());
    let policy = policy(rules);
    let delta = good_delta();
    let report = evaluate(&policy, &delta, &evidence_items).expect("conjunctive holds");
    let PolicyDecision::Held {
        requirements,
        assurance,
        ttl_ms,
        reason,
        ..
    } = report.decision
    else {
        panic!("expected conjunctive holds");
    };
    assert_eq!(requirements.len(), 2);
    assert_eq!(assurance, AssuranceLevel::IndependentAccount);
    assert_eq!(ttl_ms, 400);
    assert_eq!(reason, HoldTrigger::Secret);
    assert!(report.scan.missing_evidence);
}
