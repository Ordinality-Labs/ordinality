use pqvcs_server_governance::signed_rule_loader::AuthorizedRuleSet;
use pqvcs_server_ops::rule_manifest::RuleTier;
use std::collections::BTreeMap;

// Feature: m4-server-core, Property 11/AT-C07/AT-C09: detector engine
use aws_lc_rs::digest;
use pqvcs_server_foundation::rec_codec::put_b;
use pqvcs_server_governance::detector_engine::*;
use pqvcs_server_governance::signed_rule_loader::{RuleBytes, RuleResolution, SignedRuleLoader};
use pqvcs_server_identity::hard_authorization::PolicyScope;
use pqvcs_server_ops::rule_manifest::{RuleEntry, RuleManifest};
use pqvcs_server_ops::scan_input::logical_input;
use pqvcs_wire::policy::{Policy, Rule, Voter};

const ENGINE: [u8; 48] = [0x51; 48];
const AWS_RULE: &[u8] =
    br"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b";
const GITHUB_RULE: &[u8] = br"\bghp_[A-Za-z0-9]{36}\b";
const SLACK_RULE: &[u8] = br"\bxoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}\b";
const PRIVATE_KEY_RULE: &[u8] = br"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----";
const GITHUB_TOKEN: &[u8] = b"ghp_abcdefghijklmnopqrstuvwxyz0123456789";

fn aws_token() -> [u8; 20] {
    let mut token = [0u8; 20];
    token[..4].copy_from_slice(b"AKIA");
    for (index, byte) in token[4..].iter_mut().enumerate() {
        *byte = b'A' + index as u8;
    }
    token
}

fn private_key_marker() -> Vec<u8> {
    [b"-----BEGIN EC ".as_slice(), b"PRIVATE KEY-----".as_slice()].concat()
}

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
        engine_id: b"embedded-regex-subset-0".to_vec(),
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
    let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
    loader
        .load(RuleResolution {
            engine_digest: ENGINE,
            manifest_bytes,
            rules: artifacts,
        })
        .unwrap()
}

fn synthetic_ruleset() -> AuthorizedRuleSet<'static> {
    ruleset(
        &[
            (b"aws-access-token", RuleTier::Quarantine, AWS_RULE),
            (b"github-pat", RuleTier::Quarantine, GITHUB_RULE),
            (b"private-key-block", RuleTier::Advisory, PRIVATE_KEY_RULE),
            (b"slack-bot-token", RuleTier::Quarantine, SLACK_RULE),
        ],
        64,
    )
}

fn span_of(haystack: &[u8], needle: &[u8]) -> (usize, usize) {
    let start = haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap();
    (start, start + needle.len())
}

fn engine(window_bytes: usize, work_units: usize) -> DetectorEngine {
    DetectorEngine::new(DetectorLimits::new(window_bytes, 1024, 2048, work_units, 1024).unwrap())
}

#[test]
fn positive_synthetic_matches() {
    let aws_token = aws_token();
    let private_key_marker = private_key_marker();
    let slack_token = [
        b"xoxb-123456".as_slice(),
        b"7890123-098765".as_slice(),
        b"4321-abcdefghijklmnopqrstuvwx".as_slice(),
    ]
    .concat();
    let input_bytes = [
        b"prefix ".as_slice(),
        &aws_token[..],
        b" middle ".as_slice(),
        GITHUB_TOKEN,
        b"\n".as_slice(),
        private_key_marker.as_slice(),
        b" slack ".as_slice(),
        slack_token.as_slice(),
        b" suffix".as_slice(),
    ]
    .concat();
    let input = logical_input(&input_bytes).unwrap();
    let report = DetectorEngine::default().scan(&synthetic_ruleset(), &input);

    assert_eq!(report.status, EngineStatus::Matched);
    assert!(report.unknowns.is_empty());
    assert_eq!(report.matches.len(), 4);
    let by_rule: BTreeMap<_, _> = report
        .matches
        .iter()
        .map(|m| (m.rule_id.clone(), (m.start, m.end, m.tier)))
        .collect();
    assert_eq!(
        by_rule[b"aws-access-token".as_slice()],
        (
            span_of(&input_bytes, &aws_token).0,
            span_of(&input_bytes, &aws_token).1,
            RuleTier::Quarantine
        )
    );
    assert_eq!(
        by_rule[b"github-pat".as_slice()],
        (
            span_of(&input_bytes, GITHUB_TOKEN).0,
            span_of(&input_bytes, GITHUB_TOKEN).1,
            RuleTier::Quarantine
        )
    );
    assert_eq!(
        by_rule[b"private-key-block".as_slice()],
        (
            span_of(&input_bytes, &private_key_marker).0,
            span_of(&input_bytes, &private_key_marker).1,
            RuleTier::Advisory
        )
    );
    assert_eq!(
        by_rule[b"slack-bot-token".as_slice()],
        (
            span_of(&input_bytes, &slack_token).0,
            span_of(&input_bytes, &slack_token).1,
            RuleTier::Quarantine
        )
    );
}

#[test]
fn overlapping_windows_preserve_boundary_matches_without_duplicates() {
    let aws_token = aws_token();
    let first = 40usize;
    let second = 90usize;
    let mut bytes = vec![b' '; 140];
    bytes[first..first + aws_token.len()].copy_from_slice(&aws_token);
    bytes[second..second + aws_token.len()].copy_from_slice(&aws_token);
    let input = logical_input(&bytes).unwrap();
    let rules = ruleset(&[(b"aws-access-token", RuleTier::Quarantine, AWS_RULE)], 32);
    let report = engine(64, 1_000_000).scan(&rules, &input);

    assert_eq!(report.status, EngineStatus::Matched, "{report:?}");
    let spans: Vec<_> = report.matches.iter().map(|m| (m.start, m.end)).collect();
    assert_eq!(
        spans,
        vec![
            (first, first + aws_token.len()),
            (second, second + aws_token.len())
        ]
    );
    assert!(report.windows_planned > 1);
}

#[test]
fn unsupported_and_timeout_are_unknown_never_clean() {
    let unsupported = ruleset(&[(b"unbounded", RuleTier::Quarantine, br"abc*")], 64);
    let input = logical_input(b"abc").unwrap();
    let report = DetectorEngine::default().scan(&unsupported, &input);
    assert_eq!(report.status, EngineStatus::Unknown);
    assert!(!report.is_clean());
    assert!(report
        .unknowns
        .iter()
        .any(|u| u.kind == EngineUnknownKind::UnsupportedRule));

    let valid = ruleset(&[(b"literal", RuleTier::Quarantine, br"abc")], 32);
    let input = logical_input(b"abcabcabc").unwrap();
    let report = engine(64, 1).scan(&valid, &input);
    assert_eq!(report.status, EngineStatus::Unknown);
    assert!(!report.is_clean());
    assert!(report
        .unknowns
        .iter()
        .any(|u| u.kind == EngineUnknownKind::Timeout));
}

#[test]
fn rule_span_beyond_overlap_is_unknown_not_clean() {
    let rules = ruleset(&[(b"too-long", RuleTier::Quarantine, br"A{5}")], 4);
    let input = logical_input(b"AAAAA").unwrap();
    let report = DetectorEngine::default().scan(&rules, &input);
    assert_eq!(report.status, EngineStatus::Unknown);
    assert!(!report.is_clean());
    assert_eq!(
        report.unknowns,
        vec![EngineUnknown {
            kind: EngineUnknownKind::SpanExceedsOverlap,
            rule_index: Some(0),
            position: 5,
        }]
    );
}

fn oracle_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn oracle_boundary(input: &[u8], position: usize) -> bool {
    let before = position > 0 && oracle_word(input[position - 1]);
    let after = position < input.len() && oracle_word(input[position]);
    before != after
}

fn oracle_base32(byte: u8) -> bool {
    byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte)
}

fn oracle_aws(input: &[u8]) -> Vec<(usize, usize)> {
    const PREFIXES: &[&[u8]] = &[
        b"AKIA", b"AGPA", b"AIDA", b"AROA", b"AIPA", b"ANPA", b"ANVA", b"ASIA", b"ABIA", b"ACCA",
    ];
    let mut out = Vec::new();
    for start in 0..input.len() {
        let end = start.saturating_add(20);
        if end > input.len() {
            continue;
        }
        let standard = PREFIXES
            .iter()
            .any(|prefix| input[start..].starts_with(prefix));
        let a3t = input[start..].starts_with(b"A3T")
            && input
                .get(start + 3)
                .is_some_and(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        if !(standard || a3t) {
            continue;
        }
        if !input[start + 4..end].iter().copied().all(oracle_base32) {
            continue;
        }
        if oracle_boundary(input, start) && oracle_boundary(input, end) {
            out.push((start, end));
        }
    }
    out
}

fn engine_aws_spans(input: &[u8]) -> Vec<(usize, usize)> {
    let rules = ruleset(&[(b"aws-access-token", RuleTier::Quarantine, AWS_RULE)], 64);
    let logical = logical_input(input).unwrap();
    let report = DetectorEngine::default().scan(&rules, &logical);
    assert_ne!(
        report.status,
        EngineStatus::Unknown,
        "scan failed: {report:?}"
    );
    assert_eq!(report.unknowns, Vec::new());
    report.matches.iter().map(|m| (m.start, m.end)).collect()
}

#[test]
fn negative_matcher_mutations_match_independent_oracle() {
    let base = b"header AKIA0000000000000000 trailer";
    assert_eq!(engine_aws_spans(base), oracle_aws(base));
    assert_eq!(engine_aws_spans(base), Vec::new());
    for index in 0..base.len() {
        for replacement in b"018Za_ ".iter().copied() {
            if base[index] == replacement {
                continue;
            }
            let mut mutated = base.to_vec();
            mutated[index] = replacement;
            assert_eq!(
                engine_aws_spans(&mutated),
                oracle_aws(&mutated),
                "index {index}, replacement {replacement:#x}, input {mutated:?}"
            );
        }
    }
}

#[test]
fn report_debug_output_never_contains_input_or_rule_bytes() {
    let aws_token = aws_token();
    let input_bytes = [b"value=".as_slice(), &aws_token[..]].concat();
    let input = logical_input(&input_bytes).unwrap();
    let report = DetectorEngine::default().scan(&synthetic_ruleset(), &input);
    let rendered = format!("{report:?}");
    assert!(!rendered.contains(std::str::from_utf8(&aws_token).unwrap()));
    assert!(!rendered.contains("A3T[A-Z0-9]"));
    assert!(!rendered.contains("PRIVATE KEY-----"));
}
