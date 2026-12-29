use pqvcs_server_governance::signed_rule_loader::AuthorizedRuleSet;
use pqvcs_server_ops::rule_manifest::RuleTier;
use std::collections::BTreeMap;

// Feature: m4-server-core, Property 11/AT-C07/AT-C09: detector engine
use pqvcs_server_foundation::rec_codec::put_b;
use pqvcs_server_governance::detector_engine::{
    DetectorEngine, DetectorLimits, EngineStatus, EngineUnknown, EngineUnknownKind,
};
use pqvcs_server_governance::signed_rule_loader::{RuleBytes, RuleResolution, SignedRuleLoader};
use pqvcs_server_identity::hard_authorization::PolicyScope;
use pqvcs_server_ops::rule_manifest::{RuleEntry, RuleManifest};
use pqvcs_server_ops::scan_input::logical_input;
use pqvcs_wire::policy::{Policy, Rule, Voter};
use pqvcs_wire::sha384;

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

#[test]
fn scan_compiled_matches_scan_across_all_outcomes() {
    let aws_token = aws_token();

    // 1. Clean input
    let clean_rules = synthetic_ruleset();
    let clean_input = logical_input(b"ordinary clean source text").unwrap();
    let default_engine = DetectorEngine::default();
    let compiled_clean = default_engine.compile_rules(&clean_rules);
    assert_eq!(
        default_engine.scan_compiled(&compiled_clean, &clean_input),
        default_engine.scan(&clean_rules, &clean_input)
    );
    assert_eq!(
        default_engine
            .scan_compiled(&compiled_clean, &clean_input)
            .status,
        EngineStatus::Clean
    );

    // 2. Matched input across overlapping windows
    let mut multi_match_bytes = vec![b' '; 140];
    multi_match_bytes[40..40 + aws_token.len()].copy_from_slice(&aws_token);
    multi_match_bytes[90..90 + aws_token.len()].copy_from_slice(&aws_token);
    let multi_match_input = logical_input(&multi_match_bytes).unwrap();
    let overlap_rules = ruleset(&[(b"aws-access-token", RuleTier::Quarantine, AWS_RULE)], 32);
    let windowed_engine = engine(64, 1_000_000);
    let compiled_overlap = windowed_engine.compile_rules(&overlap_rules);
    assert_eq!(
        windowed_engine.scan_compiled(&compiled_overlap, &multi_match_input),
        windowed_engine.scan(&overlap_rules, &multi_match_input)
    );

    // 3. Mixed malformed (invalid UTF-8 + bad syntax), unsupported (* + oversized),
    //    span-exceeding, and valid rules in canonical order
    let mixed_rules = ruleset(
        &[
            (b"01-invalid-utf8", RuleTier::Quarantine, &[0xff, 0xfe]),
            (b"02-invalid-syntax", RuleTier::Quarantine, br"(unclosed"),
            (b"03-unsupported-star", RuleTier::Quarantine, br"abc*"),
            (
                b"04-oversized-pattern",
                RuleTier::Quarantine,
                br"ABCDEFGHIJKLMNOP",
            ),
            (b"05-span-exceeds", RuleTier::Quarantine, br"Z{9}"),
            (b"06-valid-literal", RuleTier::Advisory, br"MATCHME"),
        ],
        8,
    );
    let small_rule_engine =
        DetectorEngine::new(DetectorLimits::new(64, 12, 2048, 1_000_000, 1024).unwrap());
    let mixed_input = logical_input(b"prefix MATCHME suffix").unwrap();
    let compiled_mixed = small_rule_engine.compile_rules(&mixed_rules);
    let direct_mixed = small_rule_engine.scan(&mixed_rules, &mixed_input);
    let precompiled_mixed = small_rule_engine.scan_compiled(&compiled_mixed, &mixed_input);
    assert_eq!(precompiled_mixed, direct_mixed);
    assert_eq!(precompiled_mixed.status, EngineStatus::Unknown);
    assert_eq!(precompiled_mixed.matches.len(), 1);
    assert_eq!(
        precompiled_mixed
            .unknowns
            .iter()
            .map(|u| (u.kind, u.rule_index))
            .collect::<Vec<_>>(),
        vec![
            (EngineUnknownKind::InvalidRule, Some(0)),
            (EngineUnknownKind::InvalidRule, Some(1)),
            (EngineUnknownKind::UnsupportedRule, Some(2)),
            (EngineUnknownKind::UnsupportedRule, Some(3)),
            (EngineUnknownKind::SpanExceedsOverlap, Some(4)),
        ]
    );

    // 4. WindowPlan error combined with compile-time unknowns: WindowPlan MUST come first
    let bad_window_engine =
        DetectorEngine::new(DetectorLimits::new(8, 12, 2048, 1_000_000, 1024).unwrap());
    let compiled_bad_window = bad_window_engine.compile_rules(&mixed_rules);
    let direct_bad_window = bad_window_engine.scan(&mixed_rules, &mixed_input);
    let precompiled_bad_window =
        bad_window_engine.scan_compiled(&compiled_bad_window, &mixed_input);
    assert_eq!(precompiled_bad_window, direct_bad_window);
    assert_eq!(
        precompiled_bad_window.unknowns[0].kind,
        EngineUnknownKind::WindowPlan
    );
    assert_eq!(
        precompiled_bad_window.unknowns[1].kind,
        EngineUnknownKind::InvalidRule
    );

    // 5. OutputLimit combined with compile-time unknown: compile-time unknown before OutputLimit
    let out_limit_rules = ruleset(
        &[
            (b"01-unsupported", RuleTier::Quarantine, br"foo*"),
            (b"02-valid", RuleTier::Quarantine, br"abc"),
        ],
        32,
    );
    let out_limit_engine =
        DetectorEngine::new(DetectorLimits::new(64, 1024, 2048, 1_000_000, 1).unwrap());
    let out_limit_input = logical_input(b"abc abc").unwrap();
    let compiled_out_limit = out_limit_engine.compile_rules(&out_limit_rules);
    let direct_out_limit = out_limit_engine.scan(&out_limit_rules, &out_limit_input);
    let precompiled_out_limit =
        out_limit_engine.scan_compiled(&compiled_out_limit, &out_limit_input);
    assert_eq!(precompiled_out_limit, direct_out_limit);
    assert_eq!(
        precompiled_out_limit
            .unknowns
            .iter()
            .map(|u| u.kind)
            .collect::<Vec<_>>(),
        vec![
            EngineUnknownKind::UnsupportedRule,
            EngineUnknownKind::OutputLimit,
        ]
    );

    // 6. Timeout combined with compile-time unknown: compile-time unknown before Timeout
    let timeout_engine = DetectorEngine::new(DetectorLimits::new(64, 1024, 2048, 1, 1024).unwrap());
    let compiled_timeout = timeout_engine.compile_rules(&out_limit_rules);
    let direct_timeout = timeout_engine.scan(&out_limit_rules, &out_limit_input);
    let precompiled_timeout = timeout_engine.scan_compiled(&compiled_timeout, &out_limit_input);
    assert_eq!(precompiled_timeout, direct_timeout);
    assert_eq!(
        precompiled_timeout
            .unknowns
            .iter()
            .map(|u| u.kind)
            .collect::<Vec<_>>(),
        vec![
            EngineUnknownKind::UnsupportedRule,
            EngineUnknownKind::Timeout,
        ]
    );
}

#[test]
fn compiled_ruleset_debug_never_contains_rule_pattern_bytes() {
    let rules = ruleset(
        &[
            (b"aws-access-token", RuleTier::Quarantine, AWS_RULE),
            (b"private-key-block", RuleTier::Advisory, PRIVATE_KEY_RULE),
            (
                b"sentinel-rule",
                RuleTier::Quarantine,
                br"SECRET_PATTERN_SENTINEL_[A-Z]{4}",
            ),
        ],
        64,
    );
    let compiled = DetectorEngine::default().compile_rules(&rules);
    let rendered = format!("{compiled:?}");
    assert!(rendered.contains("CompiledRuleSet"));
    assert!(rendered.contains("manifest_digest"));
    assert!(rendered.contains("compiled_rules: 3"));
    assert!(!rendered.contains("A3T[A-Z0-9]"));
    assert!(!rendered.contains("PRIVATE KEY-----"));
    assert!(!rendered.contains("SECRET_PATTERN_SENTINEL"));
}

fn oracle_variable_span(input: &[u8]) -> Vec<(usize, usize)> {
    // Matches `(?i)\b(?:tok|secret)[_-]?[a-f0-9]{2,6}\b` with longest match per start.
    let mut out = Vec::new();
    for start in 0..input.len() {
        if !oracle_boundary(input, start) {
            continue;
        }
        let mut best_end: Option<usize> = None;
        for prefix in [b"tok".as_slice(), b"secret".as_slice()] {
            if input.len().saturating_sub(start) < prefix.len() {
                continue;
            }
            if !input[start..start + prefix.len()].eq_ignore_ascii_case(prefix) {
                continue;
            }
            let after_prefix = start + prefix.len();
            let mut sep_positions = vec![after_prefix];
            if input
                .get(after_prefix)
                .is_some_and(|b| *b == b'_' || *b == b'-')
            {
                sep_positions.push(after_prefix + 1);
            }
            for hex_start in sep_positions {
                for hex_len in 2..=6 {
                    let end = hex_start + hex_len;
                    if end > input.len() {
                        break;
                    }
                    if !input[hex_start..end].iter().all(|b| b.is_ascii_hexdigit()) {
                        break;
                    }
                    if oracle_boundary(input, end) {
                        best_end = Some(best_end.map_or(end, |prev| prev.max(end)));
                    }
                }
            }
        }
        if let Some(end) = best_end {
            out.push((start, end));
        }
    }
    out
}

#[test]
fn variable_span_case_insensitive_matches_independent_oracle() {
    let rule = br"(?i)\b(?:tok|secret)[_-]?[a-f0-9]{2,6}\b";
    let rules = ruleset(&[(b"var-secret", RuleTier::Quarantine, rule)], 32);
    let samples: &[&[u8]] = &[
        b"TOK_deadbe secret-01aB tok99 xtok_abcd tok_1 tok_1234567 SECRET_CAFE00!",
        b"secret_ab_tok-cd01 SECRET-ff00aa tok_deadbeef tok_12",
        b"no_matches_here tok_g1 secret_1 xSECRET_aa00",
    ];
    for sample in samples {
        let input = logical_input(sample).unwrap();
        let report = engine(48, 1_000_000).scan(&rules, &input);
        assert_ne!(report.status, EngineStatus::Unknown, "{report:?}");
        assert!(report.unknowns.is_empty());
        let spans: Vec<_> = report.matches.iter().map(|m| (m.start, m.end)).collect();
        assert_eq!(spans, oracle_variable_span(sample), "sample: {sample:?}");
    }
}

#[test]
fn overlapping_variable_span_matches_recover_all_valid_starts() {
    // Pattern `a[ab]{1,4}b` allows multiple valid starts sharing the same end offset
    // as well as overlapping spans across adjacent windows.
    let rule = br"a[ab]{1,4}b";
    let rules = ruleset(&[(b"overlap-var", RuleTier::Quarantine, rule)], 16);
    let sample = b"xxxaaaabbbbaaaabxxx";
    let mut expected = Vec::new();
    for start in 0..sample.len() {
        if sample[start] != b'a' {
            continue;
        }
        let mut best_end = None;
        for middle_len in 1..=4 {
            let end = start + 1 + middle_len + 1;
            if end > sample.len() {
                break;
            }
            if sample[start + 1..end - 1]
                .iter()
                .all(|b| *b == b'a' || *b == b'b')
                && sample[end - 1] == b'b'
            {
                best_end = Some(end);
            }
        }
        if let Some(end) = best_end {
            expected.push((start, end));
        }
    }

    let input = logical_input(sample).unwrap();
    // Window width 20 with overlap 16 forces multiple overlapping windows.
    let eng = engine(20, 1_000_000);
    let compiled = eng.compile_rules(&rules);
    let report = eng.scan_compiled(&compiled, &input);
    assert_eq!(report.status, EngineStatus::Matched, "{report:?}");
    let spans: Vec<_> = report.matches.iter().map(|m| (m.start, m.end)).collect();
    assert_eq!(spans, expected);
    assert_eq!(report, eng.scan(&rules, &input));
}

#[test]
fn word_boundaries_across_window_edges_match_full_logical_input() {
    // Use window_bytes=32, overlap=16 so window 0 is [0, 32) and window 1 is [16, 48).
    // Place word characters immediately adjacent to window boundaries (16 and 32) to verify
    // neither forward nor reverse NFA traversal treats window edges as synthetic boundaries.
    let var_rule = br"\bkey_[a-z]{2,6}\b";
    let non_boundary_rule = br"\Bmid_[0-9]{2,4}\B";
    let rules = ruleset(
        &[
            (b"01-boundary", RuleTier::Quarantine, var_rule),
            (b"02-non-boundary", RuleTier::Advisory, non_boundary_rule),
        ],
        16,
    );

    // Byte 15 is 'x' (word char), byte 16..24 is "key_abcd" -> NOT a \b match at 16!
    // Byte 26..34 is "key_wxyz" surrounded by spaces -> IS a \b match spanning window edge 32!
    // Byte 36..44 is "amid_123b" -> "mid_123" at 37..44 HAS \B on both sides!
    // Byte 45..52 is " mid_99 " -> "mid_99" does NOT have \B!
    let mut bytes = vec![b' '; 64];
    bytes[15] = b'x';
    bytes[16..24].copy_from_slice(b"key_abcd");
    bytes[26..34].copy_from_slice(b"key_wxyz");
    bytes[36..45].copy_from_slice(b"amid_123b");
    bytes[46..52].copy_from_slice(b"mid_99");

    let input = logical_input(&bytes).unwrap();
    let eng = engine(32, 1_000_000);
    let compiled = eng.compile_rules(&rules);
    let report = eng.scan_compiled(&compiled, &input);
    assert_eq!(report.status, EngineStatus::Matched, "{report:?}");
    assert!(report.windows_planned > 1);
    let found: Vec<_> = report
        .matches
        .iter()
        .map(|m| (m.rule_id.as_slice(), m.start, m.end))
        .collect();
    assert_eq!(
        found,
        vec![
            (b"01-boundary".as_slice(), 26, 34),
            (b"02-non-boundary".as_slice(), 37, 44),
        ]
    );
    assert_eq!(report, eng.scan(&rules, &input));
}

#[test]
fn negated_and_case_folded_byte_classes_match_exactly() {
    let rule = br"(?i)[^a-z0-9\n]{2}Z[0-9]{2,3}";
    let rules = ruleset(&[(b"negated-ci", RuleTier::Quarantine, rule)], 16);
    let sample = b"ab--z12\n--Z345 !!Z9 ==z000";
    let input = logical_input(sample).unwrap();
    let report = engine(64, 1_000_000).scan(&rules, &input);
    assert_eq!(report.status, EngineStatus::Matched, "{report:?}");
    let spans: Vec<_> = report.matches.iter().map(|m| (m.start, m.end)).collect();
    // "--z12" at 2..7, "--Z345" at 8..14, "==z000" at 20..26 ("!!Z9" has only 1 digit)
    assert_eq!(spans, vec![(2, 7), (8, 14), (20, 26)]);
}

#[test]
fn deterministic_timeout_under_low_work_meter_limits() {
    let rules = ruleset(
        &[(
            b"var-slack",
            RuleTier::Quarantine,
            br"\bxoxb-[0-9]{2,8}-[a-z]{2,8}\b",
        )],
        32,
    );
    let sample = b"prefix xoxb-123456-abcdef middle xoxb-998877-ghijkl suffix";
    let input = logical_input(sample).unwrap();

    // Full budget succeeds.
    let full = engine(64, 1_000_000).scan(&rules, &input);
    assert_eq!(full.status, EngineStatus::Matched);
    assert!(full.work_units > 1);

    // Every strict sub-budget deterministically returns Unknown(Timeout), never Clean.
    for budget in [
        1,
        full.work_units / 4,
        full.work_units / 2,
        full.work_units - 1,
    ] {
        let eng = engine(64, budget.max(1));
        let compiled = eng.compile_rules(&rules);
        let first = eng.scan_compiled(&compiled, &input);
        let second = eng.scan_compiled(&compiled, &input);
        assert_eq!(
            first, second,
            "timeout must be deterministic for budget {budget}"
        );
        assert_eq!(first, eng.scan(&rules, &input));
        assert_eq!(first.status, EngineStatus::Unknown, "budget {budget}");
        assert!(!first.is_clean());
        assert_eq!(
            first.unknowns,
            vec![EngineUnknown {
                kind: EngineUnknownKind::Timeout,
                rule_index: Some(0),
                position: 0,
            }],
            "budget {budget}"
        );
    }
}
