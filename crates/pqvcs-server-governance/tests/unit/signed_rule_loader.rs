use pqvcs_server_foundation::rec_codec::RecordErrorKind;
use pqvcs_server_identity::hard_authorization::PolicyScope;
use pqvcs_server_ops::rule_manifest::{RuleManifest, RuleTier};
use pqvcs_wire::policy::{Policy, Rule};

// Feature: m4-server-core, Property 11/AT-C07/AT-C09: signed rule loader
use pqvcs_server_foundation::rec_codec::put_b;
use pqvcs_server_governance::signed_rule_loader::{
    RuleBytes, RuleLoaderErrorKind, RuleResolution, SignedRuleLoader,
};
use pqvcs_wire::policy::Voter;

const ENGINE: [u8; 48] = [0x51; 48];
const RULE_A: &[u8] = b"tier1-rule-bytes-v1";
const RULE_B: &[u8] = b"tier2-rule-bytes-v1";

fn manifest() -> RuleManifest {
    RuleManifest {
        engine_id: b"engine-1.2.3".to_vec(),
        engine_digest: ENGINE,
        overlap_bytes: 4_096,
        rules: vec![
            pqvcs_server_ops::rule_manifest::RuleEntry {
                rule_id: b"rule-a".to_vec(),
                tier: RuleTier::Quarantine,
                rule_digest: sha384(RULE_A),
            },
            pqvcs_server_ops::rule_manifest::RuleEntry {
                rule_id: b"rule-b".to_vec(),
                tier: RuleTier::Advisory,
                rule_digest: sha384(RULE_B),
            },
        ],
    }
}

fn manifest_bytes() -> Vec<u8> {
    manifest().encode().unwrap()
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

fn policy_with_rules(rules: Vec<Rule>) -> Policy {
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
        rules,
    }
}

fn policy(manifest_digest: [u8; 48]) -> Policy {
    policy_with_rules(vec![
        Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        },
        Rule::Detector {
            engine: ENGINE,
            rule_set: manifest_digest,
        },
    ])
}

fn input_rules() -> Vec<RuleBytes<'static>> {
    // Deliberately not manifest order: loading is by exact ID.
    vec![
        RuleBytes {
            rule_id: b"rule-b",
            bytes: RULE_B,
        },
        RuleBytes {
            rule_id: b"rule-a",
            bytes: RULE_A,
        },
    ]
}

fn resolution<'a>(manifest_bytes: &'a [u8], rules: &'a [RuleBytes<'a>]) -> RuleResolution<'a> {
    RuleResolution {
        engine_digest: ENGINE,
        manifest_bytes,
        rules,
    }
}

#[test]
fn positive_authorized_ruleset_loads_exact_version_and_hash() {
    let bytes = manifest_bytes();
    let rules = input_rules();
    let policy = policy(sha384(&bytes));
    let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
    let loaded = loader.load(resolution(&bytes, &rules)).unwrap();

    assert_eq!(loaded.manifest(), &manifest());
    assert_eq!(loaded.version().engine_id, b"engine-1.2.3");
    assert_eq!(loaded.version().engine_digest, ENGINE);
    assert_eq!(loaded.version().manifest_digest, sha384(&bytes));
    assert_eq!(loaded.version().policy_epoch, scope().epoch);
    assert_eq!(loaded.version().policy_rule_index, 1);
    assert_eq!(loaded.rules().len(), 2);
    assert_eq!(loaded.rules()[0].rule_id(), b"rule-a");
    assert_eq!(loaded.rules()[0].tier(), RuleTier::Quarantine);
    assert_eq!(loaded.rules()[0].digest(), sha384(RULE_A));
    assert_eq!(loaded.rules()[0].bytes(), RULE_A);
    assert_eq!(loaded.rules()[1].rule_id(), b"rule-b");
    assert_eq!(loaded.rules()[1].tier(), RuleTier::Advisory);
    assert_eq!(loaded.rules()[1].bytes(), RULE_B);
}

#[test]
fn rule_byte_mutation_is_policy_mismatch() {
    let bytes = manifest_bytes();
    let policy = policy(sha384(&bytes));
    let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
    for index in 0..RULE_A.len() {
        let mut mutated = RULE_A.to_vec();
        mutated[index] ^= 1;
        let rules = vec![
            RuleBytes {
                rule_id: b"rule-a",
                bytes: &mutated,
            },
            RuleBytes {
                rule_id: b"rule-b",
                bytes: RULE_B,
            },
        ];
        let error = loader.load(resolution(&bytes, &rules)).unwrap_err();
        assert_eq!(
            error.kind(),
            RuleLoaderErrorKind::PolicyMismatch,
            "byte {index}"
        );
        assert_eq!(error.position(), 0);
        assert_eq!(error.code(), "ERR_RULE_LOADER_POLICY_MISMATCH");
    }
}

#[test]
fn manifest_mutation_is_policy_mismatch_before_decode() {
    let mut bytes = manifest_bytes();
    let good_digest = sha384(&bytes);
    let policy = policy(good_digest);
    let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
    let rules = input_rules();
    let offset = pqvcs_server_ops::rule_manifest::TAG.len() + 4;
    bytes[offset] ^= 1;
    assert_ne!(sha384(&bytes), good_digest);
    let error = loader.load(resolution(&bytes, &rules)).unwrap_err();
    assert_eq!(error.kind(), RuleLoaderErrorKind::PolicyMismatch);
    assert_eq!(error.position(), 0);
}

#[test]
fn stale_policy_is_rejected_before_rule_loading() {
    let bytes = manifest_bytes();
    let stale = Policy {
        epoch: scope().epoch - 1,
        ..policy(sha384(&bytes))
    };
    let error = SignedRuleLoader::new(&stale, scope()).unwrap_err();
    assert_eq!(error.kind(), RuleLoaderErrorKind::StalePolicy);
    assert_eq!(error.code(), "ERR_RULE_LOADER_STALE_POLICY");
    assert_eq!(error.position(), 0);

    // There is intentionally no detector callback or detector input in the
    // loader API, so this construction-time refusal cannot reach one.
}

#[test]
fn exact_hash_resolution_rejects_otherwise_plausible_new_version() {
    let bytes = manifest_bytes();
    let policy = policy(sha384(&bytes));
    let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
    let mut newer = manifest();
    newer.engine_id = b"engine-1.2.4".to_vec();
    let newer_bytes = newer.encode().unwrap();
    let rules = input_rules();
    let error = loader.load(resolution(&newer_bytes, &rules)).unwrap_err();
    assert_eq!(error.kind(), RuleLoaderErrorKind::PolicyMismatch);
}

#[test]
fn missing_duplicate_and_surplus_rules_are_refused_exactly() {
    let bytes = manifest_bytes();
    let policy = policy(sha384(&bytes));
    let loader = SignedRuleLoader::new(&policy, scope()).unwrap();

    let missing = vec![RuleBytes {
        rule_id: b"rule-a",
        bytes: RULE_A,
    }];
    let error = loader.load(resolution(&bytes, &missing)).unwrap_err();
    assert_eq!(error.kind(), RuleLoaderErrorKind::MissingRule);
    assert_eq!(error.position(), 1);

    let duplicate = vec![
        RuleBytes {
            rule_id: b"rule-a",
            bytes: RULE_A,
        },
        RuleBytes {
            rule_id: b"rule-b",
            bytes: RULE_B,
        },
        RuleBytes {
            rule_id: b"rule-a",
            bytes: RULE_A,
        },
    ];
    let error = loader.load(resolution(&bytes, &duplicate)).unwrap_err();
    assert_eq!(error.kind(), RuleLoaderErrorKind::DuplicateRule);
    assert_eq!(error.position(), 2);

    let surplus = vec![
        RuleBytes {
            rule_id: b"rule-a",
            bytes: RULE_A,
        },
        RuleBytes {
            rule_id: b"rule-b",
            bytes: RULE_B,
        },
        RuleBytes {
            rule_id: b"rule-c",
            bytes: b"surplus",
        },
    ];
    let error = loader.load(resolution(&bytes, &surplus)).unwrap_err();
    assert_eq!(error.kind(), RuleLoaderErrorKind::SurplusRule);
    assert_eq!(error.position(), 2);
}

#[test]
fn empty_authorized_ruleset_is_never_vacuously_loadable() {
    let empty = RuleManifest {
        rules: Vec::new(),
        ..manifest()
    };
    let bytes = empty.encode().unwrap();
    let policy = policy(sha384(&bytes));
    let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
    let error = loader.load(resolution(&bytes, &[])).unwrap_err();
    assert_eq!(error.kind(), RuleLoaderErrorKind::EmptyRuleSet);
}

#[test]
fn malformed_authorized_manifest_preserves_record_error() {
    let mut bytes = manifest_bytes();
    bytes.truncate(bytes.len() - 1);
    let policy = policy(sha384(&bytes));
    let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
    let rules = input_rules();
    let error = loader.load(resolution(&bytes, &rules)).unwrap_err();
    assert_eq!(error.kind(), RuleLoaderErrorKind::InvalidManifest);
    assert_eq!(error.record_kind(), Some(RecordErrorKind::Malformed));
}

#[test]
fn no_binding_wrong_scope_and_noncanonical_policy_fail_closed() {
    let bytes = manifest_bytes();
    let digest = sha384(&bytes);
    let no_detector = policy_with_rules(vec![Rule::Merge {
        pattern: b"**".to_vec(),
        mode: 1,
    }]);
    let loader = SignedRuleLoader::new(&no_detector, scope()).unwrap();
    let rules = input_rules();
    assert_eq!(
        loader.load(resolution(&bytes, &rules)).unwrap_err().kind(),
        RuleLoaderErrorKind::MissingDetectorBinding
    );

    let wrong_scope = PolicyScope {
        domain: [9; 16],
        repo: scope().repo,
        epoch: scope().epoch,
    };
    assert_eq!(
        SignedRuleLoader::new(&policy(digest), wrong_scope)
            .unwrap_err()
            .kind(),
        RuleLoaderErrorKind::PolicyScopeMismatch
    );

    let mut noncanonical = policy(digest);
    noncanonical.rules.reverse();
    assert_eq!(
        SignedRuleLoader::new(&noncanonical, scope())
            .unwrap_err()
            .kind(),
        RuleLoaderErrorKind::InvalidPolicy
    );
}

#[test]
fn manifest_engine_digest_mismatch_is_scope_wide_policy_mismatch() {
    let mut mismatched = manifest();
    mismatched.engine_digest = [0x52; 48];
    let bytes = mismatched.encode().unwrap();
    let policy = policy(sha384(&bytes));
    let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
    let rules = input_rules();
    let error = loader.load(resolution(&bytes, &rules)).unwrap_err();
    assert_eq!(error.kind(), RuleLoaderErrorKind::PolicyMismatch);
    assert_eq!(error.position(), 0);
}

#[test]
fn engine_digest_must_match_exactly() {
    let bytes = manifest_bytes();
    let policy = policy(sha384(&bytes));
    let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
    let rules = input_rules();
    let input = RuleResolution {
        engine_digest: [0x52; 48],
        manifest_bytes: &bytes,
        rules: &rules,
    };
    assert_eq!(
        loader.load(input).unwrap_err().kind(),
        RuleLoaderErrorKind::PolicyMismatch
    );
}

#[test]
fn debug_and_error_output_do_not_contain_rule_bytes() {
    let bytes = manifest_bytes();
    let rules = input_rules();
    let policy = policy(sha384(&bytes));
    let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
    let loaded = loader.load(resolution(&bytes, &rules)).unwrap();
    let rendered = format!("{loaded:?}");
    assert!(!rendered.contains("tier1-rule-bytes-v1"));
    assert!(!rendered.contains("tier2-rule-bytes-v1"));
    assert!(rendered.contains("len"));

    let input_debug = format!("{:?}", resolution(&bytes, &rules));
    assert!(!input_debug.contains("tier1-rule-bytes-v1"));
    assert!(!input_debug.contains("tier2-rule-bytes-v1"));

    let mut mutated = RULE_A.to_vec();
    mutated[0] ^= 1;
    let bad_rules = vec![
        RuleBytes {
            rule_id: b"rule-a",
            bytes: &mutated,
        },
        RuleBytes {
            rule_id: b"rule-b",
            bytes: RULE_B,
        },
    ];
    let error = loader.load(resolution(&bytes, &bad_rules)).unwrap_err();
    assert!(!format!("{error}").contains("tier1-rule-bytes-v1"));
}

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}
