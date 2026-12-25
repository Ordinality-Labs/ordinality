const SH_PROFILE_CONTENT_OFFSET: usize = 24;
use pqvcs_server_foundation::rec_codec::MAX_RECORD_BYTES;

// Feature: m4-server-core, Property AT-13/AT-C11/AT-16: delegation/v2 wire codec and admission
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::MAX_LIST_ITEMS;
use pqvcs_server_identity::delegation_v2::{
    valid_guard_path, ActionType, AgentKey, Ctx, DelegationScope, DelegationV2, ErrorLabel, Expect,
    SignatureAlgorithm, SignedHeader, WireError, KEY_ID_LEN, MAX_WINDOW_MS, REPO_ID_LEN,
};
use pqvcs_server_identity::field_wire::test_b;
use pqvcs_wire_test_support::rec_codec::Parts;

const TAG_LEN: usize = 20;
const TOTAL_LEN: usize = 474;
const SH_ALGORITHM_CONTENT: usize = 51;
const SH_KEY_IDS_COUNT: usize = 60;
const SH_KEY_ID_PREFIX: usize = 64;
const CTX_DOMAIN_PREFIX: usize = 116;
const CTX_DOMAIN_CONTENT: usize = 120;
const CTX_JOURNAL_PREFIX: usize = 136;
const CTX_JOURNAL_CONTENT: usize = 140;
const CTX_REPO_PREFIX: usize = 156;
const CTX_REPO_CONTENT: usize = 160;
const CTX_TARGET_LOG_PREFIX: usize = 176;
const CTX_TARGET_LOG_CONTENT: usize = 180;
const CTX_POLICY_EPOCH_AT: usize = 203;
const DELEGATOR_PREFIX: usize = 204;
const AGENT_ALG_CONTENT: usize = 260;
const AGENT_PUBLIC_PREFIX: usize = 269;
const WORKLOAD_CONTENT: usize = 309;
const RUN_ID_PREFIX: usize = 320;
const SCOPES_COUNT: usize = 332;
const SCOPE_REPO_PREFIX: usize = 336;
const SCOPE_REPO_CONTENT: usize = 340;
const PATH_COUNT: usize = 356;
const PATH_FIRST_CONTENT: usize = 364;
const PATH_SECOND_CONTENT: usize = 369;
const ACTION_COUNT: usize = 370;
const ACTION1_START: usize = 374;
const ACTION1_AT: usize = 381;
const ACTION2_AT: usize = 389;
const ACTION5_AT: usize = 397;
const ACTION9_AT: usize = 421;
const NOT_BEFORE_AT: usize = 429;
const DENY_COUNT: usize = 470;

fn test_n(value: usize) -> Vec<u8> {
    u32::try_from(value).unwrap().to_be_bytes().to_vec()
}

fn test_u(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn test_d(fill: u8) -> Vec<u8> {
    test_b(&[fill; 16])
}

fn test_k(fill: u8) -> Vec<u8> {
    test_b(&[fill; 48])
}

fn good_parts() -> Parts {
    Parts(vec![
        ("tag", b"pqvcs/delegation/v2\0".to_vec()),
        ("sh.profile", test_b(b"pqvcs-profile-strict-v1")),
        ("sh.algorithm", test_b(b"ML-DSA-87")),
        ("sh.keyIDs", test_n(1)),
        ("sh.keyID", test_k(0x4e)),
        ("ctx.domain", test_d(1)),
        ("ctx.journal", test_d(2)),
        ("ctx.repo", test_d(3)),
        ("ctx.targetLog", test_d(4)),
        ("ctx.policyEpoch", test_u(7)),
        ("delegator", test_k(0xd0)),
        ("agentKey.alg", test_b(b"ML-DSA-87")),
        ("agentKey.public", test_b(&[0xa5; 32])),
        ("workloadID", test_b(b"local:agent")),
        ("runID", test_b(b"run-0001")),
        ("scopes", test_n(1)),
        ("scope.repoID", test_d(3)),
        ("scope.pathPatterns", test_n(2)),
        ("scope.pathPattern.a", test_b(b"a")),
        ("scope.pathPattern.b", test_b(b"b")),
        ("scope.actionTypes", test_n(6)),
        ("action.land", test_u(1)),
        ("action.review", test_u(2)),
        ("action.run_start", test_u(5)),
        ("action.redaction", test_u(6)),
        ("action.undo", test_u(7)),
        ("action.attestation", test_u(9)),
        ("notBeforeMs", test_u(1_000)),
        ("expiryMs", test_u(2_000)),
        ("maxFiles", test_u(0)),
        ("maxDeletes", test_u(0)),
        ("maxBytes", test_u(0)),
        ("maxOperations", test_u(0)),
        ("denyPatterns", test_n(0)),
    ])
}

fn good_bytes() -> Vec<u8> {
    good_parts().bytes()
}

fn with_part(name: &str, replacement: Vec<u8>) -> Vec<u8> {
    good_parts().with(name, replacement).bytes()
}

fn ctx_value() -> Ctx {
    Ctx {
        domain: [1; REPO_ID_LEN],
        journal: [2; REPO_ID_LEN],
        repo: [3; REPO_ID_LEN],
        target_log: [4; REPO_ID_LEN],
        policy_epoch: 7,
    }
}

fn expect() -> Expect {
    Expect { ctx: ctx_value() }
}

fn expected_record() -> DelegationV2 {
    DelegationV2 {
        signed_header: SignedHeader {
            profile: Profile::Strict,
            algorithm: SignatureAlgorithm::MlDsa87,
            key_ids: vec![[0x4e; KEY_ID_LEN]],
        },
        ctx: ctx_value(),
        delegator: [0xd0; KEY_ID_LEN],
        agent_key: AgentKey {
            algorithm: SignatureAlgorithm::MlDsa87,
            public: vec![0xa5; 32],
        },
        workload_id: b"local:agent".to_vec(),
        run_id: b"run-0001".to_vec(),
        scopes: vec![DelegationScope {
            repo_id: [3; REPO_ID_LEN],
            path_patterns: vec![b"a".to_vec(), b"b".to_vec()],
            action_types: vec![
                ActionType::Land,
                ActionType::Review,
                ActionType::AgentRunStart,
                ActionType::Redaction,
                ActionType::Undo,
                ActionType::Attestation,
            ],
        }],
        not_before_ms: 1_000,
        expiry_ms: 2_000,
        max_files: 0,
        max_deletes: 0,
        max_bytes: 0,
        max_operations: 0,
        deny_patterns: Vec::new(),
    }
}

fn decode(bytes: &[u8]) -> Result<DelegationV2, WireError> {
    DelegationV2::decode(bytes, &expect())
}

fn error(label: ErrorLabel, field: &'static str, offset: usize) -> WireError {
    WireError::new(label, field, offset)
}

fn assert_decode_error(bytes: &[u8], label: ErrorLabel, field: &'static str, offset: usize) {
    assert_eq!(decode(bytes), Err(error(label, field, offset)));
}

fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

fn write_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
}

#[test]
fn positive_vector_decodes_and_reencodes_byte_for_byte() {
    let bytes = good_bytes();
    const TAG_HEX: [u8; TAG_LEN] = [
        0x70, 0x71, 0x76, 0x63, 0x73, 0x2f, 0x64, 0x65, 0x6c, 0x65, 0x67, 0x61, 0x74, 0x69, 0x6f,
        0x6e, 0x2f, 0x76, 0x32, 0x00,
    ];
    assert_eq!(&bytes[..TAG_LEN], &TAG_HEX);
    assert_eq!(bytes.len(), TOTAL_LEN);
    assert_eq!(&bytes[20..24], &23_u32.to_be_bytes());
    assert_eq!(
        &bytes[SH_PROFILE_CONTENT_OFFSET..SH_PROFILE_CONTENT_OFFSET + 23],
        b"pqvcs-profile-strict-v1"
    );
    assert_eq!(
        &bytes[SH_KEY_IDS_COUNT..SH_KEY_IDS_COUNT + 4],
        &1_u32.to_be_bytes()
    );
    assert_eq!(
        &bytes[CTX_DOMAIN_CONTENT..CTX_DOMAIN_CONTENT + 16],
        &[1; REPO_ID_LEN]
    );
    assert_eq!(
        &bytes[CTX_REPO_CONTENT..CTX_REPO_CONTENT + 16],
        &[3; REPO_ID_LEN]
    );
    assert_eq!(
        &bytes[CTX_POLICY_EPOCH_AT - 7..=CTX_POLICY_EPOCH_AT],
        &7_u64.to_be_bytes()
    );
    assert_eq!(
        &bytes[ACTION1_START..ACTION1_START + 8],
        &1_u64.to_be_bytes()
    );
    assert_eq!(&bytes[DENY_COUNT..TOTAL_LEN], &0_u32.to_be_bytes());

    let record = decode(&bytes).unwrap();
    assert_eq!(record, expected_record());
    assert_eq!(record.encode().unwrap(), bytes);
    assert_eq!(
        record.admit(&ProfileSet::singleton(Profile::Strict)),
        Ok(())
    );
}

#[test]
fn alternate_valid_workload_and_window_boundary_roundtrip() {
    let attempt = with_part(
        "workloadID",
        test_b(b"attempt:0123456789abcdef0123456789abcdef"),
    );
    let record = decode(&attempt).unwrap();
    assert_eq!(
        record.workload_id,
        b"attempt:0123456789abcdef0123456789abcdef"
    );
    assert_eq!(record.encode().unwrap(), attempt);

    let boundary = with_part("expiryMs", test_u(1_000 + MAX_WINDOW_MS));
    assert!(decode(&boundary).is_ok());
}

#[test]
fn near_miss_tags_are_unknown_record_at_zero() {
    for tag in [
        &b"pqvcs/delegation/v1\0"[..],
        b"pqvcs/delegation/v3\0",
        b"pqvcs/Delegation/v2\0",
        b"pqvcs/delegation/v2x",
    ] {
        assert_eq!(tag.len(), TAG_LEN);
        assert_decode_error(
            &with_part("tag", tag.to_vec()),
            ErrorLabel::UnknownRecord,
            "tag",
            0,
        );
    }
}

#[test]
fn signed_header_field_negatives_have_exact_positions() {
    assert_decode_error(
        &with_part("sh.profile", test_b(b"pqvcs-profile-unknown")),
        ErrorLabel::InvalidValue,
        "sh.profile",
        SH_PROFILE_CONTENT_OFFSET,
    );
    assert_decode_error(
        &with_part("sh.algorithm", test_b(b"ML-DSA-88")),
        ErrorLabel::InvalidValue,
        "sh.algorithm",
        SH_ALGORITHM_CONTENT,
    );
    assert_decode_error(
        &with_part("sh.algorithm", test_b(b"id-MLDSA87-ECDSA-P384-SHA512")),
        ErrorLabel::InvalidValue,
        "sh.algorithm",
        SH_ALGORITHM_CONTENT,
    );

    let mut wrong_count = good_bytes();
    write_u32(&mut wrong_count, SH_KEY_IDS_COUNT, 2);
    assert_decode_error(
        &wrong_count,
        ErrorLabel::InvalidValue,
        "sh.keyIDs",
        SH_KEY_IDS_COUNT,
    );
    assert_decode_error(
        &with_part("sh.keyID", test_b(&[0x4e; KEY_ID_LEN - 1])),
        ErrorLabel::Malformed,
        "sh.keyID",
        SH_KEY_ID_PREFIX,
    );
}

#[test]
fn ctx_field_negatives_have_exact_positions() {
    for (content_at, field) in [
        (CTX_DOMAIN_CONTENT, "ctx.domain"),
        (CTX_JOURNAL_CONTENT, "ctx.journal"),
        (CTX_REPO_CONTENT, "ctx.repo"),
        (CTX_TARGET_LOG_CONTENT, "ctx.targetLog"),
    ] {
        let mut bad = good_bytes();
        bad[content_at] ^= 0x80;
        assert_decode_error(&bad, ErrorLabel::ScopeMismatch, field, content_at);
    }
    assert_decode_error(
        &with_part("ctx.policyEpoch", test_u(8)),
        ErrorLabel::ScopeMismatch,
        "ctx.policyEpoch",
        CTX_POLICY_EPOCH_AT,
    );

    for (part, prefix, field) in [
        ("ctx.domain", CTX_DOMAIN_PREFIX, "ctx.domain"),
        ("ctx.journal", CTX_JOURNAL_PREFIX, "ctx.journal"),
        ("ctx.repo", CTX_REPO_PREFIX, "ctx.repo"),
        ("ctx.targetLog", CTX_TARGET_LOG_PREFIX, "ctx.targetLog"),
    ] {
        assert_decode_error(
            &with_part(part, test_b(&[7; REPO_ID_LEN - 1])),
            ErrorLabel::Malformed,
            field,
            prefix,
        );
    }
}

#[test]
fn key_workload_run_and_scope_field_negatives_have_exact_positions() {
    let mut bad_delegator = good_bytes();
    write_u32(&mut bad_delegator, DELEGATOR_PREFIX, 47);
    assert_decode_error(
        &bad_delegator,
        ErrorLabel::Malformed,
        "delegator",
        DELEGATOR_PREFIX,
    );

    let mut unknown_agent_alg = good_bytes();
    unknown_agent_alg[AGENT_ALG_CONTENT] ^= 0x80;
    assert_decode_error(
        &unknown_agent_alg,
        ErrorLabel::InvalidValue,
        "agentKey.alg",
        AGENT_ALG_CONTENT,
    );
    assert_decode_error(
        &with_part("agentKey.alg", test_b(b"id-MLDSA87-ECDSA-P384-SHA512")),
        ErrorLabel::InvalidValue,
        "agentKey.alg",
        AGENT_ALG_CONTENT,
    );

    let mut huge_public = good_bytes();
    write_u32(&mut huge_public, AGENT_PUBLIC_PREFIX, u32::MAX);
    assert_decode_error(
        &huge_public,
        ErrorLabel::Malformed,
        "agentKey.public",
        AGENT_PUBLIC_PREFIX,
    );

    let mut bad_local = good_bytes();
    bad_local[WORKLOAD_CONTENT] = b'L';
    assert_decode_error(
        &bad_local,
        ErrorLabel::InvalidValue,
        "workloadID",
        WORKLOAD_CONTENT,
    );
    assert_decode_error(
        &with_part(
            "workloadID",
            test_b(b"attempt:0123456789ABCDEF0123456789abcdef"),
        ),
        ErrorLabel::InvalidValue,
        "workloadID",
        WORKLOAD_CONTENT,
    );

    let mut bad_run_len = good_bytes();
    write_u32(&mut bad_run_len, RUN_ID_PREFIX, 1_000);
    assert_decode_error(&bad_run_len, ErrorLabel::Malformed, "runID", RUN_ID_PREFIX);

    for count in [0_u32, 2] {
        let mut bad_count = good_bytes();
        write_u32(&mut bad_count, SCOPES_COUNT, count);
        assert_decode_error(
            &bad_count,
            ErrorLabel::ScopeMismatch,
            "scopes",
            SCOPES_COUNT,
        );
    }

    let mut foreign_repo = good_bytes();
    foreign_repo[SCOPE_REPO_CONTENT] ^= 0x80;
    assert_decode_error(
        &foreign_repo,
        ErrorLabel::ScopeMismatch,
        "scope.repoID",
        SCOPE_REPO_CONTENT,
    );
    let mut short_repo = good_bytes();
    write_u32(&mut short_repo, SCOPE_REPO_PREFIX, 15);
    assert_decode_error(
        &short_repo,
        ErrorLabel::Malformed,
        "scope.repoID",
        SCOPE_REPO_PREFIX,
    );
}

#[test]
fn list_canonical_form_negatives_have_exact_positions() {
    let mut reversed_paths = good_bytes();
    reversed_paths[PATH_FIRST_CONTENT] = b'b';
    reversed_paths[PATH_SECOND_CONTENT] = b'a';
    assert_decode_error(
        &reversed_paths,
        ErrorLabel::InvalidValue,
        "scope.pathPattern",
        PATH_SECOND_CONTENT,
    );

    let mut duplicate_paths = good_bytes();
    duplicate_paths[PATH_SECOND_CONTENT] = b'a';
    assert_decode_error(
        &duplicate_paths,
        ErrorLabel::InvalidValue,
        "scope.pathPattern",
        PATH_SECOND_CONTENT,
    );

    for code in [0_u64, 11] {
        let mut bad = good_bytes();
        write_u64(&mut bad, ACTION1_START, code);
        assert_decode_error(
            &bad,
            ErrorLabel::InvalidValue,
            "scope.actionType",
            ACTION1_AT,
        );
    }

    let mut unsorted_actions = good_bytes();
    write_u64(&mut unsorted_actions, ACTION1_START + 8, 6);
    assert_decode_error(
        &unsorted_actions,
        ErrorLabel::InvalidValue,
        "scope.actionType",
        ACTION5_AT,
    );

    let mut duplicate_actions = good_bytes();
    write_u64(&mut duplicate_actions, ACTION1_START + 8, 1);
    assert_decode_error(
        &duplicate_actions,
        ErrorLabel::InvalidValue,
        "scope.actionType",
        ACTION2_AT,
    );
}

#[test]
fn window_negatives_have_exact_positions() {
    for part_value in [
        ("notBeforeMs", test_u(2_000)),
        ("expiryMs", test_u(999)),
        ("expiryMs", test_u(1_000 + MAX_WINDOW_MS + 1)),
    ] {
        assert_decode_error(
            &with_part(part_value.0, part_value.1),
            ErrorLabel::InvalidValue,
            "notBeforeMs",
            NOT_BEFORE_AT,
        );
    }
}

#[test]
fn deny_list_canonical_form_negatives_have_exact_positions() {
    let reversed = with_part(
        "denyPatterns",
        [test_n(2), test_b(b"b"), test_b(b"a")].concat(),
    );
    assert_decode_error(&reversed, ErrorLabel::InvalidValue, "denyPattern", 483);

    let duplicate = with_part(
        "denyPatterns",
        [test_n(2), test_b(b"a"), test_b(b"a")].concat(),
    );
    assert_decode_error(&duplicate, ErrorLabel::InvalidValue, "denyPattern", 483);
}

#[test]
fn malformed_deny_pattern_is_refused_by_decode_encode_and_admission() {
    let active = ProfileSet::singleton(Profile::Strict);
    let malformed = b"src/embedded**x";
    let bytes = with_part("denyPatterns", [test_n(1), test_b(malformed)].concat());
    let refusal = error(ErrorLabel::InvalidValue, "denyPattern", 478);
    assert_eq!(decode(&bytes).unwrap_err(), refusal.clone());

    let mut record = expected_record();
    record.deny_patterns = vec![malformed.to_vec()];
    assert_eq!(record.encode().unwrap_err(), refusal.clone());
    assert_eq!(record.admit(&active).unwrap_err(), refusal);
}

#[test]
fn deny_list_obeys_wire_count_and_record_size_limits() {
    let mut too_many = good_bytes();
    write_u32(&mut too_many, DENY_COUNT, (MAX_LIST_ITEMS + 1) as u32);
    assert_decode_error(&too_many, ErrorLabel::Malformed, "denyPatterns", DENY_COUNT);

    let mut record = expected_record();
    record.deny_patterns = vec![b"a".to_vec(); MAX_LIST_ITEMS + 1];
    assert_eq!(
        record.encode().unwrap_err(),
        error(ErrorLabel::Malformed, "denyPatterns", DENY_COUNT)
    );

    let patterns: Vec<Vec<u8>> = (0..65)
        .map(|index| {
            let prefix = format!("{index:04}");
            let mut pattern = prefix.into_bytes();
            pattern.resize(255, b'a');
            for _ in 0..14 {
                pattern.push(b'/');
                let segment_end = pattern.len() + 255;
                pattern.resize(segment_end, b'a');
            }
            pattern.push(b'/');
            let final_segment_end = pattern.len() + 200;
            pattern.resize(final_segment_end, b'a');
            pattern
        })
        .collect();
    let encoded_patterns = patterns
        .iter()
        .flat_map(|pattern| test_b(pattern))
        .collect::<Vec<_>>();
    let oversized_list = with_part(
        "denyPatterns",
        [test_n(patterns.len()), encoded_patterns].concat(),
    );
    assert!(patterns.len() <= MAX_LIST_ITEMS);
    assert!(oversized_list.len() > MAX_RECORD_BYTES);
    assert_decode_error(&oversized_list, ErrorLabel::Malformed, "record", 0);

    let mut under_limit = expected_record();
    under_limit.deny_patterns = patterns[..64].to_vec();
    let crossing_pattern_offset = under_limit.encode().unwrap().len();
    let mut record = expected_record();
    record.deny_patterns = patterns;
    assert!(record.deny_patterns.len() <= MAX_LIST_ITEMS);
    assert_eq!(
        record.encode().unwrap_err(),
        error(
            ErrorLabel::Malformed,
            "denyPattern",
            crossing_pattern_offset
        )
    );
}

#[test]
fn forbidden_action_types_decode_but_are_never_admitted() {
    let active = ProfileSet::singleton(Profile::Strict);
    for (code, variant, part, index, at) in [
        (3_u64, ActionType::Approval, "action.review", 1, ACTION2_AT),
        (
            4_u64,
            ActionType::PermissionChange,
            "action.review",
            1,
            ACTION2_AT,
        ),
        (
            8_u64,
            ActionType::QuarantineDecision,
            "action.attestation",
            5,
            ACTION9_AT,
        ),
        (
            10_u64,
            ActionType::KeyChange,
            "action.attestation",
            5,
            ACTION9_AT,
        ),
    ] {
        let bytes = with_part(part, test_u(code));
        let before = bytes.clone();
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded.scopes[0].action_types[index], variant);
        assert_eq!(decoded.encode().unwrap(), bytes);
        assert_eq!(bytes, before);
        let refusal = error(ErrorLabel::InvalidValue, "scope.actionType", at);
        assert_eq!(decoded.admit(&active), Err(refusal.clone()));
        assert_eq!(decoded.admit(&active), Err(refusal));
    }
}

#[test]
fn nonzero_budgets_and_deny_round_trip_and_are_admitted() {
    let active = ProfileSet::singleton(Profile::Strict);
    let bytes = good_parts()
        .with("maxFiles", test_u(2))
        .with("maxDeletes", test_u(1))
        .with("maxBytes", test_u(4_096))
        .with("maxOperations", test_u(8))
        .with(
            "denyPatterns",
            [test_n(2), test_b(b"a"), test_b(b"b")].concat(),
        )
        .bytes();
    assert!(bytes.len() > TOTAL_LEN);
    let decoded = decode(&bytes).unwrap();
    assert_eq!(decoded.max_files, 2);
    assert_eq!(decoded.max_deletes, 1);
    assert_eq!(decoded.max_bytes, 4_096);
    assert_eq!(decoded.max_operations, 8);
    assert_eq!(decoded.deny_patterns, vec![b"a".to_vec(), b"b".to_vec()]);
    assert_eq!(decoded.encode().unwrap(), bytes);
    assert_eq!(decoded.admit(&active), Ok(()));

    let mut record = expected_record();
    record.max_files = 2;
    record.max_deletes = 1;
    record.max_bytes = 4_096;
    record.max_operations = 8;
    record.deny_patterns = vec![b"a".to_vec(), b"b".to_vec()];
    assert_eq!(record.encode().unwrap(), bytes);
    assert_eq!(record.admit(&active), Ok(()));
}

#[test]
fn manually_built_noncanonical_deny_lists_are_not_encoded_or_admitted() {
    let active = ProfileSet::singleton(Profile::Strict);
    for patterns in [
        vec![b"b".to_vec(), b"a".to_vec()],
        vec![b"a".to_vec(), b"a".to_vec()],
    ] {
        let mut record = expected_record();
        record.deny_patterns = patterns;
        let refusal = error(ErrorLabel::InvalidValue, "denyPattern", 483);
        assert_eq!(record.encode().unwrap_err(), refusal.clone());
        assert_eq!(record.admit(&active).unwrap_err(), refusal);
    }
}

#[test]
fn inactive_profile_is_never_admitted() {
    let record = decode(&good_bytes()).unwrap();
    let inactive = ProfileSet::singleton(Profile::Default);
    let refusal = error(
        ErrorLabel::NotEnabled,
        "sh.profile",
        SH_PROFILE_CONTENT_OFFSET,
    );
    assert_eq!(record.admit(&inactive), Err(refusal.clone()));
    assert_eq!(record.admit(&inactive), Err(refusal));
    assert_eq!(
        record.admit(&ProfileSet::singleton(Profile::Strict)),
        Ok(())
    );
}

#[test]
fn refusals_are_deterministic_and_do_not_change_inputs_or_records() {
    let good = good_bytes();
    let good_before = good.clone();
    let first = decode(&good);
    let second = decode(&good);
    assert_eq!(first, second);
    assert_eq!(good, good_before);

    let mut bad = good_bytes();
    bad[CTX_REPO_CONTENT] ^= 0x80;
    let bad_before = bad.clone();
    let first_error = decode(&bad).unwrap_err();
    let second_error = decode(&bad).unwrap_err();
    assert_eq!(first_error, second_error);
    assert_eq!(bad, bad_before);

    let record = expected_record();
    let record_before = record.clone();
    let inactive = ProfileSet::singleton(Profile::Default);
    let first_refusal = record.admit(&inactive).unwrap_err();
    let second_refusal = record.admit(&inactive).unwrap_err();
    assert_eq!(first_refusal, second_refusal);
    assert_eq!(record, record_before);
}

#[test]
fn every_truncation_length_is_refused_without_a_panic() {
    let good = good_bytes();
    for cut in 0..good.len() {
        let err = decode(&good[..cut]).unwrap_err();
        match err.label {
            ErrorLabel::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            ErrorLabel::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn huge_counts_and_lengths_are_refused_before_allocation() {
    for (at, field) in [
        (SH_KEY_IDS_COUNT, "sh.keyIDs"),
        (SCOPES_COUNT, "scopes"),
        (PATH_COUNT, "scope.pathPatterns"),
        (ACTION_COUNT, "scope.actionTypes"),
        (DENY_COUNT, "denyPatterns"),
    ] {
        let mut bad = good_bytes();
        write_u32(&mut bad, at, u32::MAX);
        assert_decode_error(&bad, ErrorLabel::Malformed, field, at);
    }

    for (at, field) in [
        (DELEGATOR_PREFIX, "delegator"),
        (AGENT_PUBLIC_PREFIX, "agentKey.public"),
        (RUN_ID_PREFIX, "runID"),
    ] {
        let mut bad = good_bytes();
        write_u32(&mut bad, at, u32::MAX);
        assert_decode_error(&bad, ErrorLabel::Malformed, field, at);
    }
}

#[test]
fn trailing_byte_is_refused_at_first_unconsumed_byte() {
    let mut trailing = good_bytes();
    trailing.push(0);
    assert_decode_error(&trailing, ErrorLabel::TrailingBytes, "trailing", TOTAL_LEN);
}

#[test]
fn valid_guard_path_rejects_shared_portable_aliases_and_reserved_devices() {
    for bad in [
        &b"trail "[..],
        b"src/trail /file",
        ".g\u{131}t".as_bytes(),
        b"GIT~1",
        b"ORD~1",
        ".g\u{200c}it".as_bytes(),
        ".o\u{feff}rd".as_bytes(),
        ".g\u{200c}\u{131}t".as_bytes(),
        b".g\x01it",
        b"COM0",
        b"LPT0",
        b"src/com0.txt",
        b"src/lpt0.log",
        "COM\u{b9}".as_bytes(),
        "LPT\u{b2}".as_bytes(),
        "COM\u{b3}".as_bytes(),
    ] {
        assert!(!valid_guard_path(bad, false), "path {bad:?}");
        assert!(!valid_guard_path(bad, true), "pattern {bad:?}");
    }
    assert!(valid_guard_path(b"src/lib.rs", false));
    assert!(valid_guard_path(b"src/**", true));
    assert!(valid_guard_path(b"docs/file?.md", true));
    assert!(!valid_guard_path(b"src/**", false));
}
