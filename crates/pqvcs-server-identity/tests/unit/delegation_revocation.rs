use pqvcs_server_foundation::config::ProfileSet;
use std::collections::BTreeSet;

// Feature: m4-server-core, Property AT-13/AT-C11: delegation-revocation/v1 wire codec and admission
use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_identity::delegation_revocation::{
    Ctx, DelegationRevocation, ErrorLabel, Expect, HashAlgorithm, PayloadId, RevocationReason,
    WireError, CTX_ID_LEN, SHA384_DIGEST_LEN, SHA512_DIGEST_LEN,
};
use pqvcs_server_identity::field_wire::test_b;
use pqvcs_wire_test_support::rec_codec::Parts;

const TAG_LEN: usize = 31;
const TOTAL_LEN: usize = 189;
const SHA512_TOTAL_LEN: usize = 205;
const CTX_DOMAIN_PREFIX: usize = 31;
const CTX_DOMAIN_CONTENT: usize = 35;
const CTX_JOURNAL_PREFIX: usize = 51;
const CTX_JOURNAL_CONTENT: usize = 55;
const CTX_REPO_PREFIX: usize = 71;
const CTX_REPO_CONTENT: usize = 75;
const CTX_TARGET_LOG_PREFIX: usize = 91;
const CTX_TARGET_LOG_CONTENT: usize = 95;
const CTX_POLICY_EPOCH_START: usize = 111;
const CTX_POLICY_EPOCH_AT: usize = 118;
const GRANT_ALG_PREFIX: usize = 119;
const GRANT_ALG_CONTENT: usize = 123;
const GRANT_DIGEST_PREFIX: usize = 129;
const GRANT_DIGEST_CONTENT: usize = 133;
const REASON_START: usize = 181;
const REASON_AT: usize = 188;

fn test_u(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn test_d(fill: u8) -> Vec<u8> {
    test_b(&[fill; CTX_ID_LEN])
}

fn good_parts() -> Parts {
    Parts(vec![
        ("tag", b"pqvcs/delegation-revocation/v1\0".to_vec()),
        ("ctx.domain", test_d(1)),
        ("ctx.journal", test_d(2)),
        ("ctx.repo", test_d(3)),
        ("ctx.targetLog", test_d(4)),
        ("ctx.policyEpoch", test_u(7)),
        ("grant.alg", test_b(b"sha384")),
        ("grant.digest", test_b(&[9; SHA384_DIGEST_LEN])),
        ("reason", test_u(1)),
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
        domain: [1; CTX_ID_LEN],
        journal: [2; CTX_ID_LEN],
        repo: [3; CTX_ID_LEN],
        target_log: [4; CTX_ID_LEN],
        policy_epoch: 7,
    }
}

fn grant_id() -> PayloadId {
    PayloadId {
        algorithm: HashAlgorithm::Sha384,
        digest: vec![9; SHA384_DIGEST_LEN],
    }
}

fn expect() -> Expect {
    Expect {
        ctx: ctx_value(),
        grants_in_repo: BTreeSet::from([grant_id()]),
    }
}

fn expected_record() -> DelegationRevocation {
    DelegationRevocation {
        ctx: ctx_value(),
        grant: grant_id(),
        reason: RevocationReason::Withdraw,
    }
}

fn decode(bytes: &[u8]) -> Result<DelegationRevocation, WireError> {
    DelegationRevocation::decode(bytes, &expect())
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
        0x6e, 0x2d, 0x72, 0x65, 0x76, 0x6f, 0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x2f, 0x76, 0x31,
        0x00,
    ];
    assert_eq!(&bytes[..TAG_LEN], &TAG_HEX);
    assert_eq!(bytes.len(), TOTAL_LEN);
    assert_eq!(
        &bytes[CTX_DOMAIN_PREFIX..CTX_DOMAIN_PREFIX + 4],
        &16_u32.to_be_bytes()
    );
    assert_eq!(
        &bytes[CTX_DOMAIN_CONTENT..CTX_DOMAIN_CONTENT + CTX_ID_LEN],
        &[1; CTX_ID_LEN]
    );
    assert_eq!(
        &bytes[CTX_REPO_CONTENT..CTX_REPO_CONTENT + CTX_ID_LEN],
        &[3; CTX_ID_LEN]
    );
    assert_eq!(
        &bytes[CTX_POLICY_EPOCH_START..CTX_POLICY_EPOCH_START + 8],
        &7_u64.to_be_bytes()
    );
    assert_eq!(&bytes[GRANT_ALG_CONTENT..GRANT_ALG_CONTENT + 6], b"sha384");
    assert_eq!(
        &bytes[GRANT_DIGEST_PREFIX..GRANT_DIGEST_PREFIX + 4],
        &48_u32.to_be_bytes()
    );
    assert_eq!(&bytes[REASON_START..REASON_START + 8], &1_u64.to_be_bytes());

    let record = decode(&bytes).unwrap();
    assert_eq!(record, expected_record());
    assert_eq!(record.encode().unwrap(), bytes);
    assert_eq!(
        record.admit(&ProfileSet::singleton(Profile::Strict)),
        Ok(())
    );
}

#[test]
fn sha512_id_and_admin_revoke_roundtrip() {
    let bytes = good_parts()
        .with("grant.alg", test_b(b"sha512"))
        .with("grant.digest", test_b(&[0x51; SHA512_DIGEST_LEN]))
        .with("reason", test_u(2))
        .bytes();
    assert_eq!(bytes.len(), SHA512_TOTAL_LEN);
    let sha512_id = PayloadId {
        algorithm: HashAlgorithm::Sha512,
        digest: vec![0x51; SHA512_DIGEST_LEN],
    };
    let pins = Expect {
        ctx: ctx_value(),
        grants_in_repo: BTreeSet::from([sha512_id.clone()]),
    };
    let record = DelegationRevocation::decode(&bytes, &pins).unwrap();
    assert_eq!(record.grant, sha512_id);
    assert_eq!(record.reason, RevocationReason::AdminRevoke);
    assert_eq!(record.encode().unwrap(), bytes);
}

#[test]
fn near_miss_tags_are_unknown_record_at_zero() {
    for tag in [
        &b"pqvcs/delegation-revocation/v2\0"[..],
        b"pqvcs/Delegation-revocation/v1\0",
        b"pqvcs/delegation-revocation/v1x",
        b"pqvcs/delegation-revocation/v9\0",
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
fn ctx_scope_negatives_have_exact_positions() {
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
}

#[test]
fn ctx_width_and_length_negatives_have_exact_positions() {
    for (part, prefix, field) in [
        ("ctx.domain", CTX_DOMAIN_PREFIX, "ctx.domain"),
        ("ctx.journal", CTX_JOURNAL_PREFIX, "ctx.journal"),
        ("ctx.repo", CTX_REPO_PREFIX, "ctx.repo"),
        ("ctx.targetLog", CTX_TARGET_LOG_PREFIX, "ctx.targetLog"),
    ] {
        assert_decode_error(
            &with_part(part, test_b(&[7; CTX_ID_LEN - 1])),
            ErrorLabel::Malformed,
            field,
            prefix,
        );
    }
    assert_decode_error(
        &with_part("ctx.repo", test_b(&[])),
        ErrorLabel::Malformed,
        "ctx.repo",
        CTX_REPO_PREFIX,
    );

    let mut huge_domain = good_bytes();
    write_u32(&mut huge_domain, CTX_DOMAIN_PREFIX, u32::MAX);
    assert_decode_error(
        &huge_domain,
        ErrorLabel::Malformed,
        "ctx.domain",
        CTX_DOMAIN_PREFIX,
    );
}

#[test]
fn grant_algorithm_and_digest_negatives_have_exact_positions() {
    for algorithm in [&b"sha256"[..], b"SHA384", b"sha384\0"] {
        assert_decode_error(
            &with_part("grant.alg", test_b(algorithm)),
            ErrorLabel::InvalidValue,
            "grant.alg",
            GRANT_ALG_CONTENT,
        );
    }

    for width in [SHA384_DIGEST_LEN - 1, SHA384_DIGEST_LEN + 1] {
        assert_decode_error(
            &with_part("grant.digest", test_b(&vec![9; width])),
            ErrorLabel::Malformed,
            "grant.digest",
            GRANT_DIGEST_PREFIX,
        );
    }

    let mut huge_digest = good_bytes();
    write_u32(&mut huge_digest, GRANT_DIGEST_PREFIX, u32::MAX);
    assert_decode_error(
        &huge_digest,
        ErrorLabel::Malformed,
        "grant.digest",
        GRANT_DIGEST_PREFIX,
    );
}

#[test]
fn grant_outside_the_repository_is_scope_mismatch() {
    let mut foreign = good_bytes();
    foreign[GRANT_DIGEST_CONTENT] ^= 0x80;
    assert_decode_error(
        &foreign,
        ErrorLabel::ScopeMismatch,
        "grant",
        GRANT_ALG_CONTENT,
    );

    let sha512_foreign = good_parts()
        .with("grant.alg", test_b(b"sha512"))
        .with("grant.digest", test_b(&[0x51; SHA512_DIGEST_LEN]))
        .bytes();
    assert_decode_error(
        &sha512_foreign,
        ErrorLabel::ScopeMismatch,
        "grant",
        GRANT_ALG_CONTENT,
    );
}

#[test]
fn reason_and_trailing_negatives_have_exact_positions() {
    for code in [0_u64, 3, u64::MAX] {
        let mut bad = good_bytes();
        write_u64(&mut bad, REASON_START, code);
        assert_decode_error(&bad, ErrorLabel::InvalidValue, "reason", REASON_AT);
    }

    let mut trailing = good_bytes();
    trailing.push(0);
    assert_decode_error(&trailing, ErrorLabel::TrailingBytes, "trailing", TOTAL_LEN);
}

#[test]
fn every_truncation_length_is_refused_without_a_panic() {
    let good = good_bytes();
    for cut in 0..good.len() {
        let err = decode(&good[..cut]).unwrap_err();
        match err.label {
            ErrorLabel::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            ErrorLabel::Malformed => assert!(err.offset < cut, "cut {cut}: {err:?}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn huge_lengths_are_refused_before_allocation() {
    let mut tiny = b"pqvcs/delegation-revocation/v1\0".to_vec();
    tiny.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_decode_error(
        &tiny,
        ErrorLabel::Malformed,
        "ctx.domain",
        CTX_DOMAIN_PREFIX,
    );

    let mut huge_algorithm = good_bytes();
    write_u32(&mut huge_algorithm, GRANT_ALG_PREFIX, u32::MAX);
    assert_decode_error(
        &huge_algorithm,
        ErrorLabel::Malformed,
        "grant.alg",
        GRANT_ALG_PREFIX,
    );

    let mut huge_digest = good_bytes();
    write_u32(&mut huge_digest, GRANT_DIGEST_PREFIX, u32::MAX);
    assert_decode_error(
        &huge_digest,
        ErrorLabel::Malformed,
        "grant.digest",
        GRANT_DIGEST_PREFIX,
    );
}

#[test]
fn encoder_and_admission_refuse_a_bad_digest_width() {
    let active = ProfileSet::singleton(Profile::Strict);
    let mut record = expected_record();
    record.grant.digest = vec![9; SHA384_DIGEST_LEN - 1];
    let refusal = error(ErrorLabel::Malformed, "grant.digest", GRANT_DIGEST_PREFIX);
    assert_eq!(record.encode(), Err(refusal.clone()));
    assert_eq!(record.admit(&active), Err(refusal.clone()));
    assert_eq!(record.admit(&active), Err(refusal));
}

#[test]
fn no_signed_header_means_admission_is_profile_independent_for_core() {
    let record = decode(&good_bytes()).unwrap();
    assert_eq!(
        record.admit(&ProfileSet::singleton(Profile::Strict)),
        Ok(())
    );
    assert_eq!(
        record.admit(&ProfileSet::singleton(Profile::Default)),
        Ok(())
    );
    assert_eq!(record.admit(&ProfileSet::all()), Ok(()));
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
    bad[GRANT_DIGEST_CONTENT] ^= 0x80;
    let bad_before = bad.clone();
    let first_error = decode(&bad).unwrap_err();
    let second_error = decode(&bad).unwrap_err();
    assert_eq!(first_error, second_error);
    assert_eq!(bad, bad_before);

    let mut record = expected_record();
    record.grant.digest = vec![9; SHA384_DIGEST_LEN - 1];
    let record_before = record.clone();
    let active = ProfileSet::singleton(Profile::Default);
    let first_refusal = record.admit(&active).unwrap_err();
    let second_refusal = record.admit(&active).unwrap_err();
    assert_eq!(first_refusal, second_refusal);
    assert_eq!(record, record_before);
}

#[test]
fn wire_errors_map_to_the_nearest_domain_refusal() {
    for (field, reason) in [
        ("ctx.domain", RefusalReason::AuthorityDomainMismatch),
        ("ctx.repo", RefusalReason::RepoLogMismatch),
        ("grant", RefusalReason::RepoLogMismatch),
        ("ctx.journal", RefusalReason::LogIdMismatch),
        ("ctx.targetLog", RefusalReason::LogIdMismatch),
        ("ctx.policyEpoch", RefusalReason::AuthorityEraMismatch),
    ] {
        assert_eq!(
            DomainError::from(error(ErrorLabel::ScopeMismatch, field, 0)),
            DomainError::refused(reason)
        );
    }
    for label in [
        ErrorLabel::UnknownRecord,
        ErrorLabel::Truncated,
        ErrorLabel::TrailingBytes,
        ErrorLabel::Malformed,
        ErrorLabel::InvalidValue,
    ] {
        assert_eq!(
            DomainError::from(error(label, "reason", 0)),
            DomainError::refused(RefusalReason::MalformedInput)
        );
    }
    assert_eq!(
        DomainError::from(error(ErrorLabel::NotEnabled, "tag", 0)),
        DomainError::refused(RefusalReason::CapabilityUnavailable)
    );
}
