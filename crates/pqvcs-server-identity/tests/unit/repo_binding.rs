use pqvcs_server_foundation::config::ProfileSet;

// Feature: m4-server-core, Property AT-13/AT-C11: repo-binding/v1 wire codec and admission
use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_identity::field_wire::test_b;
use pqvcs_server_identity::repo_binding::{
    Ctx, ErrorLabel, Expect, HashAlgorithm, PayloadId, RepoBinding, WireError, CTX_ID_LEN, K_LEN,
    SHA384_DIGEST_LEN, SHA512_DIGEST_LEN,
};
use pqvcs_wire_test_support::rec_codec::Parts;

const TAG_LEN: usize = 22;
const TOTAL_LEN: usize = 279;
const SHA512_TOTAL_LEN: usize = 295;
const CTX_DOMAIN_PREFIX: usize = 22;
const CTX_DOMAIN_CONTENT: usize = 26;
const CTX_JOURNAL_PREFIX: usize = 42;
const CTX_JOURNAL_CONTENT: usize = 46;
const CTX_REPO_PREFIX: usize = 62;
const CTX_REPO_CONTENT: usize = 66;
const CTX_TARGET_LOG_PREFIX: usize = 82;
const CTX_TARGET_LOG_CONTENT: usize = 86;
const CTX_POLICY_EPOCH_START: usize = 102;
const CTX_POLICY_EPOCH_AT: usize = 109;
const HOME_PREFIX: usize = 110;
const HOME_CONTENT: usize = 114;
const OWNER_PREFIX: usize = 130;
const TEMPLATE_ALG_PREFIX: usize = 150;
const TEMPLATE_ALG_CONTENT: usize = 154;
const TEMPLATE_DIGEST_PREFIX: usize = 160;
const TEMPLATE_DIGEST_CONTENT: usize = 164;
const REGION_PREFIX: usize = 212;
const REGION_CONTENT: usize = 216;
const CERT_PREFIX: usize = 227;

fn test_u(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn test_d(fill: u8) -> Vec<u8> {
    test_b(&[fill; CTX_ID_LEN])
}

fn test_k(fill: u8) -> Vec<u8> {
    test_b(&[fill; K_LEN])
}

fn good_parts() -> Parts {
    Parts(vec![
        ("tag", b"pqvcs/repo-binding/v1\0".to_vec()),
        ("ctx.domain", test_d(1)),
        ("ctx.journal", test_d(2)),
        ("ctx.repo", test_d(3)),
        ("ctx.targetLog", test_d(4)),
        ("ctx.policyEpoch", test_u(7)),
        ("home", test_d(1)),
        ("owner", test_d(5)),
        ("template.alg", test_b(b"sha384")),
        ("template.digest", test_b(&[9; SHA384_DIGEST_LEN])),
        ("region", test_b(b"test-region")),
        ("cert", test_k(0xce)),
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

fn template_id() -> PayloadId {
    PayloadId {
        algorithm: HashAlgorithm::Sha384,
        digest: vec![9; SHA384_DIGEST_LEN],
    }
}

fn expect() -> Expect {
    Expect {
        ctx: ctx_value(),
        genesis_template: template_id(),
        genesis_region: b"test-region".to_vec(),
        repo_already_bound: false,
        target_log_already_bound: false,
    }
}

fn expected_record() -> RepoBinding {
    RepoBinding {
        ctx: ctx_value(),
        home: [1; CTX_ID_LEN],
        owner: [5; CTX_ID_LEN],
        template: template_id(),
        region: b"test-region".to_vec(),
        cert: [0xce; K_LEN],
    }
}

fn decode(bytes: &[u8]) -> Result<RepoBinding, WireError> {
    RepoBinding::decode(bytes, &expect())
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

fn expected_truncation_error(parts: &Parts, cut: usize) -> WireError {
    let mut start = 0usize;
    for (field, bytes) in &parts.0 {
        let end = start + bytes.len();
        if cut < end {
            if *field == "tag" || *field == "ctx.policyEpoch" {
                return error(ErrorLabel::Truncated, field, cut);
            }
            let content = start + 4;
            if cut < content {
                return error(ErrorLabel::Truncated, field, cut);
            }
            return error(ErrorLabel::Malformed, field, start);
        }
        start = end;
    }
    panic!("cut {cut} is outside the valid vector");
}

#[test]
fn positive_vector_decodes_and_reencodes_byte_for_byte() {
    let bytes = good_bytes();
    const TAG_HEX: [u8; TAG_LEN] = [
        0x70, 0x71, 0x76, 0x63, 0x73, 0x2f, 0x72, 0x65, 0x70, 0x6f, 0x2d, 0x62, 0x69, 0x6e, 0x64,
        0x69, 0x6e, 0x67, 0x2f, 0x76, 0x31, 0x00,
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
    assert_eq!(
        &bytes[HOME_CONTENT..HOME_CONTENT + CTX_ID_LEN],
        &[1; CTX_ID_LEN]
    );
    assert_eq!(
        &bytes[TEMPLATE_ALG_CONTENT..TEMPLATE_ALG_CONTENT + 6],
        b"sha384"
    );
    assert_eq!(
        &bytes[TEMPLATE_DIGEST_PREFIX..TEMPLATE_DIGEST_PREFIX + 4],
        &48_u32.to_be_bytes()
    );
    assert_eq!(&bytes[REGION_CONTENT..REGION_CONTENT + 11], b"test-region");

    let record = decode(&bytes).unwrap();
    assert_eq!(record, expected_record());
    assert_eq!(record.encode().unwrap(), bytes);
    assert_eq!(
        record.admit(&ProfileSet::singleton(Profile::Strict)),
        Ok(())
    );
}

#[test]
fn sha512_template_id_roundtrips_byte_for_byte() {
    let bytes = good_parts()
        .with("template.alg", test_b(b"sha512"))
        .with("template.digest", test_b(&[0x51; SHA512_DIGEST_LEN]))
        .bytes();
    assert_eq!(bytes.len(), SHA512_TOTAL_LEN);
    let sha512_id = PayloadId {
        algorithm: HashAlgorithm::Sha512,
        digest: vec![0x51; SHA512_DIGEST_LEN],
    };
    let pins = Expect {
        genesis_template: sha512_id.clone(),
        ..expect()
    };
    let record = RepoBinding::decode(&bytes, &pins).unwrap();
    assert_eq!(record.template, sha512_id);
    assert_eq!(record.encode().unwrap(), bytes);
}

#[test]
fn near_miss_tags_are_unknown_record_at_zero() {
    for tag in [
        &b"pqvcs/repo-binding/v2\0"[..],
        b"pqvcs/Repo-binding/v1\0",
        b"pqvcs/repo-binding/v1x",
        b"pqvcs/repo-binding/v9\0",
    ] {
        assert_eq!(tag.len(), TAG_LEN);
        assert_decode_error(
            &with_part("tag", tag.to_vec()),
            ErrorLabel::UnknownRecord,
            "tag",
            0,
        );
    }
    assert_decode_error(
        &with_part("tag", b"pqvcs/repo-binding/v01\0".to_vec()),
        ErrorLabel::UnknownRecord,
        "tag",
        0,
    );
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
fn second_binding_for_repo_or_log_is_invalid_value() {
    let bytes = good_bytes();
    let repo_pins = Expect {
        repo_already_bound: true,
        ..expect()
    };
    assert_eq!(
        RepoBinding::decode(&bytes, &repo_pins),
        Err(error(
            ErrorLabel::InvalidValue,
            "ctx.repo",
            CTX_REPO_CONTENT
        ))
    );

    let log_pins = Expect {
        target_log_already_bound: true,
        ..expect()
    };
    assert_eq!(
        RepoBinding::decode(&bytes, &log_pins),
        Err(error(
            ErrorLabel::InvalidValue,
            "ctx.targetLog",
            CTX_TARGET_LOG_CONTENT,
        ))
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
fn home_and_owner_negatives_have_exact_positions() {
    let mut foreign_home = good_bytes();
    foreign_home[HOME_CONTENT] ^= 0x80;
    assert_decode_error(
        &foreign_home,
        ErrorLabel::ScopeMismatch,
        "home",
        HOME_CONTENT,
    );
    assert_decode_error(
        &with_part("home", test_b(&[1; CTX_ID_LEN - 1])),
        ErrorLabel::Malformed,
        "home",
        HOME_PREFIX,
    );
    assert_decode_error(
        &with_part("owner", test_b(&[5; CTX_ID_LEN + 1])),
        ErrorLabel::Malformed,
        "owner",
        OWNER_PREFIX,
    );
}

#[test]
fn template_algorithm_and_digest_negatives_have_exact_positions() {
    for algorithm in [&b"sha256"[..], b"SHA384", b"sha384\0"] {
        assert_decode_error(
            &with_part("template.alg", test_b(algorithm)),
            ErrorLabel::InvalidValue,
            "template.alg",
            TEMPLATE_ALG_CONTENT,
        );
    }

    let mut mismatched = good_bytes();
    mismatched[TEMPLATE_DIGEST_CONTENT] ^= 0x80;
    assert_decode_error(
        &mismatched,
        ErrorLabel::ScopeMismatch,
        "template",
        TEMPLATE_ALG_CONTENT,
    );

    let sha512_foreign = good_parts()
        .with("template.alg", test_b(b"sha512"))
        .with("template.digest", test_b(&[0x51; SHA512_DIGEST_LEN]))
        .bytes();
    assert_decode_error(
        &sha512_foreign,
        ErrorLabel::ScopeMismatch,
        "template",
        TEMPLATE_ALG_CONTENT,
    );

    for width in [SHA384_DIGEST_LEN - 1, SHA384_DIGEST_LEN + 1] {
        assert_decode_error(
            &with_part("template.digest", test_b(&vec![9; width])),
            ErrorLabel::Malformed,
            "template.digest",
            TEMPLATE_DIGEST_PREFIX,
        );
    }

    let mut huge_alg = good_bytes();
    write_u32(&mut huge_alg, TEMPLATE_ALG_PREFIX, u32::MAX);
    assert_decode_error(
        &huge_alg,
        ErrorLabel::Malformed,
        "template.alg",
        TEMPLATE_ALG_PREFIX,
    );
    let mut huge_digest = good_bytes();
    write_u32(&mut huge_digest, TEMPLATE_DIGEST_PREFIX, u32::MAX);
    assert_decode_error(
        &huge_digest,
        ErrorLabel::Malformed,
        "template.digest",
        TEMPLATE_DIGEST_PREFIX,
    );
}

#[test]
fn region_and_cert_negatives_have_exact_positions() {
    let mut wrong_region = good_bytes();
    wrong_region[REGION_CONTENT] ^= 0x80;
    assert_decode_error(
        &wrong_region,
        ErrorLabel::ScopeMismatch,
        "region",
        REGION_CONTENT,
    );
    assert_decode_error(
        &with_part("region", test_b(b"other-region")),
        ErrorLabel::ScopeMismatch,
        "region",
        REGION_CONTENT,
    );

    let mut huge_region = good_bytes();
    write_u32(&mut huge_region, REGION_PREFIX, u32::MAX);
    assert_decode_error(&huge_region, ErrorLabel::Malformed, "region", REGION_PREFIX);

    for width in [K_LEN - 1, K_LEN + 1] {
        assert_decode_error(
            &with_part("cert", test_b(&vec![0xce; width])),
            ErrorLabel::Malformed,
            "cert",
            CERT_PREFIX,
        );
    }
}

#[test]
fn trailing_byte_is_refused_at_first_unconsumed_byte() {
    let mut trailing = good_bytes();
    trailing.push(0);
    assert_decode_error(&trailing, ErrorLabel::TrailingBytes, "trailing", TOTAL_LEN);
}

#[test]
fn every_truncation_length_has_the_exact_prescribed_error() {
    let parts = good_parts();
    let good = parts.bytes();
    for cut in 0..good.len() {
        assert_eq!(
            decode(&good[..cut]),
            Err(expected_truncation_error(&parts, cut)),
            "cut {cut}"
        );
    }
}

#[test]
fn huge_lengths_are_refused_before_allocation() {
    let mut tiny = b"pqvcs/repo-binding/v1\0".to_vec();
    tiny.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_decode_error(
        &tiny,
        ErrorLabel::Malformed,
        "ctx.domain",
        CTX_DOMAIN_PREFIX,
    );

    for (at, field) in [
        (CTX_DOMAIN_PREFIX, "ctx.domain"),
        (CTX_JOURNAL_PREFIX, "ctx.journal"),
        (CTX_REPO_PREFIX, "ctx.repo"),
        (CTX_TARGET_LOG_PREFIX, "ctx.targetLog"),
        (HOME_PREFIX, "home"),
        (OWNER_PREFIX, "owner"),
        (TEMPLATE_ALG_PREFIX, "template.alg"),
        (TEMPLATE_DIGEST_PREFIX, "template.digest"),
        (REGION_PREFIX, "region"),
        (CERT_PREFIX, "cert"),
    ] {
        let mut bad = good_bytes();
        write_u32(&mut bad, at, u32::MAX);
        assert_decode_error(&bad, ErrorLabel::Malformed, field, at);
    }
}

#[test]
fn encoder_and_admission_refuse_a_bad_digest_width() {
    let active = ProfileSet::singleton(Profile::Strict);
    let mut record = expected_record();
    record.template.digest = vec![9; SHA384_DIGEST_LEN - 1];
    let refusal = error(
        ErrorLabel::Malformed,
        "template.digest",
        TEMPLATE_DIGEST_PREFIX,
    );
    assert_eq!(record.encode(), Err(refusal.clone()));
    assert_eq!(record.admit(&active), Err(refusal.clone()));
    assert_eq!(record.admit(&active), Err(refusal));
}

#[test]
fn encoder_and_admission_refuse_a_foreign_home() {
    let active = ProfileSet::singleton(Profile::Strict);
    let mut record = expected_record();
    record.home = [8; CTX_ID_LEN];
    let refusal = error(ErrorLabel::ScopeMismatch, "home", HOME_CONTENT);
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
    bad[REGION_CONTENT] ^= 0x80;
    let bad_before = bad.clone();
    let first_error = decode(&bad).unwrap_err();
    let second_error = decode(&bad).unwrap_err();
    assert_eq!(first_error, second_error);
    assert_eq!(bad, bad_before);

    let mut record = expected_record();
    record.template.digest = vec![9; SHA384_DIGEST_LEN - 1];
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
        ("home", RefusalReason::AuthorityDomainMismatch),
        ("ctx.repo", RefusalReason::RepoLogMismatch),
        ("ctx.journal", RefusalReason::LogIdMismatch),
        ("ctx.targetLog", RefusalReason::LogIdMismatch),
        ("ctx.policyEpoch", RefusalReason::AuthorityEraMismatch),
        ("template", RefusalReason::GenesisPinMismatch),
        ("region", RefusalReason::GenesisPinMismatch),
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
            DomainError::from(error(label, "cert", 0)),
            DomainError::refused(RefusalReason::MalformedInput)
        );
    }
    assert_eq!(
        DomainError::from(error(ErrorLabel::NotEnabled, "tag", 0)),
        DomainError::refused(RefusalReason::CapabilityUnavailable)
    );
}
