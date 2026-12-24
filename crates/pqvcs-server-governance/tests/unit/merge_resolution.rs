const SH_PROFILE_CONTENT_OFFSET: usize = 30;
use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::config::ProfileSet;

// Feature: m4-server-core, Property AT-13/AT-C11: merge-resolution/v1 positive and single-field negatives
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_governance::merge_resolution::{
    Ctx, ErrorLabel, Expect, HashAlgorithm, MergeMode, MergeResolution, ObjectId,
    SignatureAlgorithm, SignedHeader, WireError, CTX_ID_LEN, KEY_ID_LEN, MAX_PATH_BYTES,
    MAX_RECORD_BYTES, SHA384_DIGEST_LEN, SHA512_DIGEST_LEN, TAG,
};
use pqvcs_server_identity::field_wire::{test_b, MIN_KEY_ID_ITEM_LEN};
use pqvcs_wire_test_support::rec_codec::Parts;

const TAG_LEN: usize = 26;
const SH_PROFILE_PREFIX: usize = 26;
const SH_PROFILE_CONTENT: usize = 30;
const SH_ALGORITHM_PREFIX: usize = 53;
const SH_ALGORITHM_CONTENT: usize = 57;
const SH_KEY_IDS_PREFIX: usize = 66;
const SH_KEY_ID_PREFIX: usize = 70;
const CTX_DOMAIN_PREFIX: usize = 122;
const CTX_DOMAIN_CONTENT: usize = 126;
const CTX_JOURNAL_PREFIX: usize = 142;
const CTX_JOURNAL_CONTENT: usize = 146;
const CTX_REPO_PREFIX: usize = 162;
const CTX_REPO_CONTENT: usize = 166;
const CTX_TARGET_LOG_PREFIX: usize = 182;
const CTX_TARGET_LOG_CONTENT: usize = 186;
const CTX_POLICY_EPOCH_START: usize = 202;
const CTX_POLICY_EPOCH_AT: usize = 209;
const CONFLICT_ALG_PREFIX: usize = 210;
const CONFLICT_ALG_CONTENT: usize = 214;
const CONFLICT_DIGEST_PREFIX: usize = 220;
const PATH_PREFIX: usize = 272;
const PATH_CONTENT: usize = 276;
const MODE_START: usize = 285;
const MODE_AT: usize = 292;
const OBJECT_DIGEST_PREFIX: usize = 293;
const OBJECT_DIGEST_CONTENT: usize = 297;
const TOTAL_LEN: usize = 345;

fn test_n(value: usize) -> Vec<u8> {
    u32::try_from(value).unwrap().to_be_bytes().to_vec()
}

fn test_u(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn test_d(fill: u8) -> Vec<u8> {
    test_b(&[fill; CTX_ID_LEN])
}

fn test_k(fill: u8) -> Vec<u8> {
    test_b(&[fill; KEY_ID_LEN])
}

fn parts() -> Parts {
    Parts(vec![
        ("tag", b"pqvcs/merge-resolution/v1\0".to_vec()),
        ("sh.profile", test_b(b"pqvcs-profile-strict-v1")),
        ("sh.algorithm", test_b(b"ML-DSA-87")),
        ("sh.keyIDs", test_n(1)),
        ("sh.keyID", test_k(0x11)),
        ("ctx.domain", test_d(1)),
        ("ctx.journal", test_d(2)),
        ("ctx.repo", test_d(3)),
        ("ctx.targetLog", test_d(4)),
        ("ctx.policyEpoch", test_u(7)),
        ("conflict.alg", test_b(b"sha384")),
        ("conflict.digest", test_b(&[6; SHA384_DIGEST_LEN])),
        ("path", test_b(b"src/a.txt")),
        ("mode", test_u(1)),
        ("objectDigest", test_b(&[8; SHA384_DIGEST_LEN])),
    ])
}

fn composite_parts() -> Parts {
    let mut key_ids = test_k(0x21);
    key_ids.extend_from_slice(&test_k(0x22));
    parts()
        .with("sh.profile", test_b(b"pqvcs-profile-default-v1"))
        .with("sh.algorithm", test_b(b"id-MLDSA87-ECDSA-P384-SHA512"))
        .with("sh.keyIDs", test_n(2))
        .with("sh.keyID", key_ids)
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

fn conflict_id() -> ObjectId {
    ObjectId {
        algorithm: HashAlgorithm::Sha384,
        digest: vec![6; SHA384_DIGEST_LEN],
    }
}

fn expect() -> Expect {
    Expect {
        ctx: ctx_value(),
        conflict: conflict_id(),
        path: b"src/a.txt".to_vec(),
        chosen_mode: MergeMode::Blob,
        chosen_object_digest: vec![8; SHA384_DIGEST_LEN],
    }
}

fn expected_record() -> MergeResolution {
    MergeResolution {
        signed_header: SignedHeader {
            profile: Profile::Strict,
            algorithm: SignatureAlgorithm::MlDsa87,
            key_ids: vec![[0x11; KEY_ID_LEN]],
        },
        ctx: ctx_value(),
        conflict: conflict_id(),
        path: b"src/a.txt".to_vec(),
        mode: MergeMode::Blob,
        object_digest: vec![8; SHA384_DIGEST_LEN],
    }
}

fn decode_parts(parts: &Parts) -> Result<MergeResolution, WireError> {
    MergeResolution::decode(&parts.bytes(), &expect())
}

fn decode_with(bytes: &[u8], pins: &Expect) -> Result<MergeResolution, WireError> {
    MergeResolution::decode(bytes, pins)
}

fn error(label: ErrorLabel, field: &'static str, offset: usize) -> WireError {
    WireError::new(label, field, offset)
}

fn assert_error(parts: &Parts, label: ErrorLabel, field: &'static str, offset: usize) {
    assert_eq!(decode_parts(parts), Err(error(label, field, offset)));
}

fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

fn max_w3_path() -> Vec<u8> {
    let segment = vec![b'a'; 240];
    let mut path = Vec::new();
    for index in 0..17 {
        if index != 0 {
            path.push(b'/');
        }
        path.extend_from_slice(&segment);
    }
    path
}

fn expected_truncation_error(parts: &Parts, cut: usize) -> WireError {
    let key_count_at = parts.at("sh.keyIDs");
    let first_key_at = parts.at("sh.keyID");
    let minimum_list_end = first_key_at + MIN_KEY_ID_ITEM_LEN;
    if cut >= first_key_at && cut < minimum_list_end {
        return error(ErrorLabel::Malformed, "sh.keyIDs", key_count_at);
    }

    let mut start = 0usize;
    for (field, bytes) in &parts.0 {
        let field: &'static str = field;
        let end = start + bytes.len();
        if cut < end {
            if field == "tag" || matches!(field, "sh.keyIDs" | "ctx.policyEpoch" | "mode") {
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
    let p = parts();
    let bytes = p.bytes();
    const TAG_HEX: [u8; TAG_LEN] = [
        0x70, 0x71, 0x76, 0x63, 0x73, 0x2f, 0x6d, 0x65, 0x72, 0x67, 0x65, 0x2d, 0x72, 0x65, 0x73,
        0x6f, 0x6c, 0x75, 0x74, 0x69, 0x6f, 0x6e, 0x2f, 0x76, 0x31, 0x00,
    ];
    assert_eq!(TAG.len(), TAG_LEN);
    assert_eq!(&bytes[..TAG_LEN], &TAG_HEX);
    assert_eq!(p.at("ctx.domain"), CTX_DOMAIN_PREFIX);
    assert_eq!(p.at("conflict.alg"), CONFLICT_ALG_PREFIX);
    assert_eq!(p.at("path"), PATH_PREFIX);
    assert_eq!(p.at("mode"), MODE_START);
    assert_eq!(p.at("objectDigest"), OBJECT_DIGEST_PREFIX);
    assert_eq!(bytes.len(), TOTAL_LEN);
    assert_eq!(
        &bytes[CTX_POLICY_EPOCH_START..CTX_POLICY_EPOCH_START + 8],
        &7_u64.to_be_bytes()
    );
    assert_eq!(
        &bytes[CONFLICT_ALG_CONTENT..CONFLICT_ALG_CONTENT + 6],
        b"sha384"
    );
    assert_eq!(
        &bytes[OBJECT_DIGEST_PREFIX..OBJECT_DIGEST_PREFIX + 4],
        &48_u32.to_be_bytes()
    );

    let record = decode_parts(&p).unwrap();
    assert_eq!(record, expected_record());
    assert_eq!(record.encode().unwrap(), bytes);
    assert_eq!(
        record.admit(&ProfileSet::singleton(Profile::Strict)),
        Ok(())
    );
}

#[test]
fn all_modes_roundtrip_in_their_canonical_digest_shape() {
    for (mode, digest) in [
        (MergeMode::AbsentEmpty, &b""[..]),
        (MergeMode::Blob, &[8; SHA384_DIGEST_LEN]),
        (MergeMode::Executable, &[8; SHA384_DIGEST_LEN]),
        (MergeMode::Symlink, &[8; SHA384_DIGEST_LEN]),
        (MergeMode::Gitlink, &[8; SHA384_DIGEST_LEN]),
        (MergeMode::Directory, &[8; SHA384_DIGEST_LEN]),
    ] {
        let p = parts()
            .with("mode", test_u(mode.code()))
            .with("objectDigest", test_b(digest));
        let pins = Expect {
            chosen_mode: mode,
            chosen_object_digest: digest.to_vec(),
            ..expect()
        };
        let record = decode_with(&p.bytes(), &pins).unwrap();
        assert_eq!(record.mode, mode);
        assert_eq!(record.object_digest, digest);
        assert_eq!(record.encode().unwrap(), p.bytes());
    }
}

#[test]
fn composite_header_sha512_conflict_and_maximum_path_roundtrip() {
    let composite = composite_parts();
    let record = decode_parts(&composite).unwrap();
    assert_eq!(record.signed_header.profile, Profile::Default);
    assert_eq!(record.signed_header.key_ids.len(), 2);
    assert_eq!(record.encode().unwrap(), composite.bytes());
    assert_eq!(
        record.admit(&ProfileSet::singleton(Profile::Default)),
        Ok(())
    );

    let wide = parts()
        .with("conflict.alg", test_b(b"sha512"))
        .with("conflict.digest", test_b(&[0x51; SHA512_DIGEST_LEN]));
    let wide_pins = Expect {
        conflict: ObjectId {
            algorithm: HashAlgorithm::Sha512,
            digest: vec![0x51; SHA512_DIGEST_LEN],
        },
        ..expect()
    };
    let record = decode_with(&wide.bytes(), &wide_pins).unwrap();
    assert_eq!(record.conflict.algorithm, HashAlgorithm::Sha512);
    assert_eq!(record.encode().unwrap(), wide.bytes());

    let long_path = max_w3_path();
    assert_eq!(long_path.len(), MAX_PATH_BYTES);
    let long = parts().with("path", test_b(&long_path));
    let long_pins = Expect {
        path: long_path.clone(),
        ..expect()
    };
    let record = decode_with(&long.bytes(), &long_pins).unwrap();
    assert_eq!(record.path, long_path);
    assert_eq!(record.encode().unwrap(), long.bytes());
}

#[test]
fn near_miss_tags_are_unknown_record_at_zero() {
    for tag in [
        &b"pqvcs/merge-resolution/v2\0"[..],
        b"pqvcs/Merge-resolution/v1\0",
        b"pqvcs/merge-resolution/v1x",
        b"pqvcs/merge-resolution/v01",
    ] {
        assert_eq!(tag.len(), TAG.len());
        assert_error(
            &parts().with("tag", tag.to_vec()),
            ErrorLabel::UnknownRecord,
            "tag",
            0,
        );
    }
}

#[test]
fn signed_header_field_negatives_have_exact_positions() {
    let p = parts();
    assert_error(
        &p.with("sh.profile", test_b(b"pqvcs-profile-unknown")),
        ErrorLabel::InvalidValue,
        "sh.profile",
        SH_PROFILE_CONTENT,
    );
    assert_error(
        &p.with("sh.algorithm", test_b(b"ML-DSA-88")),
        ErrorLabel::InvalidValue,
        "sh.algorithm",
        SH_ALGORITHM_CONTENT,
    );
    assert_error(
        &p.with("sh.algorithm", test_b(b"id-MLDSA87-ECDSA-P384-SHA512")),
        ErrorLabel::InvalidValue,
        "sh.algorithm",
        SH_ALGORITHM_CONTENT,
    );
    assert_error(
        &p.with("sh.keyIDs", test_n(2)),
        ErrorLabel::InvalidValue,
        "sh.keyIDs",
        SH_KEY_IDS_PREFIX,
    );
    assert_error(
        &p.with("sh.keyID", test_b(&[0x11; KEY_ID_LEN - 1])),
        ErrorLabel::Malformed,
        "sh.keyID",
        SH_KEY_ID_PREFIX,
    );

    let mut duplicate_keys = test_k(0x21);
    duplicate_keys.extend_from_slice(&test_k(0x21));
    let duplicate = composite_parts().with("sh.keyID", duplicate_keys);
    let second_content = duplicate.at("sh.keyID") + 52 + 4;
    assert_error(
        &duplicate,
        ErrorLabel::InvalidValue,
        "sh.keyID",
        second_content,
    );
}

#[test]
fn ctx_field_negatives_have_exact_positions() {
    let p = parts();
    for (part, prefix, content, field) in [
        (
            "ctx.domain",
            CTX_DOMAIN_PREFIX,
            CTX_DOMAIN_CONTENT,
            "ctx.domain",
        ),
        (
            "ctx.journal",
            CTX_JOURNAL_PREFIX,
            CTX_JOURNAL_CONTENT,
            "ctx.journal",
        ),
        ("ctx.repo", CTX_REPO_PREFIX, CTX_REPO_CONTENT, "ctx.repo"),
        (
            "ctx.targetLog",
            CTX_TARGET_LOG_PREFIX,
            CTX_TARGET_LOG_CONTENT,
            "ctx.targetLog",
        ),
    ] {
        assert_error(
            &p.with(part, test_d(9)),
            ErrorLabel::ScopeMismatch,
            field,
            content,
        );
        assert_error(
            &p.with(part, test_b(&[7; CTX_ID_LEN - 1])),
            ErrorLabel::Malformed,
            field,
            prefix,
        );
    }
    assert_error(
        &p.with("ctx.repo", test_b(&[])),
        ErrorLabel::Malformed,
        "ctx.repo",
        CTX_REPO_PREFIX,
    );
    assert_error(
        &p.with("ctx.policyEpoch", test_u(8)),
        ErrorLabel::ScopeMismatch,
        "ctx.policyEpoch",
        CTX_POLICY_EPOCH_AT,
    );
}

#[test]
fn conflict_negatives_and_stale_resolution_have_exact_positions() {
    let p = parts();
    for algorithm in [&b"sha256"[..], b"SHA384", b"sha384\0"] {
        assert_error(
            &p.with("conflict.alg", test_b(algorithm)),
            ErrorLabel::InvalidValue,
            "conflict.alg",
            CONFLICT_ALG_CONTENT,
        );
    }
    for width in [SHA384_DIGEST_LEN - 1, SHA384_DIGEST_LEN + 1] {
        assert_error(
            &p.with("conflict.digest", test_b(&vec![6; width])),
            ErrorLabel::Malformed,
            "conflict.digest",
            CONFLICT_DIGEST_PREFIX,
        );
    }

    let mut stale_digest = vec![6; SHA384_DIGEST_LEN];
    stale_digest[0] ^= 0x80;
    assert_error(
        &p.with("conflict.digest", test_b(&stale_digest)),
        ErrorLabel::StaleResolution,
        "conflict",
        CONFLICT_ALG_CONTENT,
    );
    let stale_wide = p
        .with("conflict.alg", test_b(b"sha512"))
        .with("conflict.digest", test_b(&[6; SHA512_DIGEST_LEN]));
    assert_error(
        &stale_wide,
        ErrorLabel::StaleResolution,
        "conflict",
        CONFLICT_ALG_CONTENT,
    );
}

#[test]
fn path_negatives_have_exact_positions() {
    let p = parts();
    for path in [
        &b""[..],
        b"/src/a.txt",
        b"src/a.txt/",
        b"src//a.txt",
        b"src/./a.txt",
        b"src/../a.txt",
        b"my file.txt",
        b"line\nbreak",
        b"control/\x01",
        &[0xff][..],
        b"src/a b.txt",
    ] {
        assert_error(
            &p.with("path", test_b(path)),
            ErrorLabel::InvalidValue,
            "path",
            PATH_CONTENT,
        );
    }
    let long_segment = vec![b'a'; pqvcs_server_ops::path::MAX_PATH_SEGMENT_BYTES + 1];
    assert_error(
        &p.with("path", test_b(&long_segment)),
        ErrorLabel::InvalidValue,
        "path",
        PATH_CONTENT,
    );
    let long_path = vec![b'a'; MAX_PATH_BYTES + 1];
    assert_error(
        &p.with("path", test_b(&long_path)),
        ErrorLabel::Malformed,
        "path",
        PATH_PREFIX,
    );
    assert_error(
        &p.with("path", test_b(b"src/other.txt")),
        ErrorLabel::ScopeMismatch,
        "path",
        PATH_CONTENT,
    );
}

#[test]
fn mode_and_object_digest_negatives_have_exact_positions() {
    let p = parts();
    for mode in [6u64, u64::MAX] {
        assert_error(
            &p.with("mode", test_u(mode)),
            ErrorLabel::InvalidValue,
            "mode",
            MODE_AT,
        );
    }
    assert_error(
        &p.with("mode", test_u(2)),
        ErrorLabel::ScopeMismatch,
        "mode",
        MODE_AT,
    );
    let structural_before_pin = p.with("mode", test_u(2)).with("objectDigest", test_b(&[]));
    assert_error(
        &structural_before_pin,
        ErrorLabel::InvalidValue,
        "objectDigest",
        OBJECT_DIGEST_CONTENT,
    );

    assert_error(
        &p.with("objectDigest", test_b(&[])),
        ErrorLabel::InvalidValue,
        "objectDigest",
        OBJECT_DIGEST_CONTENT,
    );
    let absent_nonempty = p
        .with("mode", test_u(0))
        .with("objectDigest", test_b(&[8; SHA384_DIGEST_LEN]));
    let absent_pins = Expect {
        chosen_mode: MergeMode::AbsentEmpty,
        chosen_object_digest: Vec::new(),
        ..expect()
    };
    assert_eq!(
        decode_with(&absent_nonempty.bytes(), &absent_pins),
        Err(error(
            ErrorLabel::InvalidValue,
            "objectDigest",
            OBJECT_DIGEST_CONTENT,
        ))
    );
    let mut wrong_digest = vec![8; SHA384_DIGEST_LEN];
    wrong_digest[0] ^= 1;
    assert_error(
        &p.with("objectDigest", test_b(&wrong_digest)),
        ErrorLabel::ScopeMismatch,
        "objectDigest",
        OBJECT_DIGEST_CONTENT,
    );
}

#[test]
fn inactive_profile_is_never_admitted() {
    let record = decode_parts(&parts()).unwrap();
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
fn encoder_refuses_noncanonical_public_fields() {
    let mut bad_digest = expected_record();
    bad_digest.conflict.digest = vec![6; SHA384_DIGEST_LEN - 1];
    assert_eq!(
        bad_digest.encode(),
        Err(error(
            ErrorLabel::Malformed,
            "conflict.digest",
            CONFLICT_DIGEST_PREFIX,
        ))
    );

    let mut bad_path = expected_record();
    bad_path.path = b"src/./a.txt".to_vec();
    assert_eq!(
        bad_path.encode(),
        Err(error(ErrorLabel::InvalidValue, "path", PATH_CONTENT))
    );
    for path in [b"my file.txt".as_slice(), b"line\nbreak", &[0xff][..]] {
        let mut bad = expected_record();
        bad.path = path.to_vec();
        assert_eq!(
            bad.encode(),
            Err(error(ErrorLabel::InvalidValue, "path", PATH_CONTENT))
        );
    }

    let mut long_path = expected_record();
    long_path.path = vec![b'a'; MAX_PATH_BYTES + 1];
    assert_eq!(
        long_path.encode(),
        Err(error(ErrorLabel::Malformed, "path", PATH_PREFIX))
    );

    let mut bad_shape = expected_record();
    bad_shape.object_digest.clear();
    assert_eq!(
        bad_shape.encode(),
        Err(error(
            ErrorLabel::InvalidValue,
            "objectDigest",
            OBJECT_DIGEST_CONTENT,
        ))
    );

    let mut bad_header = expected_record();
    bad_header.signed_header.key_ids.push([0x12; KEY_ID_LEN]);
    assert_eq!(
        bad_header.encode(),
        Err(error(
            ErrorLabel::InvalidValue,
            "sh.keyIDs",
            SH_KEY_IDS_PREFIX,
        ))
    );

    let mut oversized = expected_record();
    oversized.object_digest = vec![8; MAX_RECORD_BYTES];
    assert_eq!(
        oversized.encode(),
        Err(error(ErrorLabel::Malformed, "record", 0))
    );
}

#[test]
fn trailing_byte_is_refused_at_first_unconsumed_byte() {
    let mut trailing = parts().bytes();
    trailing.push(0);
    assert_eq!(
        decode_with(&trailing, &expect()),
        Err(error(ErrorLabel::TrailingBytes, "trailing", TOTAL_LEN))
    );
}

#[test]
fn an_oversized_record_is_malformed_at_zero() {
    let mut bytes = parts().bytes();
    bytes.resize(MAX_RECORD_BYTES + 1, 0);
    assert_eq!(
        decode_with(&bytes, &expect()),
        Err(error(ErrorLabel::Malformed, "record", 0))
    );
}

#[test]
fn every_truncation_length_has_the_exact_prescribed_error() {
    let p = parts();
    let good = p.bytes();
    for cut in 0..good.len() {
        assert_eq!(
            decode_with(&good[..cut], &expect()),
            Err(expected_truncation_error(&p, cut)),
            "cut {cut}"
        );
    }
}

#[test]
fn huge_counts_and_lengths_are_refused_before_allocation() {
    let mut tiny = Vec::new();
    tiny.extend_from_slice(TAG);
    tiny.extend_from_slice(&test_b(b"pqvcs-profile-strict-v1"));
    tiny.extend_from_slice(&test_b(b"ML-DSA-87"));
    tiny.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        decode_with(&tiny, &expect()),
        Err(error(ErrorLabel::Malformed, "sh.keyIDs", SH_KEY_IDS_PREFIX,))
    );

    let p = parts();
    for (part, at, field) in [
        ("sh.profile", SH_PROFILE_PREFIX, "sh.profile"),
        ("sh.algorithm", SH_ALGORITHM_PREFIX, "sh.algorithm"),
        ("sh.keyID", SH_KEY_ID_PREFIX, "sh.keyID"),
        ("ctx.domain", CTX_DOMAIN_PREFIX, "ctx.domain"),
        ("ctx.journal", CTX_JOURNAL_PREFIX, "ctx.journal"),
        ("ctx.repo", CTX_REPO_PREFIX, "ctx.repo"),
        ("ctx.targetLog", CTX_TARGET_LOG_PREFIX, "ctx.targetLog"),
        ("conflict.alg", CONFLICT_ALG_PREFIX, "conflict.alg"),
        ("conflict.digest", CONFLICT_DIGEST_PREFIX, "conflict.digest"),
        ("path", PATH_PREFIX, "path"),
        ("objectDigest", OBJECT_DIGEST_PREFIX, "objectDigest"),
    ] {
        let mut huge_length = p.bytes();
        write_u32(&mut huge_length, at, u32::MAX);
        assert_eq!(
            decode_with(&huge_length, &expect()),
            Err(error(ErrorLabel::Malformed, field, at)),
            "part {part}"
        );
    }
}

#[test]
fn refusals_are_deterministic_and_do_not_change_inputs_or_records() {
    let good = parts().bytes();
    let expect = expect();
    let good_before = good.clone();
    let expect_before = expect.clone();
    assert_eq!(decode_with(&good, &expect), decode_with(&good, &expect));
    assert_eq!(good, good_before);
    assert_eq!(expect, expect_before);

    let bad = parts().with("mode", test_u(6)).bytes();
    let bad_before = bad.clone();
    let first = decode_with(&bad, &expect).unwrap_err();
    let second = decode_with(&bad, &expect).unwrap_err();
    assert_eq!(first, second);
    assert_eq!(bad, bad_before);
    assert_eq!(expect, expect_before);

    let record = expected_record();
    let record_before = record.clone();
    let inactive = ProfileSet::singleton(Profile::Default);
    let first_refusal = record.admit(&inactive).unwrap_err();
    let second_refusal = record.admit(&inactive).unwrap_err();
    assert_eq!(first_refusal, second_refusal);
    assert_eq!(record, record_before);
}

#[test]
fn wire_errors_map_to_the_nearest_domain_refusal() {
    for (field, reason) in [
        ("ctx.domain", RefusalReason::AuthorityDomainMismatch),
        ("ctx.repo", RefusalReason::RepoLogMismatch),
        ("ctx.journal", RefusalReason::LogIdMismatch),
        ("ctx.targetLog", RefusalReason::LogIdMismatch),
        ("ctx.policyEpoch", RefusalReason::AuthorityEraMismatch),
        ("path", RefusalReason::MalformedInput),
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
        ErrorLabel::StaleResolution,
    ] {
        assert_eq!(
            DomainError::from(error(label, "conflict", 0)),
            DomainError::refused(RefusalReason::MalformedInput)
        );
    }
    assert_eq!(
        DomainError::from(error(ErrorLabel::NotEnabled, "sh.profile", 30)),
        DomainError::refused(RefusalReason::CapabilityUnavailable)
    );
}
