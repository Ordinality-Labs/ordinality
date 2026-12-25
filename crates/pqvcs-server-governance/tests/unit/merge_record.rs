use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::config::ProfileSet;

// Feature: m4-server-core, Property AT-13/AT-C11: merge-record/v1 wire codec and admission
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_governance::merge_record::{
    ErrorLabel, Expect, HashAlgorithm, MergeRecord, ObjectId, WireError, REPO_ID_LEN,
    SHA384_DIGEST_LEN, SHA512_DIGEST_LEN,
};
use pqvcs_wire_test_support::rec_codec::Parts;

const TAG_LEN: usize = 22;
const TOTAL_LEN: usize = 470;
const ENGINE_ID_PREFIX: usize = 22;
const ENGINE_ID_CONTENT: usize = 26;
const ENGINE_VERSION_START: usize = 38;
const ENGINE_VERSION_END: usize = 42;
const REPO_START: usize = 42;
const REPO_END: usize = 58;
const ACTUAL_HEAD_PREFIX: usize = 58;
const ACTUAL_HEAD_CONTENT: usize = 62;
const ACTUAL_HEAD_END: usize = 110;
const SOURCE_PREFIX: usize = 110;
const SOURCE_END: usize = 162;
const BASES_COUNT: usize = 162;
const BASE0_PREFIX: usize = 166;
const BASE0_CONTENT: usize = 170;
const BASE0_END: usize = 218;
const BASE1_PREFIX: usize = 218;
const BASE1_CONTENT: usize = 222;
const BASE1_END: usize = 270;
const POLICY_ID_PREFIX: usize = 270;
const POLICY_ID_END: usize = 280;
const RESOLUTIONS_COUNT: usize = 280;
const RESOLUTIONS_ITEMS_END: usize = 408;
const RES0_ALG_CONTENT: usize = 288;
const RES0_DIGEST_PREFIX: usize = 294;
const RES1_ALG_CONTENT: usize = 350;
const RESULT_TREE_START: usize = 408;
const RESULT_TREE_ALG_CONTENT: usize = 412;
const RESULT_TREE_DIGEST_PREFIX: usize = 418;

use pqvcs_server_identity::field_wire::test_b;

fn test_n(value: usize) -> Vec<u8> {
    u32::try_from(value).unwrap().to_be_bytes().to_vec()
}

fn test_id(algorithm: &[u8], digest: &[u8]) -> Vec<u8> {
    let mut out = test_b(algorithm);
    out.extend_from_slice(&test_b(digest));
    out
}

fn test_id384(fill: u8) -> Vec<u8> {
    test_id(b"sha384", &[fill; SHA384_DIGEST_LEN])
}

fn good_parts() -> Parts {
    Parts(vec![
        ("tag", b"pqvcs/merge-record/v1\0".to_vec()),
        ("engineID", test_b(b"merge-engine")),
        ("engineVersion", test_n(1)),
        ("repo", vec![0x10; REPO_ID_LEN]),
        ("actualHead", test_b(&[0x20; SHA384_DIGEST_LEN])),
        ("source", test_b(&[0x21; SHA384_DIGEST_LEN])),
        ("bases.count", test_n(2)),
        ("bases.item0", test_b(&[0x30; SHA384_DIGEST_LEN])),
        ("bases.item1", test_b(&[0x31; SHA384_DIGEST_LEN])),
        ("policyID", test_b(b"policy")),
        ("resolutions.count", test_n(2)),
        ("resolutions.item0", test_id384(0x40)),
        ("resolutions.item1", test_id384(0x41)),
        ("resultTree", test_id384(0x50)),
    ])
}

fn good_bytes() -> Vec<u8> {
    good_parts().bytes()
}

fn with_part(name: &str, replacement: Vec<u8>) -> Vec<u8> {
    good_parts().with(name, replacement).bytes()
}

fn object_id(fill: u8) -> ObjectId {
    ObjectId {
        algorithm: HashAlgorithm::Sha384,
        digest: vec![fill; SHA384_DIGEST_LEN],
    }
}

fn expect() -> Expect {
    Expect {
        repo: [0x10; REPO_ID_LEN],
        actual_head: vec![0x20; SHA384_DIGEST_LEN],
        recomputed_bases: vec![vec![0x30; SHA384_DIGEST_LEN], vec![0x31; SHA384_DIGEST_LEN]],
    }
}

fn expected_record() -> MergeRecord {
    MergeRecord {
        engine_id: b"merge-engine".to_vec(),
        engine_version: 1,
        repo: [0x10; REPO_ID_LEN],
        actual_head: vec![0x20; SHA384_DIGEST_LEN],
        source: vec![0x21; SHA384_DIGEST_LEN],
        bases: vec![vec![0x30; SHA384_DIGEST_LEN], vec![0x31; SHA384_DIGEST_LEN]],
        policy_id: b"policy".to_vec(),
        resolutions: vec![object_id(0x40), object_id(0x41)],
        result_tree: object_id(0x50),
    }
}

fn decode(bytes: &[u8]) -> Result<MergeRecord, WireError> {
    MergeRecord::decode(bytes, &expect())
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

fn truncated(field: &'static str, cut: usize) -> WireError {
    error(ErrorLabel::Truncated, field, cut)
}

fn malformed(field: &'static str, prefix: usize) -> WireError {
    error(ErrorLabel::Malformed, field, prefix)
}

fn expected_truncation_error(cut: usize) -> WireError {
    if cut < TAG_LEN {
        truncated("tag", cut)
    } else if (ENGINE_ID_PREFIX..ENGINE_ID_CONTENT).contains(&cut) {
        truncated("engineID", cut)
    } else if (ENGINE_ID_CONTENT..ENGINE_VERSION_START).contains(&cut) {
        malformed("engineID", ENGINE_ID_PREFIX)
    } else if (ENGINE_VERSION_START..ENGINE_VERSION_END).contains(&cut) {
        truncated("engineVersion", cut)
    } else if (REPO_START..REPO_END).contains(&cut) {
        truncated("repo", cut)
    } else if (ACTUAL_HEAD_PREFIX..ACTUAL_HEAD_CONTENT).contains(&cut) {
        truncated("actualHead", cut)
    } else if (ACTUAL_HEAD_CONTENT..ACTUAL_HEAD_END).contains(&cut) {
        malformed("actualHead", ACTUAL_HEAD_PREFIX)
    } else if (ACTUAL_HEAD_END..SOURCE_END).contains(&cut) {
        if cut < ACTUAL_HEAD_END + 4 {
            truncated("source", cut)
        } else {
            malformed("source", SOURCE_PREFIX)
        }
    } else if (SOURCE_END..BASES_COUNT + 4).contains(&cut) {
        truncated("bases", cut)
    } else if (BASES_COUNT + 4..BASE0_CONTENT + 4).contains(&cut) {
        malformed("bases", BASES_COUNT)
    } else if (BASE0_CONTENT + 4..BASE0_END).contains(&cut) {
        malformed("bases.item", BASE0_PREFIX)
    } else if (BASE0_END..BASE1_CONTENT).contains(&cut) {
        truncated("bases.item", cut)
    } else if (BASE1_CONTENT..BASE1_END).contains(&cut) {
        malformed("bases.item", BASE1_PREFIX)
    } else if (BASE1_END..POLICY_ID_END).contains(&cut) {
        if cut < BASE1_END + 4 {
            truncated("policyID", cut)
        } else {
            malformed("policyID", POLICY_ID_PREFIX)
        }
    } else if (POLICY_ID_END..RESOLUTIONS_COUNT + 4).contains(&cut) {
        truncated("resolutions", cut)
    } else if (RESOLUTIONS_COUNT + 4..RESOLUTIONS_ITEMS_END).contains(&cut) {
        malformed("resolutions", RESOLUTIONS_COUNT)
    } else if (RESOLUTIONS_ITEMS_END..RESULT_TREE_ALG_CONTENT).contains(&cut) {
        truncated("resultTree.alg", cut)
    } else if (RESULT_TREE_ALG_CONTENT..RESULT_TREE_DIGEST_PREFIX).contains(&cut) {
        malformed("resultTree.alg", RESULT_TREE_START)
    } else if (RESULT_TREE_DIGEST_PREFIX..RESULT_TREE_DIGEST_PREFIX + 4).contains(&cut) {
        truncated("resultTree.digest", cut)
    } else {
        malformed("resultTree.digest", RESULT_TREE_DIGEST_PREFIX)
    }
}

#[test]
fn positive_vector_decodes_and_reencodes_byte_for_byte() {
    let bytes = good_bytes();
    const TAG_HEX: [u8; TAG_LEN] = [
        0x70, 0x71, 0x76, 0x63, 0x73, 0x2f, 0x6d, 0x65, 0x72, 0x67, 0x65, 0x2d, 0x72, 0x65, 0x63,
        0x6f, 0x72, 0x64, 0x2f, 0x76, 0x31, 0x00,
    ];
    assert_eq!(&bytes[..TAG_LEN], &TAG_HEX);
    assert_eq!(bytes.len(), TOTAL_LEN);
    assert_eq!(
        &bytes[ENGINE_ID_PREFIX..ENGINE_ID_PREFIX + 4],
        &12_u32.to_be_bytes()
    );
    assert_eq!(
        &bytes[ENGINE_VERSION_START..ENGINE_VERSION_END],
        &1_u32.to_be_bytes()
    );
    assert_eq!(&bytes[REPO_START..REPO_END], &[0x10; REPO_ID_LEN]);
    assert_eq!(
        &bytes[ACTUAL_HEAD_PREFIX..ACTUAL_HEAD_PREFIX + 4],
        &48_u32.to_be_bytes()
    );
    assert_eq!(
        &bytes[RESOLUTIONS_COUNT..RESOLUTIONS_COUNT + 4],
        &2_u32.to_be_bytes()
    );

    let record = decode(&bytes).unwrap();
    assert_eq!(record, expected_record());
    assert_eq!(record.encode().unwrap(), bytes);
    assert_eq!(
        record.admit(&ProfileSet::singleton(Profile::Strict)),
        Ok(())
    );
}

#[test]
fn sha512_result_tree_roundtrips_byte_for_byte() {
    let bytes = good_parts()
        .with("resultTree", test_id(b"sha512", &[0x51; SHA512_DIGEST_LEN]))
        .bytes();
    let record = decode(&bytes).unwrap();
    assert_eq!(record.result_tree.algorithm, HashAlgorithm::Sha512);
    assert_eq!(record.result_tree.digest, vec![0x51; SHA512_DIGEST_LEN]);
    assert_eq!(record.encode().unwrap(), bytes);
}

#[test]
fn near_miss_tags_are_unknown_record_at_zero() {
    for tag in [
        &b"pqvcs/merge-record/v2\0"[..],
        b"pqvcs/Merge-record/v1\0",
        b"pqvcs/merge-record/v1x",
        b"pqvcs/merge-record/v9\0",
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
        &with_part("tag", b"pqvcs/merge-record/v01\0".to_vec()),
        ErrorLabel::UnknownRecord,
        "tag",
        0,
    );
    let mut missing_nul = good_bytes();
    missing_nul[TAG_LEN - 1] = 1;
    assert_decode_error(&missing_nul, ErrorLabel::UnknownRecord, "tag", 0);
}

#[test]
fn scope_and_predecessor_pins_have_exact_positions() {
    let mut wrong_repo = good_bytes();
    wrong_repo[REPO_START] ^= 0x80;
    assert_decode_error(&wrong_repo, ErrorLabel::ScopeMismatch, "repo", REPO_START);

    let mut wrong_head = good_bytes();
    wrong_head[ACTUAL_HEAD_CONTENT] ^= 0x80;
    assert_decode_error(
        &wrong_head,
        ErrorLabel::BaseOrdering,
        "actualHead",
        ACTUAL_HEAD_CONTENT,
    );
}

#[test]
fn engine_scalars_and_byte_fields_have_exact_length_errors() {
    for (at, field) in [
        (ENGINE_ID_PREFIX, "engineID"),
        (ACTUAL_HEAD_PREFIX, "actualHead"),
        (SOURCE_PREFIX, "source"),
        (POLICY_ID_PREFIX, "policyID"),
    ] {
        let mut bad = good_bytes();
        write_u32(&mut bad, at, u32::MAX);
        assert_decode_error(&bad, ErrorLabel::Malformed, field, at);
    }

    for cut in ENGINE_VERSION_START..ENGINE_VERSION_END {
        assert_decode_error(
            &good_bytes()[..cut],
            ErrorLabel::Truncated,
            "engineVersion",
            cut,
        );
    }
    for cut in REPO_START..REPO_END {
        assert_decode_error(&good_bytes()[..cut], ErrorLabel::Truncated, "repo", cut);
    }
}

#[test]
fn base_list_canonical_and_recomputation_negatives_are_distinct() {
    let mut count_one = good_bytes();
    write_u32(&mut count_one, BASES_COUNT, 1);
    assert_decode_error(&count_one, ErrorLabel::BaseOrdering, "bases", BASES_COUNT);

    let mut wrong_base = good_bytes();
    wrong_base[BASE1_CONTENT] ^= 0x80;
    assert_decode_error(
        &wrong_base,
        ErrorLabel::BaseOrdering,
        "bases.item",
        BASE1_CONTENT,
    );

    let unsorted = good_parts()
        .with("bases.item0", test_b(&[0x31; SHA384_DIGEST_LEN]))
        .with("bases.item1", test_b(&[0x30; SHA384_DIGEST_LEN]))
        .bytes();
    assert_decode_error(
        &unsorted,
        ErrorLabel::InvalidValue,
        "bases.item",
        BASE1_CONTENT,
    );

    let duplicate = good_parts()
        .with("bases.item1", test_b(&[0x30; SHA384_DIGEST_LEN]))
        .bytes();
    assert_decode_error(
        &duplicate,
        ErrorLabel::InvalidValue,
        "bases.item",
        BASE1_CONTENT,
    );

    let mut huge_count = good_bytes();
    write_u32(&mut huge_count, BASES_COUNT, u32::MAX);
    assert_decode_error(&huge_count, ErrorLabel::Malformed, "bases", BASES_COUNT);
}

#[test]
fn empty_base_list_roundtrips_when_the_pin_is_empty() {
    let bytes = good_parts()
        .with("bases.count", test_n(0))
        .with("bases.item0", Vec::new())
        .with("bases.item1", Vec::new())
        .bytes();
    let pins = Expect {
        recomputed_bases: Vec::new(),
        ..expect()
    };
    let record = MergeRecord::decode(&bytes, &pins).unwrap();
    assert!(record.bases.is_empty());
    assert_eq!(record.encode().unwrap(), bytes);
}

#[test]
fn resolution_id_negatives_have_exact_positions() {
    assert_decode_error(
        &with_part(
            "resolutions.item0",
            test_id(b"md5", &[0x40; SHA384_DIGEST_LEN]),
        ),
        ErrorLabel::InvalidValue,
        "resolutions.item.alg",
        RES0_ALG_CONTENT,
    );
    assert_decode_error(
        &with_part(
            "resolutions.item0",
            test_id(b"sha384", &[0x40; SHA384_DIGEST_LEN - 1]),
        ),
        ErrorLabel::Malformed,
        "resolutions.item.digest",
        RES0_DIGEST_PREFIX,
    );

    let unsorted = good_parts()
        .with("resolutions.item0", test_id384(0x41))
        .with("resolutions.item1", test_id384(0x40))
        .bytes();
    assert_decode_error(
        &unsorted,
        ErrorLabel::InvalidValue,
        "resolutions.item.alg",
        RES1_ALG_CONTENT,
    );

    let duplicate = good_parts()
        .with("resolutions.item1", test_id384(0x40))
        .bytes();
    assert_decode_error(
        &duplicate,
        ErrorLabel::InvalidValue,
        "resolutions.item.alg",
        RES1_ALG_CONTENT,
    );

    let mut huge_count = good_bytes();
    write_u32(&mut huge_count, RESOLUTIONS_COUNT, u32::MAX);
    assert_decode_error(
        &huge_count,
        ErrorLabel::Malformed,
        "resolutions",
        RESOLUTIONS_COUNT,
    );
}

#[test]
fn result_tree_id_negatives_have_exact_positions() {
    assert_decode_error(
        &with_part("resultTree", test_id(b"sha256", &[0x50; SHA384_DIGEST_LEN])),
        ErrorLabel::InvalidValue,
        "resultTree.alg",
        RESULT_TREE_ALG_CONTENT,
    );
    assert_decode_error(
        &with_part(
            "resultTree",
            test_id(b"sha384", &[0x50; SHA384_DIGEST_LEN - 1]),
        ),
        ErrorLabel::Malformed,
        "resultTree.digest",
        RESULT_TREE_DIGEST_PREFIX,
    );

    let mut huge_alg = good_bytes();
    write_u32(&mut huge_alg, RESULT_TREE_START, u32::MAX);
    assert_decode_error(
        &huge_alg,
        ErrorLabel::Malformed,
        "resultTree.alg",
        RESULT_TREE_START,
    );
    let mut huge_digest = good_bytes();
    write_u32(&mut huge_digest, RESULT_TREE_DIGEST_PREFIX, u32::MAX);
    assert_decode_error(
        &huge_digest,
        ErrorLabel::Malformed,
        "resultTree.digest",
        RESULT_TREE_DIGEST_PREFIX,
    );
}

#[test]
fn trailing_byte_is_refused_at_first_unconsumed_byte() {
    let mut trailing = good_bytes();
    trailing.push(0);
    assert_decode_error(&trailing, ErrorLabel::TrailingBytes, "trailing", TOTAL_LEN);
}

#[test]
fn every_truncation_length_has_the_exact_prescribed_error() {
    let good = good_bytes();
    for cut in 0..good.len() {
        assert_eq!(
            decode(&good[..cut]),
            Err(expected_truncation_error(cut)),
            "cut {cut}"
        );
    }
}

#[test]
fn huge_lengths_are_refused_before_allocation() {
    let mut tiny = b"pqvcs/merge-record/v1\0".to_vec();
    tiny.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_decode_error(&tiny, ErrorLabel::Malformed, "engineID", ENGINE_ID_PREFIX);

    let mut tiny_bases = good_bytes()[..BASES_COUNT].to_vec();
    tiny_bases.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_decode_error(&tiny_bases, ErrorLabel::Malformed, "bases", BASES_COUNT);

    let mut tiny_resolutions = good_bytes()[..RESOLUTIONS_COUNT].to_vec();
    tiny_resolutions.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_decode_error(
        &tiny_resolutions,
        ErrorLabel::Malformed,
        "resolutions",
        RESOLUTIONS_COUNT,
    );
}

#[test]
fn encoder_and_admission_refuse_bad_digest_widths() {
    let active = ProfileSet::singleton(Profile::Strict);
    let mut record = expected_record();
    record.result_tree.digest = vec![0x50; SHA384_DIGEST_LEN - 1];
    let refusal = error(
        ErrorLabel::Malformed,
        "resultTree.digest",
        RESULT_TREE_DIGEST_PREFIX,
    );
    assert_eq!(record.encode(), Err(refusal.clone()));
    assert_eq!(record.admit(&active), Err(refusal.clone()));
    assert_eq!(record.admit(&active), Err(refusal));
}

#[test]
fn encoder_and_admission_refuse_unsorted_lists() {
    let active = ProfileSet::singleton(Profile::Strict);

    let mut bad_bases = expected_record();
    bad_bases.bases.swap(0, 1);
    let refusal = error(ErrorLabel::InvalidValue, "bases.item", BASE1_CONTENT);
    assert_eq!(bad_bases.encode(), Err(refusal.clone()));
    assert_eq!(bad_bases.admit(&active), Err(refusal));

    let mut bad_resolutions = expected_record();
    bad_resolutions.resolutions.swap(0, 1);
    let refusal = error(
        ErrorLabel::InvalidValue,
        "resolutions.item.alg",
        RES1_ALG_CONTENT,
    );
    assert_eq!(bad_resolutions.encode(), Err(refusal.clone()));
    assert_eq!(bad_resolutions.admit(&active), Err(refusal));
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
    bad[ACTUAL_HEAD_CONTENT] ^= 0x80;
    let bad_before = bad.clone();
    let first_error = decode(&bad).unwrap_err();
    let second_error = decode(&bad).unwrap_err();
    assert_eq!(first_error, second_error);
    assert_eq!(bad, bad_before);

    let mut record = expected_record();
    record.result_tree.digest = vec![0x50; SHA384_DIGEST_LEN - 1];
    let record_before = record.clone();
    let active = ProfileSet::singleton(Profile::Default);
    let first_refusal = record.admit(&active).unwrap_err();
    let second_refusal = record.admit(&active).unwrap_err();
    assert_eq!(first_refusal, second_refusal);
    assert_eq!(record, record_before);
}

#[test]
fn wire_errors_map_to_the_nearest_domain_refusal() {
    assert_eq!(
        DomainError::from(error(ErrorLabel::ScopeMismatch, "repo", 0)),
        DomainError::refused(RefusalReason::RepoLogMismatch)
    );
    assert_eq!(
        DomainError::from(error(ErrorLabel::ScopeMismatch, "other", 0)),
        DomainError::refused(RefusalReason::MalformedInput)
    );
    for label in [
        ErrorLabel::UnknownRecord,
        ErrorLabel::Truncated,
        ErrorLabel::TrailingBytes,
        ErrorLabel::Malformed,
        ErrorLabel::InvalidValue,
        ErrorLabel::BaseOrdering,
    ] {
        assert_eq!(
            DomainError::from(error(label, "resultTree", 0)),
            DomainError::refused(RefusalReason::MalformedInput)
        );
    }
    assert_eq!(
        DomainError::from(error(ErrorLabel::NotEnabled, "tag", 0)),
        DomainError::refused(RefusalReason::CapabilityUnavailable)
    );
}
