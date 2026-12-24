use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind};

use pqvcs_server_foundation::rec_codec::MAX_RECORD_BYTES;
use pqvcs_server_ops::scan_evidence::{
    ScanEvidence, Verdict, MAX_PATH_BYTES, MAX_RULE_ID_BYTES, TAG,
};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: scanevidence/v1 positive and single-field negatives

fn finding(rule_id: &[u8], tier: u64, path: &[u8], start: u64, end: u64) -> Vec<u8> {
    [
        e::b(rule_id),
        e::u(tier),
        e::b(path),
        e::u(start),
        e::u(end),
    ]
    .concat()
}

fn item_a() -> Vec<u8> {
    finding(b"rule-a", 1, b"src/a.txt", 10, 20)
}

fn item_b() -> Vec<u8> {
    finding(b"rule-b", 2, b"src/b.txt", 30, 40)
}

fn tier2_item() -> Vec<u8> {
    finding(b"rule-a", 2, b"src/a.txt", 10, 20)
}

fn list_count(count: u32, items: &[Vec<u8>]) -> Vec<u8> {
    [count.to_be_bytes().to_vec(), items.concat()].concat()
}

fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("ctx", e::ctx(3)),
        ("candidate", e::id384(6)),
        ("ruleManifest", e::id384(7)),
        ("verdict", e::u(2)),
        ("scannedBytes", e::u(1_000)),
        ("skippedBytes", e::u(0)),
        ("findings", e::list(&[item_a(), item_b()])),
    ])
}

fn clean_parts() -> Parts {
    parts()
        .with("verdict", e::u(1))
        .with("findings", e::list(&[]))
}

fn verdict3_parts() -> Parts {
    parts()
        .with("verdict", e::u(3))
        .with("findings", e::list(&[tier2_item()]))
}

fn fail(kind: RecordErrorKind, offset: usize) -> Result<ScanEvidence, RecordError> {
    Err(RecordError::new(kind, offset))
}

fn dec(p: &Parts) -> Result<ScanEvidence, RecordError> {
    ScanEvidence::decode(&p.bytes())
}

fn first_item_at(p: &Parts) -> usize {
    p.at("findings") + 4
}

fn second_item_at(p: &Parts) -> usize {
    first_item_at(p) + item_a().len()
}

fn tier_last_at(item_at: usize, rule_id_len: usize) -> usize {
    item_at + 4 + rule_id_len + 7
}

fn path_prefix_at(item_at: usize, rule_id_len: usize) -> usize {
    item_at + 4 + rule_id_len + 8
}

fn path_content_at(item_at: usize, rule_id_len: usize) -> usize {
    path_prefix_at(item_at, rule_id_len) + 4
}

fn end_last_at(item_at: usize, rule_id_len: usize, path_len: usize) -> usize {
    item_at + 4 + rule_id_len + 8 + 4 + path_len + 8 + 7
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

#[test]
fn positive_cases_roundtrip() {
    let p = parts();
    assert_eq!(TAG.len(), 22);
    let evidence = dec(&p).unwrap();
    assert_eq!(evidence.encode().unwrap(), p.bytes());
    assert_eq!(evidence.verdict, Verdict::HitTier1);
    assert_eq!(evidence.scanned_bytes, 1_000);
    assert_eq!(evidence.skipped_bytes, 0);
    assert_eq!(evidence.findings.len(), 2);
    assert!(!evidence.is_clean());

    // A clean verdict is canonical only with no skipped bytes and no findings.
    let clean = clean_parts();
    let evidence = dec(&clean).unwrap();
    assert!(evidence.is_clean());
    assert_eq!(evidence.encode().unwrap(), clean.bytes());

    // Tier-2-only and unknown verdicts roundtrip in their canonical forms.
    for q in [
        verdict3_parts(),
        p.with("verdict", e::u(4)),
        p.with("verdict", e::u(4))
            .with("skippedBytes", e::u(9))
            .with("findings", e::list(&[])),
    ] {
        let evidence = dec(&q).unwrap();
        assert_eq!(evidence.encode().unwrap(), q.bytes());
    }

    // Boundary widths are accepted: a 255-byte rule ID, a 4,096-byte W3
    // path, equal offsets, and an unrestricted scannedBytes value.
    let long_rule = vec![b'r'; MAX_RULE_ID_BYTES];
    let long_path = max_w3_path();
    assert_eq!(long_path.len(), MAX_PATH_BYTES);
    let boundary_item = finding(&long_rule, 1, &long_path, u64::MAX, u64::MAX);
    let boundary = p
        .with("scannedBytes", e::u(u64::MAX))
        .with("findings", e::list(&[boundary_item]));
    let evidence = dec(&boundary).unwrap();
    assert_eq!(evidence.encode().unwrap(), boundary.bytes());
    assert_eq!(evidence.findings[0].rule_id.len(), MAX_RULE_ID_BYTES);
    assert_eq!(evidence.findings[0].path.len(), MAX_PATH_BYTES);
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();

    // tag
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/scanevidence/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );

    // CTX: a repository ID of 15 bytes is malformed at its N prefix.
    let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(3)].concat();
    assert_eq!(
        dec(&p.with("ctx", bad_ctx)),
        fail(RecordErrorKind::Malformed, p.at("ctx") + 40)
    );

    // candidate: unknown algorithm and wrong digest width.
    let bad_alg = [e::b(b"md5"), e::b(&[6; 48])].concat();
    assert_eq!(
        dec(&p.with("candidate", bad_alg.clone())),
        fail(RecordErrorKind::InvalidValue, p.at("candidate") + 4)
    );
    let bad_width = [e::b(b"sha512"), e::b(&[6; 48])].concat();
    assert_eq!(
        dec(&p.with("candidate", bad_width.clone())),
        fail(RecordErrorKind::Malformed, p.at("candidate") + 10)
    );

    // ruleManifest: unknown algorithm and wrong digest width.
    assert_eq!(
        dec(&p.with("ruleManifest", bad_alg)),
        fail(RecordErrorKind::InvalidValue, p.at("ruleManifest") + 4)
    );
    assert_eq!(
        dec(&p.with("ruleManifest", bad_width)),
        fail(RecordErrorKind::Malformed, p.at("ruleManifest") + 10)
    );

    // verdict is a closed set; 0 and 5 fail at the last byte of the U.
    for verdict in [0u64, 5] {
        assert_eq!(
            dec(&p.with("verdict", e::u(verdict))),
            fail(RecordErrorKind::InvalidValue, p.at("verdict") + 7)
        );
    }

    // scannedBytes has no forbidden value; truncation of that fixed-width
    // field is covered below. skippedBytes participates in the verdict
    // cross-field checks tested separately.

    // trailing bytes
    let mut trailing = p.bytes();
    trailing.push(0);
    assert_eq!(
        ScanEvidence::decode(&trailing),
        fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
    );
}

#[test]
fn finding_field_negatives_assert_the_exact_error() {
    let p = parts();
    let item_at = first_item_at(&p);
    let rule_len = b"rule-a".len();
    let path_len = b"src/a.txt".len();

    // ruleID: empty, non-printable, and over 255 bytes.
    let empty_rule = finding(b"", 1, b"src/a.txt", 10, 20);
    assert_eq!(
        dec(&p.with("findings", e::list(&[empty_rule, item_b()]))),
        fail(RecordErrorKind::InvalidValue, item_at + 4)
    );
    let bad_text_rule = finding(b"ru le", 1, b"src/a.txt", 10, 20);
    assert_eq!(
        dec(&p.with("findings", e::list(&[bad_text_rule, item_b()]))),
        fail(RecordErrorKind::InvalidValue, item_at + 4 + 2)
    );
    let long_rule_id = vec![b'r'; MAX_RULE_ID_BYTES + 1];
    let long_rule = finding(&long_rule_id, 1, b"src/a.txt", 10, 20);
    assert_eq!(
        dec(&p.with("findings", e::list(&[long_rule, item_b()]))),
        fail(RecordErrorKind::Malformed, item_at)
    );

    // tier is a closed set, refused at the last byte of its U.
    for tier in [0u64, 3] {
        let bad_tier = finding(b"rule-a", tier, b"src/a.txt", 10, 20);
        assert_eq!(
            dec(&p.with("findings", e::list(&[bad_tier, item_b()]))),
            fail(
                RecordErrorKind::InvalidValue,
                tier_last_at(item_at, rule_len)
            )
        );
    }

    // path grammar violations are all invalid at the first path content byte.
    let path_at = path_content_at(item_at, rule_len);
    for path in [
        &b""[..],
        b"/src/a.txt",
        b"src/a.txt/",
        b"src//a.txt",
        b"src/./a.txt",
        b"src/../a.txt",
        b"src/a b.txt",
        b"src/a,b.txt",
    ] {
        let bad_path = finding(b"rule-a", 1, path, 10, 20);
        assert_eq!(
            dec(&p.with("findings", e::list(&[bad_path, item_b()]))),
            fail(RecordErrorKind::InvalidValue, path_at),
            "{path:?}"
        );
    }
    const MAX_PATH_SEGMENT_BYTES: usize = 255;
    let long_segment = vec![b'a'; MAX_PATH_SEGMENT_BYTES + 1];
    let bad_segment = finding(b"rule-a", 1, &long_segment, 10, 20);
    assert_eq!(
        dec(&p.with("findings", e::list(&[bad_segment, item_b()]))),
        fail(RecordErrorKind::InvalidValue, path_at)
    );

    // A path over 4,096 bytes is malformed at its own N prefix.
    let long_path = vec![b'a'; MAX_PATH_BYTES + 1];
    let overlong_path = finding(b"rule-a", 1, &long_path, 10, 20);
    assert_eq!(
        dec(&p.with("findings", e::list(&[overlong_path, item_b()]))),
        fail(
            RecordErrorKind::Malformed,
            path_prefix_at(item_at, rule_len)
        )
    );

    // startOffset must not exceed endOffset; the error is the last byte of endOffset.
    let bad_range = finding(b"rule-a", 1, b"src/a.txt", 21, 20);
    assert_eq!(
        dec(&p.with("findings", e::list(&[bad_range, item_b()]))),
        fail(
            RecordErrorKind::InvalidValue,
            end_last_at(item_at, rule_len, path_len)
        )
    );
}

#[test]
fn finding_list_negatives_assert_the_exact_error() {
    let p = parts();
    let list_at = p.at("findings");

    // Encoded items must be strictly ascending.
    let first = finding(b"rule-b", 1, b"src/b.txt", 30, 40);
    let second = finding(b"rule-a", 2, b"src/a.txt", 10, 20);
    let unsorted_second_at = first_item_at(&p) + first.len();
    assert_eq!(
        dec(&p.with("findings", e::list(&[first, second]))),
        fail(RecordErrorKind::InvalidValue, unsorted_second_at)
    );

    // Duplicate encoded items are refused at the duplicate item's first byte.
    let duplicate = item_a();
    let duplicate_at = first_item_at(&p) + duplicate.len();
    assert_eq!(
        dec(&p.with("findings", e::list(&[duplicate.clone(), duplicate]))),
        fail(RecordErrorKind::InvalidValue, duplicate_at)
    );

    // A low count leaves the next item as trailing bytes.
    assert_eq!(
        dec(&p.with("findings", list_count(1, &[item_a(), item_b()]))),
        fail(RecordErrorKind::TrailingBytes, second_item_at(&p))
    );
    // A zero count makes verdict 2 inconsistent before the trailing item is examined.
    assert_eq!(
        dec(&p.with("findings", list_count(0, &[item_a(), item_b()]))),
        fail(RecordErrorKind::InvalidValue, p.at("verdict") + 7)
    );
    // A high count cannot fit the counted minimum-size items.
    assert_eq!(
        dec(&p.with("findings", list_count(3, &[item_a(), item_b()]))),
        fail(RecordErrorKind::Malformed, list_at)
    );
    // A count of 2^32-1 with no items is refused at the count prefix.
    assert_eq!(
        dec(&p.with("findings", vec![0xff; 4])),
        fail(RecordErrorKind::Malformed, list_at)
    );
}

#[test]
fn verdict_cross_field_rules_fail_at_the_last_verdict_byte() {
    let p = parts();
    let verdict_last = p.at("verdict") + 7;

    // Verdict 2 needs at least one tier-1 finding.
    assert_eq!(
        dec(&p.with("findings", e::list(&[tier2_item()]))),
        fail(RecordErrorKind::InvalidValue, verdict_last)
    );

    // Verdict 1 requires zero skipped bytes and an empty findings list.
    let clean = clean_parts();
    let clean_verdict_last = clean.at("verdict") + 7;
    assert_eq!(
        dec(&clean.with("skippedBytes", e::u(1))),
        fail(RecordErrorKind::InvalidValue, clean_verdict_last)
    );
    assert_eq!(
        dec(&clean.with("findings", e::list(&[item_a()]))),
        fail(RecordErrorKind::InvalidValue, clean_verdict_last)
    );

    // Verdict 3 requires findings and refuses any tier-1 finding.
    let v3 = verdict3_parts();
    let v3_verdict_last = v3.at("verdict") + 7;
    assert_eq!(
        dec(&v3.with("findings", e::list(&[]))),
        fail(RecordErrorKind::InvalidValue, v3_verdict_last)
    );
    assert_eq!(
        dec(&v3.with("findings", e::list(&[item_a()]))),
        fail(RecordErrorKind::InvalidValue, v3_verdict_last)
    );
}

#[test]
fn every_truncation_is_refused_at_or_before_the_cut() {
    let ok = parts().bytes();
    for cut in 0..ok.len() {
        let err = ScanEvidence::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn an_oversized_record_is_malformed_at_zero() {
    let mut bytes = parts().bytes();
    bytes.resize(MAX_RECORD_BYTES + 1, 0);
    assert_eq!(
        ScanEvidence::decode(&bytes),
        fail(RecordErrorKind::Malformed, 0)
    );
}

#[test]
fn companion_gated_admission_refuses_even_a_clean_record() {
    let evidence = dec(&parts()).unwrap();
    assert_eq!(
        evidence.admit(),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    );

    let clean = dec(&clean_parts()).unwrap();
    assert!(clean.is_clean());
    assert_eq!(
        clean.admit(),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    );
}

#[test]
fn verdict_unknown_is_never_clean() {
    for q in [
        parts().with("verdict", e::u(4)),
        parts()
            .with("verdict", e::u(4))
            .with("skippedBytes", e::u(0))
            .with("findings", e::list(&[])),
    ] {
        let evidence = dec(&q).unwrap();
        assert_eq!(evidence.verdict, Verdict::Unknown);
        assert!(!evidence.is_clean());
        assert_eq!(
            evidence.admit(),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
        );
    }
}
